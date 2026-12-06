package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestSmartHostsPythonBridgeObservedVPSPath is the cross-language contract
// bridge consumed by tools/smart-hosts-lab/smart_hosts_lab.py --go.
//
// It exercises the real Builder cycle and DNS handler with deterministic test
// seams. The scenario intentionally has no warmed Builder resolvers: Source
// must contain the complete domain catalog with 0.0.0.0 sentinels, the panel's
// confirmed base cache must remain empty, and a client A query must receive
// the current SmartDNS/ActiveDoH endpoint IPv4.
func TestSmartHostsPythonBridgeObservedVPSPath(t *testing.T) {
	const requestedDomain = "alpha.example"
	dataDir := t.TempDir()
	specs := []smartHostsSourceSpec{{
		ID: "bridge-source", Repository: "example/catalog", Path: "hosts.txt", Format: "hosts",
	}}
	client := &http.Client{Transport: smartHostsBuilderRoundTripperFunc(func(request *http.Request) (*http.Response, error) {
		body := ""
		switch request.URL.Host {
		case "api.github.com":
			body = `[{"sha":"bridge-source-commit"}]`
		case "raw.githubusercontent.com":
			// These source IPs are deliberately ignored by Builder. Only names
			// are imported; no warmed resolver means both names get sentinels.
			body = "8.8.8.8 alpha.example\n1.1.1.1 beta.example\n"
		default:
			return nil, errors.New("unexpected test source host " + request.URL.Host)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    request,
		}, nil
	})}

	initialSource, err := parseSmartHostsSource([]byte("8.8.8.8 previous.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, initialSource, func(context.Context, string, string) error {
		t.Error("no base endpoint candidate exists; a target probe must not run")
		return errors.New("unexpected probe without a Source candidate")
	})
	manager.dataDir = dataDir

	runtime, snapshot := sdFixture("primary")
	snapshot.cfg.SmartHostsEnabled = true
	snapshot.cfg.SmartHostsSourceMode = smartHostsSourceModeMultiSource
	runtime.snapshot.Store(snapshot)
	runtime.smartHosts = manager
	runtime.dnsSem = make(chan struct{}, 1)

	builder := &smartHostsBuilder{
		dataDir:             dataDir,
		runtime:             runtime,
		manager:             manager,
		client:              client,
		sourceSpecsOverride: specs,
		warmedResolversFunc: func(*Snapshot) ([]*UpstreamRuntime, error) {
			return nil, errors.New("VPS observation: no warmed Builder resolver available")
		},
	}
	builder.runCycle(context.Background(), smartHostsSourceModeMultiSource)

	statusAfterBuild := manager.status()
	if statusAfterBuild.SourceDomains != 2 || statusAfterBuild.SourceIPv4Candidates != 0 ||
		statusAfterBuild.CacheDomains != 0 || statusAfterBuild.CacheIPv4 != 0 {
		t.Fatalf("Builder did not publish sentinel-only Source with empty base cache: %+v", statusAfterBuild)
	}
	sourceBytes, err := os.ReadFile(filepath.Join(dataDir, smartHostsSourceFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{"alpha.example", "beta.example"} {
		if !strings.Contains(string(sourceBytes), "0.0.0.0 "+domain+"\n") {
			t.Fatalf("Builder Source is missing sentinel row for %s: %s", domain, sourceBytes)
		}
	}
	if strings.Contains(string(sourceBytes), "previous.example") {
		t.Fatalf("superseded domain leaked into Builder Source: %s", sourceBytes)
	}

	// Establish a healthy global ActiveDoH selection. Its SmartDNS address is
	// the response destination for this sentinel-only client query.
	var probeMu sync.Mutex
	if !runtime.runActiveDoHSelectionWithProbe(context.Background(), sdProbe(
		map[string]sdPlan{"primary": sdGreen(sdEndpointIPv4)}, &probeMu,
	)) {
		t.Fatal("test fixture did not establish the ActiveDoH/SmartDNS selection")
	}
	identity, ok := runtime.smartDNSFallbackIdentity(snapshot)
	if !ok {
		t.Fatal("test fixture did not publish a current IPv4 SmartDNS identity")
	}

	response := runtime.handleDNS(makeDNSQuery(requestedDomain, 1))
	if dnsRCode(response) != 0 {
		t.Fatalf("client A query returned DNS RCODE %d, want NOERROR", dnsRCode(response))
	}
	addresses, err := parseARecords(response)
	if err != nil {
		t.Fatalf("parse client A response: %v", err)
	}
	if len(addresses) != 1 || addresses[0] != identity.IPv4 {
		t.Fatalf("client received %v, want the current ActiveDoH/SmartDNS IPv4 %s", addresses, identity.IPv4)
	}

	// The Web UI's cache tab deliberately reads smart-hosts-cache.txt, which
	// contains only base_verified pairs. It must remain empty in this scenario.
	panelCache, err := readWebUISmartHostsCache(dataDir)
	if err != nil {
		t.Fatalf("read Web UI cache projection: %v", err)
	}
	panelEntries, ok := panelCache["entries"].(int)
	if !ok || panelEntries != 0 {
		t.Fatalf("panel should show no confirmed base cache rows, got %#v", panelCache["entries"])
	}
	statusAfterQuery := manager.status()
	if statusAfterQuery.CacheDomains != 0 || statusAfterQuery.CacheIPv4 != 0 {
		t.Fatalf("SmartDNS fallback polluted base Runtime cache: %+v", statusAfterQuery)
	}

	// The typed JSON document has a separate smartdns_fallback section. This
	// is identity metadata, not a confirmed base candidate shown in the panel.
	typedBytes, err := os.ReadFile(filepath.Join(dataDir, smartHostsRuntimeCacheFile))
	if err != nil {
		t.Fatalf("read typed Runtime cache: %v", err)
	}
	base, fallbacks, err := parseSmartHostsRuntimeCache(typedBytes, manager.source)
	if err != nil {
		t.Fatalf("parse typed Runtime cache: %v", err)
	}
	if len(base) != 0 || len(fallbacks) != 1 {
		t.Fatalf("want empty base_verified and one separate fallback identity: base=%v fallback=%v", base, fallbacks)
	}
	fallback, exists := fallbacks[requestedDomain]
	if !exists || !fallback.matches(identity) {
		t.Fatalf("fallback identity was not saved for the answered domain: %+v", fallback)
	}

	report := map[string]any{
		"requested_domain":              requestedDomain,
		"source_domains":                []string{"alpha.example", "beta.example"},
		"source_ipv4_candidates":        statusAfterBuild.SourceIPv4Candidates,
		"source_contains_sentinel_only": len(manager.source.domains[requestedDomain]) == 0,
		"runtime_base_cache_domains":    statusAfterQuery.CacheDomains,
		"runtime_base_cache_ipv4":       statusAfterQuery.CacheIPv4,
		"panel_cache_entries":           panelEntries,
		"typed_base_verified_entries":   len(base),
		"typed_fallback_entries":        len(fallbacks),
		"active_server_id":              identity.ServerID,
		"active_doh_generation":         identity.ActiveDoHGeneration,
		"selection_generation":          identity.SelectionGeneration,
		"active_smartdns_ipv4":          identity.IPv4,
		"client_ipv4":                   addresses[0],
		"answer_source":                 "smartdns_fallback",
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("SMART_HOSTS_PYTHON_BRIDGE_JSON=%s", encoded)
}
