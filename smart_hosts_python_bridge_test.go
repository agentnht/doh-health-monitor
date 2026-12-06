package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSmartHostsPythonBridgeObservedVPSPath is the cross-language contract
// bridge consumed by tools/smart-hosts-lab/smart_hosts_lab.py --go.
//
// Its fixture mirrors the 2026-12-06 VPS observation: a sentinel-only Builder
// catalog, an empty panel/base cache, and 34 per-host SmartDNS fallback identity
// records all tied to the same active server, ActiveDoH generation, selection
// generation, and IPv4. Network inputs and health selection are deterministic
// test doubles; Builder, Runtime, fallback persistence, and DNS handling are
// the real production Go implementations.
func TestSmartHostsPythonBridgeObservedVPSPath(t *testing.T) {
	const (
		activeServerID          = "lunemi"
		activeIPv4              = "13.141.51.115"
		activeGeneration uint64 = 4389352425104056611
	)
	observedDomains := []string{
		"aistudio.google.com",
		"android-context-data.googleapis.com",
		"android.googleapis.com",
		"clientservices.googleapis.com",
		"clienttracing-pa.googleapis.com",
		"crashlyticsreports-pa.googleapis.com",
		"csp.withgoogle.com",
		"deviceintegritytokens-pa.googleapis.com",
		"drivefrontend-pa.googleapis.com",
		"firebaseinstallations.googleapis.com",
		"firebaselogging-pa.googleapis.com",
		"firebaselogging.googleapis.com",
		"firebaseremoteconfig.googleapis.com",
		"firebaseremoteconfigrealtime.googleapis.com",
		"fonts.googleapis.com",
		"gemini.google.com",
		"geomobileservices-pa.googleapis.com",
		"mobileconfiguration-pa.googleapis.com",
		"notifications-pa.googleapis.com",
		"phonedeviceverification-pa.googleapis.com",
		"play-fe.googleapis.com",
		"play-lh.googleusercontent.com",
		"play.googleapis.com",
		"playstoregatewayadapter-pa.googleapis.com",
		"prod-lt-playstoregatewayadapter-pa.googleapis.com",
		"pubsub.googleapis.com",
		"safebrowsing.googleapis.com",
		"storage.googleapis.com",
		"update.googleapis.com",
		"voilatile-pa.googleapis.com",
		"www.googleapis.com",
		"xgapromomanager-pa.googleapis.com",
		"youtubei.googleapis.com",
		"yt3.googleusercontent.com",
	}
	if len(observedDomains) != 34 {
		t.Fatalf("test fixture drift: got %d observed domains, want 34", len(observedDomains))
	}
	sourceCatalogDomains := []string{
		"1l-hit.mail.ru",
		"1l-hit.vkplay.ru",
		"2407.pl",
		"2mdn-cn.net",
		"2mdn.net",
		"37signals.com",
		"3parug.com",
		"4pda.to",
		"6pm.com",
		"8chan.moe",
	}

	var rawCatalog strings.Builder
	for _, domain := range sourceCatalogDomains {
		// These ten rows mirror the observed Source excerpt. Builder imports
		// hostnames only; the ready-pool fixture below performs prewarm but
		// deliberately returns no successful domain candidates.
		rawCatalog.WriteString("8.8.8.8 ")
		rawCatalog.WriteString(domain)
		rawCatalog.WriteByte('\n')
	}

	dataDir := t.TempDir()
	specs := []smartHostsSourceSpec{{
		ID: "bridge-source", Repository: "example/catalog", Path: "hosts.txt", Format: "hosts",
	}}
	client := &http.Client{Transport: smartHostsBuilderRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := ""
		switch request.URL.Host {
		case "api.github.com":
			body = `[{"sha":"bridge-source-commit"}]`
		case "raw.githubusercontent.com":
			body = rawCatalog.String()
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
		t.Error("sentinel-only Source has no candidate; a base endpoint probe must not run")
		return errors.New("unexpected probe without a Source candidate")
	})
	manager.dataDir = dataDir

	runtime, snapshot := sdFixture(activeServerID)
	snapshot.activeDoHGeneration = activeGeneration
	snapshot.cfg.SmartHostsEnabled = true
	snapshot.cfg.SmartHostsSourceMode = smartHostsSourceModeMultiSource
	// Mirror the observed active endpoint in the fixture's bootstrap proof.
	now := time.Now()
	snapshot.upstreams[activeServerID].bootstrap = &bootstrapResolver{
		host:        activeServerID + ".example.test",
		ips:         []string{activeIPv4},
		refreshed:   now,
		refreshFor:  time.Hour,
		selectedIP:  activeIPv4,
		selectedTil: now.Add(time.Hour),
		lastProbe: []DoHIPProbeStatus{{
			IP: activeIPv4, Source: "dns", Result: "ok",
		}},
	}
	runtime.snapshot.Store(snapshot)
	runtime.smartHosts = manager
	runtime.dnsSem = make(chan struct{}, 1)

	warmedResolver := &UpstreamRuntime{
		cfg: Upstream{ID: activeServerID},
		bootstrap: &bootstrapResolver{
			host:        activeServerID + ".example.test",
			ips:         []string{activeIPv4},
			refreshed:   now,
			refreshFor:  time.Hour,
			selectedIP:  activeIPv4,
			selectedTil: now.Add(time.Hour),
			lastProbe: []DoHIPProbeStatus{{
				IP: activeIPv4, Source: "dns", Result: "ok",
			}},
		},
	}
	discoveryCalls := 0
	builder := &smartHostsBuilder{
		dataDir:             dataDir,
		runtime:             runtime,
		manager:             manager,
		client:              client,
		sourceSpecsOverride: specs,
		warmedResolversFunc: func(*Snapshot) ([]*UpstreamRuntime, error) {
			return []*UpstreamRuntime{warmedResolver}, nil
		},
		discoverCandidatesFunc: func(_ context.Context, domains []string, resolvers []*UpstreamRuntime) (map[string][]string, int, error) {
			discoveryCalls++
			if len(domains) != len(sourceCatalogDomains) || len(resolvers) != 1 ||
				resolvers[0].cfg.ID != activeServerID {
				return nil, 0, errors.New("Builder prewarm did not use the ready DoH pool and full catalog")
			}
			// Model a real, completed prewarm where every domain was attempted
			// but none passed DNS + pinned HTTPS validation. Only this case may
			// legitimately publish the ten sentinel rows.
			return map[string][]string{}, len(domains), nil
		},
	}
	builder.runCycle(context.Background(), smartHostsSourceModeMultiSource)

	statusAfterBuild := manager.status()
	if discoveryCalls != 1 || statusAfterBuild.SourceDomains != len(sourceCatalogDomains) ||
		statusAfterBuild.SourceIPv4Candidates != 0 ||
		statusAfterBuild.CacheDomains != 0 || statusAfterBuild.CacheIPv4 != 0 {
		t.Fatalf("Builder did not publish the 10-row sentinel-only Source after an actual ready-pool prewarm: calls=%d status=%+v", discoveryCalls, statusAfterBuild)
	}

	sourceBytes, err := os.ReadFile(filepath.Join(dataDir, smartHostsSourceFile))
	if err != nil {
		t.Fatal(err)
	}
	sourceText := string(sourceBytes)
	for _, domain := range sourceCatalogDomains {
		if !strings.Contains(sourceText, "0.0.0.0 "+domain+"\n") {
			t.Fatalf("Builder Source is missing sentinel row for %s", domain)
		}
	}
	if got := strings.Count(sourceText, "0.0.0.0 "); got != len(sourceCatalogDomains) {
		t.Fatalf("Builder Source has %d sentinel rows, want %d", got, len(sourceCatalogDomains))
	}
	if strings.Contains(sourceText, "previous.example") {
		t.Fatalf("superseded domain leaked into Builder Source: %s", sourceText)
	}

	// Establish the same current global ActiveDoH/SmartDNS identity reported by
	// the production VPS snapshot.
	var probeMu sync.Mutex
	if !runtime.runActiveDoHSelectionWithProbe(context.Background(), sdProbe(
		// The health-check website A address is deliberately different from the
		// selected DoH endpoint; DNS fallback must return the endpoint address.
		map[string]sdPlan{activeServerID: sdGreen("93.184.216.34")}, &probeMu,
	)) {
		t.Fatal("test fixture did not establish the ActiveDoH/SmartDNS selection")
	}
	identity, ok := runtime.smartDNSFallbackIdentity(snapshot)
	if !ok {
		t.Fatal("test fixture did not publish a current IPv4 SmartDNS identity")
	}
	if identity.ServerID != activeServerID || identity.IPv4 != activeIPv4 ||
		identity.IPv4 == "93.184.216.34" ||
		identity.ActiveDoHGeneration != activeGeneration || identity.SelectionGeneration != 1 {
		t.Fatalf("fixture identity does not match observed VPS identity: %+v", identity)
	}

	// Simulate 34 distinct client A QNAMEs copied from the typed fallback snapshot.
	// They are deliberately outside the ten-row Source excerpt: fallback is
	// available even when a QNAME has no Builder candidate or Source membership.
	unlistedQueryCount := 0
	for _, domain := range observedDomains {
		if _, listed := manager.source.domains[domain]; listed {
			t.Fatalf("fallback QNAME %s unexpectedly appears in Builder Source", domain)
		}
		unlistedQueryCount++
		response := runtime.handleDNS(makeDNSQuery(domain, 1))
		if dnsRCode(response) != 0 {
			t.Fatalf("client A query for %s returned DNS RCODE %d, want NOERROR", domain, dnsRCode(response))
		}
		addresses, parseErr := parseARecords(response)
		if parseErr != nil {
			t.Fatalf("parse client A response for %s: %v", domain, parseErr)
		}
		if len(addresses) != 1 || addresses[0] != identity.IPv4 {
			t.Fatalf("client query for %s received %v, want active endpoint IPv4 %s", domain, addresses, identity.IPv4)
		}
	}

	// The panel reads the confirmed base cache only. It remains empty after all
	// 34 requests, although the typed JSON has 34 independent fallback entries.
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

	typedBytes, err := os.ReadFile(filepath.Join(dataDir, smartHostsRuntimeCacheFile))
	if err != nil {
		t.Fatalf("read typed Runtime cache: %v", err)
	}
	base, fallbacks, err := parseSmartHostsRuntimeCache(typedBytes, manager.source)
	if err != nil {
		t.Fatalf("parse typed Runtime cache: %v", err)
	}
	if len(base) != 0 || len(fallbacks) != len(observedDomains) {
		t.Fatalf("want empty base_verified and %d fallback identities: base=%d fallback=%d",
			len(observedDomains), len(base), len(fallbacks))
	}
	for _, domain := range observedDomains {
		fallback, exists := fallbacks[domain]
		if !exists || !fallback.matches(identity) {
			t.Fatalf("fallback identity for %s does not match the active endpoint: %+v", domain, fallback)
		}
	}

	publishedSourceDomains := make([]string, 0, len(manager.source.domains))
	sourceSentinelOnly := len(manager.source.domains) == len(sourceCatalogDomains)
	for domain, candidates := range manager.source.domains {
		publishedSourceDomains = append(publishedSourceDomains, domain)
		if len(candidates) != 0 {
			sourceSentinelOnly = false
		}
	}
	sort.Strings(publishedSourceDomains)

	report := map[string]any{
		"requested_domains":                   observedDomains,
		"requested_dns_queries":               len(observedDomains),
		"client_queries_not_in_source":        unlistedQueryCount,
		"client_answers_from_active_endpoint": len(observedDomains),
		"source_domains":                      publishedSourceDomains,
		"source_ipv4_candidates":              statusAfterBuild.SourceIPv4Candidates,
		"source_contains_sentinel_only":       sourceSentinelOnly,
		"runtime_base_cache_domains":          statusAfterQuery.CacheDomains,
		"runtime_base_cache_ipv4":             statusAfterQuery.CacheIPv4,
		"panel_cache_entries":                 panelEntries,
		"typed_base_verified_entries":         len(base),
		"typed_fallback_entries":              len(fallbacks),
		"active_server_id":                    identity.ServerID,
		"active_doh_generation":               identity.ActiveDoHGeneration,
		"selection_generation":                identity.SelectionGeneration,
		"active_smartdns_ipv4":                identity.IPv4,
		"client_ipv4":                         identity.IPv4,
		"answer_source":                       "smartdns_fallback",
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("SMART_HOSTS_PYTHON_BRIDGE_JSON=%s", encoded)
}

func TestSmartHostsSentinelCatalogDomainUsesActiveSmartDNSFallback(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("0.0.0.0 listed.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error {
		t.Error("sentinel row must not start a base candidate probe")
		return errors.New("unexpected probe for sentinel-only domain")
	})

	runtime, snapshot := sdFixture("primary")
	snapshot.cfg.SmartHostsEnabled = true
	runtime.snapshot.Store(snapshot)
	runtime.smartHosts = manager
	runtime.dnsSem = make(chan struct{}, 1)

	var probeMu sync.Mutex
	if !runtime.runActiveDoHSelectionWithProbe(context.Background(), sdProbe(
		map[string]sdPlan{"primary": sdGreen("93.184.216.34")}, &probeMu,
	)) {
		t.Fatal("fixture did not establish the ActiveDoH/SmartDNS selection")
	}
	identity, ok := runtime.smartDNSFallbackIdentity(snapshot)
	if !ok {
		t.Fatal("fixture did not publish a current SmartDNS endpoint identity")
	}
	if identity.IPv4 != sdEndpointIPv4 {
		t.Fatalf("fallback identity IPv4=%s, want selected DoH endpoint %s", identity.IPv4, sdEndpointIPv4)
	}

	response := runtime.handleDNS(makeDNSQuery("listed.example", 1))
	addresses, err := parseARecords(response)
	if err != nil {
		t.Fatalf("parse sentinel-domain response: %v", err)
	}
	if dnsRCode(response) != 0 || len(addresses) != 1 || addresses[0] != identity.IPv4 {
		t.Fatalf("sentinel-listed client query returned rcode=%d addresses=%v, want active endpoint %s",
			dnsRCode(response), addresses, identity.IPv4)
	}
	if addresses[0] == "93.184.216.34" {
		t.Fatal("client received the health-check website A address instead of the DoH endpoint IP")
	}

	status := manager.status()
	if status.CacheDomains != 0 || status.CacheIPv4 != 0 {
		t.Fatalf("sentinel fallback populated base Runtime cache: %+v", status)
	}
	panelCache, err := readWebUISmartHostsCache(manager.dataDir)
	if err != nil {
		t.Fatalf("read Web UI base-cache projection: %v", err)
	}
	if entries, ok := panelCache["entries"].(int); !ok || entries != 0 {
		t.Fatalf("panel base cache should remain empty, got %#v", panelCache["entries"])
	}
	manager.mu.RLock()
	entry, exists := manager.fallbacks["listed.example"]
	manager.mu.RUnlock()
	if !exists || !entry.matches(identity) {
		t.Fatalf("sentinel-listed QNAME did not receive a current fallback identity: %+v", entry)
	}
}
