package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func smartHostsCacheSnapshot(manager *smartHostsManager, host string) []string {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	return append([]string(nil), manager.cache[host]...)
}

func TestParseSmartHostsSourceNormalizesAndFiltersCandidates(t *testing.T) {
	data := []byte("# hosts comment\n203.0.113.8 ignored-doc.example\n8.8.8.8 Example.COM example.com.\n1.1.1.1 example.com second.example\n10.0.0.1 private.example\n2001:db8::1 ipv6-only.example\n8.8.8.8 Example.COM # inline comment\n")
	source, err := parseSmartHostsSource(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := source.domains["example.com"]; !reflect.DeepEqual(got, []string{"8.8.8.8", "1.1.1.1"}) {
		t.Fatalf("example.com candidates=%v", got)
	}
	if got := source.domains["second.example"]; !reflect.DeepEqual(got, []string{"1.1.1.1"}) {
		t.Fatalf("second.example candidates=%v", got)
	}
	for _, host := range []string{"ignored-doc.example", "private.example", "ipv6-only.example"} {
		if candidates, ok := source.domains[host]; !ok || len(candidates) != 0 {
			t.Fatalf("%s should remain in the source domain set without public IPv4 candidates: %v (present=%t)", host, candidates, ok)
		}
	}
	if len(source.hash) != 64 {
		t.Fatalf("normalized source hash length=%d", len(source.hash))
	}
}

func TestParseSmartHostsSourceRejectsBrokenOrEmptySnapshot(t *testing.T) {
	for _, data := range [][]byte{
		nil,
		[]byte("# only a comment\n"),
		[]byte("not-an-ip example.com\n"),
		[]byte("8.8.8.8 invalid_host.example\n"),
		[]byte("8.8.8.8\n"),
	} {
		if _, err := parseSmartHostsSource(data); err == nil {
			t.Errorf("source %q unexpectedly accepted", data)
		}
	}
}

func TestParseSmartHostsCacheOnlyTrustsCurrentSourceCandidates(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 example.com\n1.1.1.1 example.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	cache, err := parseSmartHostsCache([]byte("# cache\nexample.com;8.8.8.8,9.9.9.9\nother.example;1.1.1.1\n"), source)
	if err != nil {
		t.Fatal(err)
	}
	if got := cache["example.com"]; !reflect.DeepEqual(got, []string{"8.8.8.8"}) {
		t.Fatalf("trusted cache addresses=%v", got)
	}
	if _, exists := cache["other.example"]; exists {
		t.Fatal("cache entry for a host outside the active source was trusted")
	}
}

func newEnabledSmartHostsForTest(t *testing.T, source smartHostsSource, probe func(context.Context, string, string) error) *smartHostsManager {
	t.Helper()
	manager := newSmartHostsManager(t.TempDir())
	manager.enabled = true
	manager.generation = 1
	manager.sourceGeneration = 1
	manager.ctx, manager.cancel = context.WithCancel(context.Background())
	manager.source = source
	manager.cache = map[string][]string{}
	manager.operations = map[string]*smartHostsOperation{}
	manager.negative = map[string]time.Time{}
	manager.probe = probe
	t.Cleanup(manager.stop)
	return manager
}

func TestSmartHostsCoalescesDomainChecksAndCachesOnlyVerifiedIPs(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 example.com\n1.1.1.1 example.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var calls atomic.Int32
	manager := newEnabledSmartHostsForTest(t, source, func(ctx context.Context, ip, host string) error {
		calls.Add(1)
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		if ip == "8.8.8.8" {
			return nil
		}
		return errors.New("simulated HTTPS failure")
	})

	type result struct {
		addresses []string
		ok        bool
	}
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() {
			addresses, _, ok := manager.resolveA("EXAMPLE.com.")
			results <- result{addresses: addresses, ok: ok}
		}()
	}
	deadline := time.Now().Add(time.Second)
	for calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("candidate probes started=%d, want 2 parallel candidate probes", got)
	}
	close(release)
	for i := 0; i < 2; i++ {
		got := <-results
		if !got.ok || !reflect.DeepEqual(got.addresses, []string{"8.8.8.8"}) {
			t.Fatalf("coalesced result=%+v", got)
		}
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("same-domain concurrent requests started %d probes, want exactly 2", got)
	}
	if got := smartHostsCacheSnapshot(manager, "example.com"); !reflect.DeepEqual(got, []string{"8.8.8.8"}) {
		t.Fatalf("verified cache=%v", got)
	}
	cacheBytes, err := os.ReadFile(filepath.Join(manager.dataDir, smartHostsCacheFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cacheBytes), "example.com;8.8.8.8") || strings.Contains(string(cacheBytes), "1.1.1.1") {
		t.Fatalf("cache file contains unexpected candidates: %s", cacheBytes)
	}
}

func TestSmartHostsWaitBudgetFallsBackButAllowsBackgroundCacheFill(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 example.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	manager := newEnabledSmartHostsForTest(t, source, func(ctx context.Context, ip, host string) error {
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})

	started := time.Now()
	addresses, _, ok := manager.resolveA("example.com")
	if ok || len(addresses) != 0 {
		t.Fatalf("first lookup should fall back before the delayed probe completes: addresses=%v ok=%t", addresses, ok)
	}
	if elapsed := time.Since(started); elapsed < smartHostsWaitBudget-100*time.Millisecond || elapsed > smartHostsWaitBudget+400*time.Millisecond {
		t.Fatalf("wait budget elapsed=%s, want approximately %s", elapsed, smartHostsWaitBudget)
	}
	close(release)
	deadline := time.Now().Add(time.Second)
	for len(smartHostsCacheSnapshot(manager, "example.com")) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := smartHostsCacheSnapshot(manager, "example.com"); !reflect.DeepEqual(got, []string{"8.8.8.8"}) {
		t.Fatalf("background verification did not fill cache: %v", got)
	}
}

func TestSmartHostsDisableCancelsPendingProbeAndBlocksLatePublication(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 example.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	manager := newEnabledSmartHostsForTest(t, source, func(ctx context.Context, ip, host string) error {
		close(entered)
		<-ctx.Done()
		return nil
	})
	waiter := make(chan struct{})
	go func() {
		defer close(waiter)
		_, _, _ = manager.resolveA("example.com")
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("probe did not start")
	}
	manager.setEnabled(false)
	select {
	case <-waiter:
	case <-time.After(time.Second):
		t.Fatal("DNS waiter did not leave after feature disable")
	}
	if got := smartHostsCacheSnapshot(manager, "example.com"); len(got) != 0 {
		t.Fatalf("late result was published after disable: %v", got)
	}
	if manager.enabled {
		t.Fatal("manager remains enabled after disable")
	}
}

func TestSmartHostsAAAAIsSuppressedOnlyWhileFeatureIsEnabled(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 remote.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	query := makeDNSQuery("remote.example", 28)
	response, matched := manager.aaaaResponse(query, "remote.example", nil)
	if !matched || dnsRCode(response) != 0 || dnsAnswerCount(response) != 0 {
		t.Fatalf("source AAAA response matched=%t rcode=%d answers=%d", matched, dnsRCode(response), dnsAnswerCount(response))
	}
	manager.setEnabled(false)
	if _, matched := manager.aaaaResponse(query, "remote.example", nil); matched {
		t.Fatal("dynamic AAAA suppression remained active after disable")
	}
}

func TestSmartHostsAAAASuppressionOverridesManualIPv6OnlyWhenEnabled(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 remote.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	query := makeDNSQuery("manual.example", 28)
	hosts := map[string]LocalHost{"manual.example": {IPv6: []string{"2001:4860:4860::8888"}}}
	response, matched := manager.aaaaResponse(query, "manual.example", hosts)
	if !matched || dnsRCode(response) != 0 || dnsAnswerCount(response) != 0 {
		t.Fatalf("manual AAAA suppression matched=%t rcode=%d answers=%d", matched, dnsRCode(response), dnsAnswerCount(response))
	}
	manager.setEnabled(false)
	response, matched = localHostsResponse(query, "manual.example", 28, hosts)
	if !matched || dnsRCode(response) != 0 || dnsAnswerCount(response) != 1 {
		t.Fatalf("manual AAAA after disable matched=%t rcode=%d answers=%d", matched, dnsRCode(response), dnsAnswerCount(response))
	}
}

func TestSmartHostsConfigDefaultsOffWhenFieldIsMissingAndWebUIEditRoundTrips(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	encoded, err := json.Marshal(defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	withoutField := strings.Replace(string(encoded), ",\"smart_hosts_enabled\":false", "", 1)
	withoutField = strings.Replace(withoutField, "\"smart_hosts_enabled\":false,", "", 1)
	if strings.Contains(withoutField, "smart_hosts_enabled") {
		t.Fatal("test fixture unexpectedly retains smart_hosts_enabled")
	}
	if err := os.WriteFile(configPath, []byte(withoutField), 0600); err != nil {
		t.Fatal(err)
	}
	config, err := loadConfigNoCreate(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if config.SmartHostsEnabled {
		t.Fatal("missing smart_hosts_enabled field must default to false")
	}

	webDir := newTestWebUIData(t)
	view, err := readWebUIConfig(webDir)
	if err != nil {
		t.Fatal(err)
	}
	if view.SmartHostsEnabled == nil || *view.SmartHostsEnabled {
		t.Fatalf("Web UI did not expose disabled default: %+v", view.SmartHostsEnabled)
	}
	enabled := true
	view.SmartHostsEnabled = &enabled
	if restart, err := saveWebUIConfig(webDir, view); err != nil || restart {
		t.Fatalf("Smart Hosts config save restart=%t err=%v; toggle must hot reload", restart, err)
	}
	saved, err := loadConfigNoCreate(filepath.Join(webDir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !saved.SmartHostsEnabled {
		t.Fatal("Web UI did not persist smart_hosts_enabled")
	}
}
