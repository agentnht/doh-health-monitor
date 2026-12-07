package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

func smartHostsCacheSnapshot(manager *smartHostsManager, host string) []string {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	return append([]string(nil), manager.cache[host]...)
}

func TestSmartHostsManagerDefaultsToBuilderOwnedRefresh(t *testing.T) {
	manager := newSmartHostsManager(t.TempDir())
	if manager.externalRefresh {
		t.Fatal("legacy URL polling must remain opt-in; production source ownership belongs to Builder")
	}
}

func TestValidateSmartHostsSourceURLRequiresSafeHTTPSURL(t *testing.T) {
	for _, raw := range []string{
		"http://example.com/hosts",
		"file:///etc/hosts",
		"https://user:pass@example.com/hosts",
		"https://example.com/hosts#fragment",
		"https://",
	} {
		if err := validateSmartHostsSourceURL(raw); err == nil {
			t.Errorf("unsafe URL %q unexpectedly accepted", raw)
		}
	}
	if err := validateSmartHostsSourceURL(smartHostsSourceURL); err != nil {
		t.Fatalf("default source URL rejected: %v", err)
	}
}

func TestSmartHostsSourceURLChangeClearsPreviousSnapshots(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, smartHostsSourceFile), []byte("8.8.8.8 old.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, smartHostsCacheFile), []byte("# hostname;ipv4[,ipv4...]\nold.example;8.8.8.8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manager := newSmartHostsManager(dir)
	newURL := "https://example.net/new/smart.hosts"
	if err := manager.setSourceURL(newURL); err != nil {
		t.Fatal(err)
	}
	if manager.sourceURL != newURL {
		t.Fatalf("source URL=%q, want %q", manager.sourceURL, newURL)
	}
	sourceBytes, err := os.ReadFile(filepath.Join(dir, smartHostsSourceFile))
	if err != nil {
		t.Fatal(err)
	}
	if len(sourceBytes) != 0 {
		t.Fatalf("old source snapshot was not cleared: %q", sourceBytes)
	}
	cacheBytes, err := os.ReadFile(filepath.Join(dir, smartHostsCacheFile))
	if err != nil {
		t.Fatal(err)
	}
	cache, err := parseSmartHostsCache(cacheBytes, smartHostsSource{domains: map[string][]string{}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cache) != 0 {
		t.Fatalf("old verified cache was not cleared: %+v", cache)
	}
}

func TestParseSmartHostsSourceNormalizesAndFiltersCandidates(t *testing.T) {
	data := []byte("# hosts comment\n203.0.113.8 ignored-doc.example\n8.8.8.8 Example.COM example.com.\n1.1.1.1 example.com second.example\n10.0.0.1 private.example\n2001:db8::1 ipv6-only.example\n8.8.8.8 Example.COM # inline comment\n")
	source, err := parseSmartHostsSource(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := source.domains["example.com"]; !reflect.DeepEqual(got, []string{"1.1.1.1", "8.8.8.8"}) {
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

func TestSmartHostsPeriodicCacheRefreshUpdatesCacheWithoutChangingSource(t *testing.T) {
	rawSource := []byte("8.8.8.8 example.com\n1.1.1.1 example.com\n")
	source, err := parseSmartHostsSource(rawSource)
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(_ context.Context, ip, host string) error {
		if host != "example.com" {
			return errors.New("unexpected hostname")
		}
		if ip == "8.8.8.8" {
			return nil
		}
		return errors.New("candidate is no longer reachable")
	})
	manager.cache = map[string][]string{"example.com": {"8.8.8.8", "1.1.1.1"}}
	sourcePath := filepath.Join(manager.dataDir, smartHostsSourceFile)
	cachePath := filepath.Join(manager.dataDir, smartHostsCacheFile)
	if err := writeAtomicFile(sourcePath, rawSource, 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(cachePath, serializeSmartHostsCache(manager.cache), 0600); err != nil {
		t.Fatal(err)
	}

	manager.refreshVerifiedCache(manager.ctx, manager.generation)

	manager.mu.RLock()
	gotCache := append([]string(nil), manager.cache["example.com"]...)
	gotSource := append([]string(nil), manager.source.domains["example.com"]...)
	failedState := manager.probeStates[smartHostsProbeKey{host: "example.com", ip: "1.1.1.1"}]
	manager.mu.RUnlock()
	if !reflect.DeepEqual(gotCache, []string{"8.8.8.8"}) {
		t.Fatalf("Runtime cache=%v, want only the reachable IP", gotCache)
	}
	if !reflect.DeepEqual(gotSource, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Fatalf("Builder source candidates changed during cache-only refresh: %v", gotSource)
	}
	if failedState.verified || failedState.consecutiveFailures != 1 || failedState.nextProbeAt.IsZero() {
		t.Fatalf("failed candidate retry state was not retained: %+v", failedState)
	}

	sourceAfter, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sourceAfter, rawSource) {
		t.Fatalf("source snapshot was modified by cache-only refresh: %q", sourceAfter)
	}
	cacheAfter, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	parsedCache, err := parseSmartHostsCache(cacheAfter, source)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsedCache["example.com"], []string{"8.8.8.8"}) {
		t.Fatalf("persisted Runtime cache=%v, want only the reachable IP", parsedCache["example.com"])
	}
}

func TestSmartHostsPeriodicCacheRefreshDoesNotPromoteUnrequestedSourceCandidates(t *testing.T) {
	rawSource := []byte("8.8.8.8 queried.example\n1.1.1.1 unqueried.example\n")
	source, err := parseSmartHostsSource(rawSource)
	if err != nil {
		t.Fatal(err)
	}
	var probeCalls atomic.Int32
	manager := newEnabledSmartHostsForTest(t, source, func(_ context.Context, ip, host string) error {
		probeCalls.Add(1)
		if ip != "8.8.8.8" || host != "queried.example" {
			return errors.New("periodic refresh touched a pair that no client requested")
		}
		return nil
	})
	manager.cache = map[string][]string{"queried.example": {"8.8.8.8"}}
	sourcePath := filepath.Join(manager.dataDir, smartHostsSourceFile)
	cachePath := filepath.Join(manager.dataDir, smartHostsCacheFile)
	if err := writeAtomicFile(sourcePath, rawSource, 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(cachePath, serializeSmartHostsCache(manager.cache), 0600); err != nil {
		t.Fatal(err)
	}

	manager.refreshVerifiedCache(manager.ctx, manager.generation)

	if got := probeCalls.Load(); got != 1 {
		t.Fatalf("periodic refresh probed %d pairs, want only the one already in Runtime cache", got)
	}
	if got := smartHostsCacheSnapshot(manager, "queried.example"); !reflect.DeepEqual(got, []string{"8.8.8.8"}) {
		t.Fatalf("queried domain cache changed unexpectedly: %v", got)
	}
	if got := smartHostsCacheSnapshot(manager, "unqueried.example"); len(got) != 0 {
		t.Fatalf("periodic refresh promoted an unrequested source candidate into cache: %v", got)
	}
	if status := manager.status(); status.SourceDomains != 2 || status.SourceIPv4Candidates != 2 ||
		status.CacheDomains != 1 || status.CacheIPv4 != 1 {
		t.Fatalf("periodic cache refresh changed the source/cache separation: %+v", status)
	}

	sourceAfter, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sourceAfter, rawSource) {
		t.Fatalf("periodic refresh modified Builder source: %q", sourceAfter)
	}
}

func TestSmartHostsPeriodicCacheRefreshKeepsPreviousCacheWhenAllCandidatesFail(t *testing.T) {
	rawSource := []byte("8.8.8.8 example.com\n1.1.1.1 example.com\n")
	source, err := parseSmartHostsSource(rawSource)
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error {
		return errors.New("temporary network outage")
	})
	manager.cache = map[string][]string{"example.com": {"8.8.8.8", "1.1.1.1"}}
	sourcePath := filepath.Join(manager.dataDir, smartHostsSourceFile)
	cachePath := filepath.Join(manager.dataDir, smartHostsCacheFile)
	if err := writeAtomicFile(sourcePath, rawSource, 0600); err != nil {
		t.Fatal(err)
	}
	cacheBefore := serializeSmartHostsCache(manager.cache)
	if err := writeAtomicFile(cachePath, cacheBefore, 0600); err != nil {
		t.Fatal(err)
	}

	manager.refreshVerifiedCache(manager.ctx, manager.generation)

	if got := smartHostsCacheSnapshot(manager, "example.com"); !reflect.DeepEqual(got, []string{"8.8.8.8", "1.1.1.1"}) {
		t.Fatalf("previous cache was lost during a fully unsuccessful sweep: %v", got)
	}
	cacheAfter, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cacheAfter, cacheBefore) {
		t.Fatalf("persisted cache changed after a fully unsuccessful sweep: before=%q after=%q", cacheBefore, cacheAfter)
	}
	sourceAfter, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sourceAfter, rawSource) {
		t.Fatalf("source snapshot changed after failed cache refresh: %q", sourceAfter)
	}
}

func TestSmartHostsRetryBackoffMatchesActiveDoH(t *testing.T) {
	want := []time.Duration{
		15 * time.Second,
		30 * time.Second,
		60 * time.Second,
		120 * time.Second,
		240 * time.Second,
		5 * time.Minute,
	}
	for failures, expected := range want {
		if got := activeDoHRetryDelay(failures + 1); got != expected {
			t.Fatalf("failure %d retry delay=%s, want %s", failures+1, got, expected)
		}
	}
}

func TestSmartHostsRetriesFailedCandidateIndependentlyAndCachesRecovery(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 example.com\n1.1.1.1 example.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	var firstCalls atomic.Int32
	var secondCalls atomic.Int32
	manager := newEnabledSmartHostsForTest(t, source, func(_ context.Context, ip, _ string) error {
		switch ip {
		case "8.8.8.8":
			firstCalls.Add(1)
			return nil
		case "1.1.1.1":
			if secondCalls.Add(1) == 1 {
				return errors.New("temporary HTTPS failure")
			}
			return nil
		default:
			return errors.New("unexpected candidate")
		}
	})

	addresses, _, ok := manager.resolveA("example.com")
	if !ok || !reflect.DeepEqual(addresses, []string{"8.8.8.8"}) {
		t.Fatalf("initial verified addresses=%v ok=%t, want only 8.8.8.8", addresses, ok)
	}
	key := smartHostsProbeKey{host: "example.com", ip: "1.1.1.1"}
	deadline := time.Now().Add(time.Second)
	for {
		manager.mu.RLock()
		_, recorded := manager.probeStates[key]
		active := manager.operations["example.com"] != nil
		manager.mu.RUnlock()
		if recorded && !active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("initial candidate checks did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
	manager.mu.RLock()
	failed := manager.probeStates[key]
	manager.mu.RUnlock()
	if failed.verified || failed.consecutiveFailures != 1 || failed.lastChecked.IsZero() ||
		!failed.nextProbeAt.After(time.Now()) {
		t.Fatalf("failed candidate state was not recorded independently: %+v", failed)
	}

	// A query during the cooldown still gets the healthy first IP and must not
	// trigger another request for the failed second IP.
	addresses, _, ok = manager.resolveA("example.com")
	if !ok || !reflect.DeepEqual(addresses, []string{"8.8.8.8"}) {
		t.Fatalf("healthy cached address during cooldown=%v ok=%t", addresses, ok)
	}
	if got := secondCalls.Load(); got != 1 {
		t.Fatalf("failed candidate probed during cooldown: calls=%d, want 1", got)
	}

	// Simulate the retry deadline passing; the next client request should retry
	// only the failed IP, without rechecking the still-fresh first IP.
	manager.mu.Lock()
	failed = manager.probeStates[key]
	failed.nextProbeAt = time.Now().Add(-time.Second)
	manager.probeStates[key] = failed
	manager.mu.Unlock()
	addresses, _, ok = manager.resolveA("example.com")
	if !ok || !reflect.DeepEqual(addresses, []string{"8.8.8.8"}) {
		t.Fatalf("answer while second candidate retries=%v ok=%t", addresses, ok)
	}

	deadline = time.Now().Add(time.Second)
	for {
		cached := smartHostsCacheSnapshot(manager, "example.com")
		if reflect.DeepEqual(cached, []string{"1.1.1.1", "8.8.8.8"}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recovered candidate was not added to cache: %v", cached)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if firstCalls.Load() != 1 || secondCalls.Load() != 2 {
		t.Fatalf("per-IP probe counts first=%d second=%d, want 1/2", firstCalls.Load(), secondCalls.Load())
	}
	addresses, _, ok = manager.resolveA("example.com")
	if !ok || !reflect.DeepEqual(addresses, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Fatalf("cache after recovery=%v ok=%t", addresses, ok)
	}
	if firstCalls.Load() != 1 || secondCalls.Load() != 2 {
		t.Fatal("fresh verified addresses were probed again before their success interval elapsed")
	}
}

func TestSmartHostsRevalidatesOnlyRequestedDomainAndNeverServesExpiredIP(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 first.example\n1.1.1.1 second.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	manager := newEnabledSmartHostsForTest(t, source, func(_ context.Context, ip, host string) error {
		calls.Add(1)
		if ip != "8.8.8.8" || host != "first.example" {
			t.Errorf("unexpected probe %s/%s; unrequested domains must not be scanned", host, ip)
		}
		return nil
	})
	manager.mu.Lock()
	manager.cache = map[string][]string{
		"first.example":  {"8.8.8.8"},
		"second.example": {"1.1.1.1"},
	}
	manager.probeStates[smartHostsProbeKey{host: "first.example", ip: "8.8.8.8"}] = smartHostsProbeState{
		lastChecked: time.Now().Add(-smartHostsSuccessRecheckInterval),
		nextProbeAt: time.Now().Add(-time.Second),
		verified:    true,
	}
	manager.probeStates[smartHostsProbeKey{host: "second.example", ip: "1.1.1.1"}] = smartHostsProbeState{
		lastChecked: time.Now(),
		nextProbeAt: time.Now().Add(time.Hour),
		verified:    true,
	}
	manager.mu.Unlock()

	addresses, _, ok := manager.resolveA("first.example")
	if !ok || !reflect.DeepEqual(addresses, []string{"8.8.8.8"}) {
		t.Fatalf("revalidated first-domain answer=%v ok=%t", addresses, ok)
	}
	if calls.Load() != 1 {
		t.Fatalf("probe calls=%d, want only first.example", calls.Load())
	}
	if got := smartHostsCacheSnapshot(manager, "second.example"); !reflect.DeepEqual(got, []string{"1.1.1.1"}) {
		t.Fatalf("unrequested second domain cache changed: %v", got)
	}
}

func TestSmartHostsFailedRevalidationRemovesPersistedAddressAndSchedulesRetry(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 example.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error {
		return errors.New("simulated HTTPS failure")
	})
	manager.cache["example.com"] = []string{"8.8.8.8"}
	manager.probeStates[smartHostsProbeKey{host: "example.com", ip: "8.8.8.8"}] = smartHostsProbeState{
		lastChecked: time.Now().Add(-smartHostsSuccessRecheckInterval),
		nextProbeAt: time.Now().Add(-time.Second),
		verified:    true,
	}

	addresses, _, ok := manager.resolveA("example.com")
	if ok || len(addresses) != 0 {
		t.Fatalf("expired failed address was returned to DNS: %v ok=%t", addresses, ok)
	}
	if got := smartHostsCacheSnapshot(manager, "example.com"); len(got) != 0 {
		t.Fatalf("failed address remained in runtime cache: %v", got)
	}
	manager.flushRuntimeCachePersistence()
	cacheBytes, err := os.ReadFile(filepath.Join(manager.dataDir, smartHostsCacheFile))
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := parseSmartHostsCache(cacheBytes, source)
	if err != nil {
		t.Fatal(err)
	}
	if len(persisted["example.com"]) != 0 {
		t.Fatalf("failed address remained in persisted cache: %v", persisted["example.com"])
	}
	state := manager.probeStates[smartHostsProbeKey{host: "example.com", ip: "8.8.8.8"}]
	if state.verified || state.consecutiveFailures != 1 || !state.nextProbeAt.After(time.Now()) {
		t.Fatalf("failure state/backoff not retained: %+v", state)
	}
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
	manager.flushRuntimeCachePersistence()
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

func TestNextSmartHostsRefreshUsesFixedUTCPlusThreeBoundaries(t *testing.T) {
	location := time.FixedZone("UTC+03:00", 3*60*60)
	cases := []struct {
		name string
		now  time.Time
		want time.Time
	}{
		{
			name: "midnight advances to three",
			now:  time.Date(2026, 12, 3, 0, 0, 0, 0, location),
			want: time.Date(2026, 12, 3, 3, 0, 0, 0, location),
		},
		{
			name: "before boundary",
			now:  time.Date(2026, 12, 3, 2, 59, 59, 0, location),
			want: time.Date(2026, 12, 3, 3, 0, 0, 0, location),
		},
		{
			name: "exact evening boundary advances next day",
			now:  time.Date(2026, 12, 3, 21, 0, 0, 0, location),
			want: time.Date(2026, 12, 4, 0, 0, 0, 0, location),
		},
		{
			name: "late night advances next day",
			now:  time.Date(2026, 12, 3, 23, 59, 59, 0, location),
			want: time.Date(2026, 12, 4, 0, 0, 0, 0, location),
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := nextSmartHostsRefresh(test.now); !got.Equal(test.want) {
				t.Fatalf("nextSmartHostsRefresh(%s)=%s, want %s", test.now, got, test.want)
			}
		})
	}
}

func TestSmartHostsRefresh304AndIdenticalSourcePreserveVerifiedCache(t *testing.T) {
	rawSource := []byte("8.8.8.8 example.com\n")
	source, err := parseSmartHostsSource(rawSource)
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	manager.mu.Lock()
	manager.etag = `"v1"`
	manager.cache = map[string][]string{"example.com": {"8.8.8.8"}}
	manager.mu.Unlock()
	cacheBefore := serializeSmartHostsCache(map[string][]string{"example.com": {"8.8.8.8"}})
	cachePath := filepath.Join(manager.dataDir, smartHostsCacheFile)
	if err := writeAtomicFile(cachePath, cacheBefore, 0600); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	var conditionalHeaderOK atomic.Bool
	conditionalHeaderOK.Store(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != `"v1"` {
			conditionalHeaderOK.Store(false)
		}
		if calls.Add(1) == 1 {
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v2"`)
		_, _ = w.Write([]byte("# formatting-only change\n8.8.8.8 example.com\n"))
	}))
	defer server.Close()
	manager.sourceURL = server.URL

	manager.refresh(manager.ctx, manager.generation)
	if got := manager.status(); got.LastSuccess.IsZero() || got.LastError != "" {
		t.Fatalf("HTTP 304 did not record successful refresh: %+v", got)
	}
	manager.refresh(manager.ctx, manager.generation)
	if calls.Load() != 2 || !conditionalHeaderOK.Load() {
		t.Fatalf("source requests=%d conditional headers valid=%t", calls.Load(), conditionalHeaderOK.Load())
	}
	if got := smartHostsCacheSnapshot(manager, "example.com"); !reflect.DeepEqual(got, []string{"8.8.8.8"}) {
		t.Fatalf("verified cache was cleared for an identical normalized source: %v", got)
	}
	cacheAfter, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(cacheAfter) != string(cacheBefore) {
		t.Fatalf("cache file changed for HTTP 304 or identical source: before=%q after=%q", cacheBefore, cacheAfter)
	}
	if got := manager.status().SourceSHA256; got != source.hash {
		t.Fatalf("source SHA changed for identical normalized content: got %s want %s", got, source.hash)
	}
	manager.mu.RLock()
	etag := manager.etag
	manager.mu.RUnlock()
	if etag != `"v2"` {
		t.Fatalf("updated ETag=%q, want v2", etag)
	}
}

func TestSmartHostsRefreshFailureRetainsSourceAndVerifiedCache(t *testing.T) {
	rawSource := []byte("8.8.8.8 example.com\n")
	source, err := parseSmartHostsSource(rawSource)
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	manager.cache = map[string][]string{"example.com": {"8.8.8.8"}}
	cacheBefore := serializeSmartHostsCache(manager.cache)
	if err := writeAtomicFile(filepath.Join(manager.dataDir, smartHostsCacheFile), cacheBefore, 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()
	manager.sourceURL = server.URL

	manager.refresh(manager.ctx, manager.generation)
	status := manager.status()
	if status.SourceSHA256 != source.hash || status.LastError != "source returned an unsuccessful HTTP status" {
		t.Fatalf("failed refresh changed source state or exposed raw error: %+v", status)
	}
	if status.LastAttempt.IsZero() {
		t.Fatal("failed refresh did not record the attempt time")
	}
	if got := smartHostsCacheSnapshot(manager, "example.com"); !reflect.DeepEqual(got, []string{"8.8.8.8"}) {
		t.Fatalf("verified cache lost after refresh error: %v", got)
	}
	cacheAfter, err := os.ReadFile(filepath.Join(manager.dataDir, smartHostsCacheFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(cacheAfter) != string(cacheBefore) {
		t.Fatal("persisted verified cache changed after source refresh error")
	}
	if strings.Contains(status.LastError, server.URL) || strings.Contains(status.LastError, manager.dataDir) {
		t.Fatalf("status exposed transport details or local paths: %q", status.LastError)
	}
}

func TestSmartHostsStartRestoresPersistedSourceAndCacheBeforeRefreshFailure(t *testing.T) {
	dataDir := t.TempDir()
	rawSource := []byte("8.8.8.8 restored.example\n")
	source, err := parseSmartHostsSource(rawSource)
	if err != nil {
		t.Fatal(err)
	}
	cache := map[string][]string{"restored.example": {"8.8.8.8"}}
	if err := writeAtomicFile(filepath.Join(dataDir, smartHostsSourceFile), rawSource, 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(filepath.Join(dataDir, smartHostsCacheFile), serializeSmartHostsCache(cache), 0600); err != nil {
		t.Fatal(err)
	}
	requestSeen := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requestSeen <- struct{}{}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	manager := newSmartHostsManager(dataDir)
	manager.sourceURL = server.URL
	manager.setExternalRefresh(true) // explicitly exercise the legacy URL-poller mode
	manager.start()
	t.Cleanup(manager.stop)
	select {
	case <-requestSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("immediate source refresh did not run after enabling")
	}

	deadline := time.Now().Add(2 * time.Second)
	for manager.status().LastError == "" && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	status := manager.status()
	if !status.Enabled || status.SourceSHA256 != source.hash || status.CacheDomains != 1 || status.CacheIPv4 != 1 {
		t.Fatalf("persisted source/cache were not restored before failed refresh: %+v", status)
	}
	if got := smartHostsCacheSnapshot(manager, "restored.example"); !reflect.DeepEqual(got, []string{"8.8.8.8"}) {
		t.Fatalf("restored cache=%v", got)
	}
	if status.LastError != "source returned an unsuccessful HTTP status" {
		t.Fatalf("refresh error status=%q", status.LastError)
	}
}

func TestSmartHostsSourceUpdateRollsBackWhenCacheResetFails(t *testing.T) {
	dataDir := t.TempDir()
	oldRaw := []byte("8.8.8.8 old.example\n")
	newRaw := []byte("1.1.1.1 new.example\n")
	oldSource, err := parseSmartHostsSource(oldRaw)
	if err != nil {
		t.Fatal(err)
	}
	newSource, err := parseSmartHostsSource(newRaw)
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, oldSource, func(context.Context, string, string) error { return nil })
	manager.dataDir = dataDir
	manager.cache = map[string][]string{"old.example": {"8.8.8.8"}}
	sourcePath := filepath.Join(dataDir, smartHostsSourceFile)
	if err := writeAtomicFile(sourcePath, oldRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dataDir, smartHostsCacheFile), 0700); err != nil {
		t.Fatal(err)
	}

	manager.publishSource(manager.ctx, manager.generation, newSource, newRaw, `"v2"`)
	persisted, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(persisted) != string(oldRaw) {
		t.Fatalf("source snapshot was not rolled back: %q", persisted)
	}
	if manager.status().SourceSHA256 != oldSource.hash || manager.status().LastError != "could not clear verified cache; source update rolled back" {
		t.Fatalf("failed source/cache transaction changed active state: %+v", manager.status())
	}
	if got := smartHostsCacheSnapshot(manager, "old.example"); !reflect.DeepEqual(got, []string{"8.8.8.8"}) {
		t.Fatalf("in-memory verified cache changed after rollback: %v", got)
	}
}

func TestSmartHostsProbeSemaphoreBoundsConcurrentDomains(t *testing.T) {
	const domainCount = smartHostsMaxProbeWorkers + 8
	var sourceText strings.Builder
	hosts := make([]string, 0, domainCount)
	for index := 0; index < domainCount; index++ {
		host := "host-" + strconv.Itoa(index) + ".example"
		hosts = append(hosts, host)
		sourceText.WriteString("8.8.8.8 ")
		sourceText.WriteString(host)
		sourceText.WriteByte('\n')
	}
	source, err := parseSmartHostsSource([]byte(sourceText.String()))
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	started := make(chan struct{}, domainCount)
	var active atomic.Int32
	var maximum atomic.Int32
	manager := newEnabledSmartHostsForTest(t, source, func(ctx context.Context, _, _ string) error {
		current := active.Add(1)
		for current > maximum.Load() && !maximum.CompareAndSwap(maximum.Load(), current) {
		}
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			active.Add(-1)
			return ctx.Err()
		}
		active.Add(-1)
		return nil
	})

	results := make(chan bool, domainCount)
	for _, host := range hosts {
		host := host
		go func() {
			addresses, _, ok := manager.resolveA(host)
			results <- ok && len(addresses) == 1 && addresses[0] == "8.8.8.8"
		}()
	}
	for index := 0; index < smartHostsMaxProbeWorkers; index++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatalf("only %d probes started before timeout", index)
		}
	}
	if got := maximum.Load(); got != smartHostsMaxProbeWorkers {
		t.Fatalf("observed concurrent probes=%d, want semaphore capacity %d", got, smartHostsMaxProbeWorkers)
	}
	close(release)
	for index := 0; index < domainCount; index++ {
		select {
		case ok := <-results:
			if !ok {
				t.Fatalf("domain lookup %d did not receive its verified address", index)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("domain lookup did not finish after releasing probes")
		}
	}
	if got := maximum.Load(); got > smartHostsMaxProbeWorkers {
		t.Fatalf("global probe concurrency exceeded limit: got %d, limit %d", got, smartHostsMaxProbeWorkers)
	}
}

func TestSmartHostsStatusReportsCountsAndOmitsClientNamesAndPaths(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 private-client-name.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	manager.mu.Lock()
	manager.cache = map[string][]string{"private-client-name.example": {"8.8.8.8"}}
	manager.lastSuccess = time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	manager.lastAttempt = manager.lastSuccess.Add(time.Minute)
	manager.lastError = "source validation failed"
	manager.probeSuccesses = 3
	manager.probeFailures = 2
	manager.operations["internal.example"] = &smartHostsOperation{cancel: func() {}}
	manager.probeSem <- struct{}{}
	manager.mu.Unlock()

	status := manager.status()
	if !status.Enabled || status.SourceDomains != 1 || status.SourceIPv4Candidates != 1 || status.CacheDomains != 1 || status.CacheIPv4 != 1 {
		t.Fatalf("Smart Hosts source/cache metrics incorrect: %+v", status)
	}
	if status.ProbeSuccesses != 3 || status.ProbeFailures != 2 || status.ActiveOperations != 1 || status.ActiveProbes != 1 {
		t.Fatalf("Smart Hosts operation metrics incorrect: %+v", status)
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private-client-name.example") || strings.Contains(string(encoded), manager.dataDir) {
		t.Fatalf("Smart Hosts status leaked client names or local paths: %s", encoded)
	}
}

func TestSmartHostsPinnedHTTPSUsesCandidateIPAndOriginalTLSHost(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(now.UnixNano()),
		DNSNames:              []string{"resolver.example"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	serverCertificate := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: privateKey}
	observed := make(chan [2]string, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observed <- [2]string{r.Host, r.TLS.ServerName}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{serverCertificate}}
	server.StartTLS()
	defer server.Close()

	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := newPinnedHTTPClient("127.0.0.1", "resolver.example", 2*time.Second)
	defer client.CloseIdleConnections()
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.TLSClientConfig == nil {
		t.Fatal("pinned HTTPS client did not expose its TLS transport")
	}
	transport.TLSClientConfig.RootCAs = roots

	request, err := http.NewRequest(http.MethodGet, "https://must-not-resolve.invalid:"+port+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "resolver.example"
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("pinned request failed instead of connecting to candidate IP: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("HTTPS response status=%d, want %d", response.StatusCode, http.StatusNoContent)
	}
	select {
	case got := <-observed:
		if got[0] != "resolver.example" || got[1] != "resolver.example" {
			t.Fatalf("HTTP Host/SNI=%q/%q, want resolver.example/resolver.example", got[0], got[1])
		}
	case <-time.After(time.Second):
		t.Fatal("TLS server did not observe the pinned candidate request")
	}
}

func TestSmartHostsManualLocalAOverrideHasPriorityOverDynamicCache(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 manual.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error {
		t.Fatal("cached dynamic answer should not trigger a new HTTPS probe")
		return nil
	})
	manager.mu.Lock()
	manager.cache = map[string][]string{"manual.example": {"8.8.8.8"}}
	manager.mu.Unlock()

	runtime := &Runtime{
		dnsSem:     make(chan struct{}, 1),
		smartHosts: manager,
	}
	runtime.snapshot.Store(&Snapshot{
		cfg: Config{SmartHostsEnabled: true},
		localHosts: map[string]LocalHost{
			"manual.example": {IPv4: []string{"192.0.2.55"}},
		},
	})
	response := runtime.handleDNS(makeDNSQuery("manual.example", 1))
	addresses, err := parseARecords(response)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(addresses, []string{"192.0.2.55"}) {
		t.Fatalf("manual local-hosts A answer=%v, want manual override [192.0.2.55]", addresses)
	}
}

func TestSmartHostsClientAMissFailsClosedInsteadOfForwardingQNAME(t *testing.T) {
	runtime, snapshot := sdFixture("primary")
	snapshot.cfg.SmartDNSEnabled = false
	snapshot.cfg.SmartHostsEnabled = true
	runtime.snapshot.Store(snapshot)
	runtime.dnsSem = make(chan struct{}, 1)
	runtime.smartHosts = newSmartHostsManager(t.TempDir())

	var forwardCalls atomic.Int32
	runtime.activeDoHForwarder = func(_ context.Context, _ activedoh.Candidate, query []byte, _ time.Duration, _ *activeDoHForwardMetrics) ([]byte, error) {
		forwardCalls.Add(1)
		return smartHostsDNSResponse(query, []string{"142.250.1.1"}), nil
	}

	var probeMu sync.Mutex
	runtime.runActiveDoHSelectionWithProbe(context.Background(), sdProbe(
		map[string]sdPlan{"primary": sdGreen("142.250.1.1")}, &probeMu,
	))
	if _, ok := runtime.activeDoHSelector.Current(time.Now()); !ok {
		t.Fatal("fixture did not establish a healthy ActiveDoH selection")
	}

	// Prove the forwarding seam would return a normal QNAME-specific answer.
	control := runtime.activeDoHDNSResponse(makeDNSQuery("control.example", 1), snapshot)
	if dnsRCode(control) != 0 || dnsAnswerCount(control) == 0 || forwardCalls.Load() != 1 {
		t.Fatalf("ActiveDoH forwarding fixture failed: rcode=%d answers=%d calls=%d",
			dnsRCode(control), dnsAnswerCount(control), forwardCalls.Load())
	}
	forwardCalls.Store(0)

	response := runtime.handleDNS(makeDNSQuery("not-in-smart-hosts.example", 1))
	if dnsRCode(response) != 2 {
		t.Fatalf("Smart Hosts miss must return SERVFAIL, rcode=%d", dnsRCode(response))
	}
	if calls := forwardCalls.Load(); calls != 0 {
		t.Fatalf("Smart Hosts miss fell through to QNAME-specific ActiveDoH forwarding: calls=%d", calls)
	}

	// An unavailable manager is the same safe-failure condition.
	runtime.smartHosts = nil
	response = runtime.handleDNS(makeDNSQuery("manager-unavailable.example", 1))
	if dnsRCode(response) != 2 {
		t.Fatalf("missing Smart Hosts manager must return SERVFAIL, rcode=%d", dnsRCode(response))
	}
	if calls := forwardCalls.Load(); calls != 0 {
		t.Fatalf("missing Smart Hosts manager fell through to ActiveDoH: calls=%d", calls)
	}
}

func TestSmartHostsChangedSourceClearsOnlyAutoCacheAndPreservesManualHosts(t *testing.T) {
	dataDir := t.TempDir()
	oldRaw := []byte("8.8.8.8 old.example\n")
	newRaw := []byte("1.1.1.1 new.example\n")
	oldSource, err := parseSmartHostsSource(oldRaw)
	if err != nil {
		t.Fatal(err)
	}
	newSource, err := parseSmartHostsSource(newRaw)
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, oldSource, func(context.Context, string, string) error { return nil })
	manager.dataDir = dataDir
	manager.cache = map[string][]string{"old.example": {"8.8.8.8"}}

	sourcePath := filepath.Join(dataDir, smartHostsSourceFile)
	cachePath := filepath.Join(dataDir, smartHostsCacheFile)
	manualHostsPath := filepath.Join(dataDir, "local-hosts.txt")
	manualHostsBefore := []byte("# custom records\nmanual.example;192.0.2.25;\n")
	if err := writeAtomicFile(sourcePath, oldRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(cachePath, serializeSmartHostsCache(manager.cache), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manualHostsPath, manualHostsBefore, 0600); err != nil {
		t.Fatal(err)
	}

	previousGeneration := manager.sourceGeneration
	manager.publishSource(manager.ctx, manager.generation, newSource, newRaw, `"v2"`)

	savedSource, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(savedSource, newRaw) {
		t.Fatalf("new source snapshot=%q, want %q", savedSource, newRaw)
	}
	savedCache, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(savedCache) != "# hostname;ipv4[,ipv4...]\n" {
		t.Fatalf("verified cache was not reset atomically: %q", savedCache)
	}
	manualHostsAfter, err := os.ReadFile(manualHostsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(manualHostsAfter, manualHostsBefore) {
		t.Fatalf("manual local-hosts file changed: before=%q after=%q", manualHostsBefore, manualHostsAfter)
	}
	status := manager.status()
	if status.SourceSHA256 != newSource.hash || status.SourceDomains != 1 || status.CacheDomains != 0 || status.CacheIPv4 != 0 {
		t.Fatalf("source/cache state after successful update: %+v", status)
	}
	if manager.sourceGeneration != previousGeneration+1 {
		t.Fatalf("source generation=%d, want %d", manager.sourceGeneration, previousGeneration+1)
	}
}

func TestSmartHostsMalformedFetchedSourcePreservesPersistedSnapshots(t *testing.T) {
	dataDir := t.TempDir()
	rawSource := []byte("8.8.8.8 previous.example\n")
	source, err := parseSmartHostsSource(rawSource)
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	manager.dataDir = dataDir
	manager.cache = map[string][]string{"previous.example": {"8.8.8.8"}}
	sourcePath := filepath.Join(dataDir, smartHostsSourceFile)
	cachePath := filepath.Join(dataDir, smartHostsCacheFile)
	cacheBefore := serializeSmartHostsCache(manager.cache)
	if err := writeAtomicFile(sourcePath, rawSource, 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(cachePath, cacheBefore, 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"broken"`)
		_, _ = w.Write([]byte("not-an-ip invalid.example\n"))
	}))
	defer server.Close()
	manager.sourceURL = server.URL

	manager.refresh(manager.ctx, manager.generation)
	status := manager.status()
	if status.SourceSHA256 != source.hash || status.LastError != "source validation failed" {
		t.Fatalf("malformed source changed in-memory source or diagnostics: %+v", status)
	}
	savedSource, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(savedSource, rawSource) {
		t.Fatalf("malformed source replaced persisted snapshot: %q", savedSource)
	}
	savedCache, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(savedCache, cacheBefore) {
		t.Fatalf("malformed source changed verified cache: before=%q after=%q", cacheBefore, savedCache)
	}
}

func TestSmartHostsDisabledDoesNotFetchOrAnswerFromSavedDynamicFiles(t *testing.T) {
	dataDir := t.TempDir()
	rawSource := []byte("8.8.8.8 disabled.example\n")
	sourcePath := filepath.Join(dataDir, smartHostsSourceFile)
	cachePath := filepath.Join(dataDir, smartHostsCacheFile)
	cacheBefore := []byte("# hostname;ipv4[,ipv4...]\ndisabled.example;8.8.8.8\n")
	if err := writeAtomicFile(sourcePath, rawSource, 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(cachePath, cacheBefore, 0600); err != nil {
		t.Fatal(err)
	}

	requestSeen := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requestSeen <- struct{}{}
		_, _ = w.Write(rawSource)
	}))
	defer server.Close()
	manager := newSmartHostsManager(dataDir)
	manager.sourceURL = server.URL
	manager.setEnabled(false)

	if _, _, ok := manager.resolveA("disabled.example"); ok {
		t.Fatal("disabled Smart Hosts returned an address from the saved cache")
	}
	if _, matched := manager.aaaaResponse(makeDNSQuery("disabled.example", 28), "disabled.example", nil); matched {
		t.Fatal("disabled Smart Hosts suppressed AAAA from the saved source")
	}
	status := manager.status()
	if status.Enabled || !status.LastAttempt.IsZero() || status.SourceDomains != 0 || status.CacheIPv4 != 0 || status.ActiveOperations != 0 || status.ActiveProbes != 0 {
		t.Fatalf("disabled manager has active or loaded state: %+v", status)
	}
	select {
	case <-requestSeen:
		t.Fatal("disabled Smart Hosts unexpectedly fetched the remote source")
	default:
	}
	for _, item := range []struct {
		path string
		want []byte
	}{
		{sourcePath, rawSource},
		{cachePath, cacheBefore},
	} {
		got, err := os.ReadFile(item.path)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, item.want) {
			t.Fatalf("disabled Smart Hosts modified saved file %q", item.path)
		}
	}
}

func TestTypedSmartHostsRuntimeCacheSeparatesBaseAndFallback(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 base.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	base := map[string][]string{"base.example": {"8.8.8.8"}}
	states := map[smartHostsProbeKey]smartHostsProbeState{
		{host: "base.example", ip: "8.8.8.8"}: {
			verified: true, lastChecked: now, nextProbeAt: now.Add(time.Minute),
		},
	}
	fallbacks := map[string]smartHostsFallbackEntry{
		"unlisted.example": {
			Hostname: "unlisted.example", IPv4: "1.1.1.1", ServerID: "selected-id",
			ActiveDoHGeneration: 7, SelectionGeneration: 3, CreatedAt: now,
		},
	}
	data, err := marshalSmartHostsRuntimeCache(source, base, states, fallbacks)
	if err != nil {
		t.Fatal(err)
	}
	var document smartHostsRuntimeCacheDocument
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	if document.Version != smartHostsRuntimeCacheVersion || len(document.BaseVerified) != 1 || len(document.SmartDNSFallback) != 1 {
		t.Fatalf("unexpected typed cache shape: %+v", document)
	}
	parsedBase, parsedFallbacks, err := parseSmartHostsRuntimeCache(data, source)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsedBase["base.example"], []string{"8.8.8.8"}) {
		t.Fatalf("base_verified addresses=%v", parsedBase)
	}
	if _, exists := parsedBase["unlisted.example"]; exists {
		t.Fatal("SmartDNS fallback was incorrectly admitted as a Source base pair")
	}
	entry, exists := parsedFallbacks["unlisted.example"]
	if !exists || entry.IPv4 != "1.1.1.1" || entry.ServerID != "selected-id" ||
		entry.ActiveDoHGeneration != 7 || entry.SelectionGeneration != 3 {
		t.Fatalf("typed fallback identity was not round-tripped: %+v", entry)
	}
}

func TestSmartHostsFallbackCacheUsesFullIdentityAndInvalidatesStaleEntries(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 base.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	identity := smartHostsFallbackIdentity{
		ServerID: "active-a", ActiveDoHGeneration: 11, SelectionGeneration: 5, IPv4: "1.1.1.1",
	}
	if _, ok := manager.storeFallback("not-in-source.example", identity); !ok {
		t.Fatal("valid current SmartDNS identity was not admitted")
	}
	if entry, ok := manager.fallbackFor("not-in-source.example", identity, true); !ok || !entry.matches(identity) {
		t.Fatalf("matching fallback did not hit: %+v, present=%t", entry, ok)
	}
	manager.flushRuntimeCachePersistence()
	data, err := os.ReadFile(filepath.Join(manager.dataDir, smartHostsRuntimeCacheFile))
	if err != nil {
		t.Fatal(err)
	}
	_, persisted, err := parseSmartHostsRuntimeCache(data, source)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := persisted["not-in-source.example"]; !ok {
		t.Fatal("fallback was not persisted outside Source membership")
	}

	stale := identity
	stale.SelectionGeneration++
	if _, ok := manager.fallbackFor("not-in-source.example", stale, true); ok {
		t.Fatal("fallback with a stale selection generation was accepted")
	}
	manager.mu.RLock()
	_, staleFallbackRemains := manager.fallbacks["not-in-source.example"]
	manager.mu.RUnlock()
	if staleFallbackRemains {
		t.Fatal("stale fallback remained in the in-memory cache")
	}
	manager.flushRuntimeCachePersistence()
	data, err = os.ReadFile(filepath.Join(manager.dataDir, smartHostsRuntimeCacheFile))
	if err != nil {
		t.Fatal(err)
	}
	_, persisted, err = parseSmartHostsRuntimeCache(data, source)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := persisted["not-in-source.example"]; exists {
		t.Fatal("stale fallback remained in the persisted cache")
	}
}

func TestSmartHostsBaseVerificationReplacesPerDomainFallback(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 example.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	identity := smartHostsFallbackIdentity{
		ServerID: "active-a", ActiveDoHGeneration: 11, SelectionGeneration: 5, IPv4: "1.1.1.1",
	}
	if _, ok := manager.storeFallback("example.test", identity); !ok {
		t.Fatal("failed to create initial fallback")
	}
	operation := &smartHostsOperation{cancel: func() {}}
	manager.mu.Lock()
	manager.operations["example.test"] = operation
	lease := smartHostsLease{generation: manager.generation, sourceGeneration: manager.sourceGeneration}
	manager.mu.Unlock()

	if !manager.persistVerifiedAddress("example.test", "8.8.8.8", lease, operation) {
		t.Fatal("successful base verification was not persisted")
	}
	manager.mu.RLock()
	_, fallbackRemains := manager.fallbacks["example.test"]
	manager.mu.RUnlock()
	if fallbackRemains {
		t.Fatal("base_verified did not replace smartdns_fallback")
	}
	manager.mu.RLock()
	ready := manager.readyAddressesLocked("example.test")
	manager.mu.RUnlock()
	if !reflect.DeepEqual(ready, []string{"8.8.8.8"}) {
		t.Fatalf("ready base addresses=%v", ready)
	}
	manager.flushRuntimeCachePersistence()
	data, err := os.ReadFile(filepath.Join(manager.dataDir, smartHostsRuntimeCacheFile))
	if err != nil {
		t.Fatal(err)
	}
	base, fallbacks, err := parseSmartHostsRuntimeCache(data, source)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(base["example.test"], []string{"8.8.8.8"}) {
		t.Fatalf("verified base missing from typed cache: %+v", base)
	}
	if _, exists := fallbacks["example.test"]; exists {
		t.Fatal("fallback was not removed from persisted cache after base verification")
	}
}

func TestSmartHostsLegacyCacheMigrationNeverCreatesFallbackRecords(t *testing.T) {
	dataDir := t.TempDir()
	rawSource := []byte("8.8.8.8 source.example\n")
	source, err := parseSmartHostsSource(rawSource)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, smartHostsSourceFile), rawSource, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, smartHostsCacheFile),
		[]byte("# hostname;ipv4[,ipv4...]\nsource.example;8.8.8.8\nunlisted.example;1.1.1.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	manager := newSmartHostsManager(dataDir)
	manager.start()
	t.Cleanup(manager.stop)
	if len(manager.fallbacks) != 0 {
		t.Fatalf("legacy cache was misinterpreted as fallback: %+v", manager.fallbacks)
	}
	if !reflect.DeepEqual(manager.cache["source.example"], []string{"8.8.8.8"}) {
		t.Fatalf("legacy Source candidate was not retained for revalidation: %+v", manager.cache)
	}
	data, err := os.ReadFile(filepath.Join(dataDir, smartHostsRuntimeCacheFile))
	if err != nil {
		t.Fatal(err)
	}
	base, fallbacks, err := parseSmartHostsRuntimeCache(data, source)
	if err != nil {
		t.Fatal(err)
	}
	if len(base) != 0 || len(fallbacks) != 0 {
		t.Fatalf("legacy cache migration trusted stale entries: base=%+v fallback=%+v", base, fallbacks)
	}
}

func TestSmartHostsClientAMissUsesAndPersistsCurrentSmartDNSFallback(t *testing.T) {
	runtime, snapshot := sdFixture("primary")
	snapshot.cfg.SmartHostsEnabled = true
	runtime.snapshot.Store(snapshot)
	runtime.dnsSem = make(chan struct{}, 1)
	source, err := parseSmartHostsSource([]byte("8.8.8.8 listed.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	runtime.smartHosts = manager

	var probeMu sync.Mutex
	if !runtime.runActiveDoHSelectionWithProbe(context.Background(),
		sdProbe(map[string]sdPlan{"primary": sdGreen(sdEndpointIPv4)}, &probeMu)) {
		t.Fatal("fixture did not establish the ActiveDoH/SmartDNS selection")
	}
	identity, ok := runtime.smartDNSFallbackIdentity(snapshot)
	if !ok {
		t.Fatal("fixture did not publish a current IPv4 SmartDNS identity")
	}

	query := makeDNSQuery("not-in-source.example", 1)
	response := runtime.handleDNS(query)
	addresses, err := parseARecords(response)
	if err != nil {
		t.Fatal(err)
	}
	if dnsRCode(response) != 0 || !reflect.DeepEqual(addresses, []string{identity.IPv4}) {
		t.Fatalf("SmartDNS fallback answer rcode=%d addresses=%v, want %s", dnsRCode(response), addresses, identity.IPv4)
	}
	if entry, hit := manager.fallbackFor("not-in-source.example", identity, true); !hit || !entry.matches(identity) {
		t.Fatalf("client fallback was not stored under its full endpoint identity: %+v hit=%t", entry, hit)
	}
	manager.flushRuntimeCachePersistence()
	cacheBytes, err := os.ReadFile(filepath.Join(manager.dataDir, smartHostsRuntimeCacheFile))
	if err != nil {
		t.Fatal(err)
	}
	_, persisted, err := parseSmartHostsRuntimeCache(cacheBytes, source)
	if err != nil {
		t.Fatal(err)
	}
	if entry, exists := persisted["not-in-source.example"]; !exists || !entry.matches(identity) {
		t.Fatalf("fallback was not persisted in the typed per-domain section: %+v", persisted)
	}

	// A persisted fallback is no longer applicable as soon as SmartDNS is
	// disabled, even though its old numeric IPv4 remains unchanged.
	snapshot.cfg.SmartDNSEnabled = false
	response = runtime.handleDNS(query)
	if dnsRCode(response) != 2 {
		t.Fatalf("disabled SmartDNS must invalidate fallback and return SERVFAIL, rcode=%d", dnsRCode(response))
	}
	manager.mu.RLock()
	_, fallbackRemains := manager.fallbacks["not-in-source.example"]
	manager.mu.RUnlock()
	if fallbackRemains {
		t.Fatal("fallback survived SmartDNS disablement")
	}
}

func TestSmartHostsFallbackRejectsEveryChangedIdentityField(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 source.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	base := smartHostsFallbackIdentity{
		ServerID: "server-a", ActiveDoHGeneration: 21, SelectionGeneration: 8, IPv4: "1.1.1.1",
	}
	mutations := []struct {
		name  string
		apply func(*smartHostsFallbackIdentity)
	}{
		{name: "server_id", apply: func(identity *smartHostsFallbackIdentity) { identity.ServerID = "server-b" }},
		{name: "active_doh_generation", apply: func(identity *smartHostsFallbackIdentity) { identity.ActiveDoHGeneration++ }},
		{name: "selection_generation", apply: func(identity *smartHostsFallbackIdentity) { identity.SelectionGeneration++ }},
		{name: "ipv4", apply: func(identity *smartHostsFallbackIdentity) { identity.IPv4 = "8.8.8.8" }},
	}
	for _, mutation := range mutations {
		t.Run(mutation.name, func(t *testing.T) {
			manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
			if _, ok := manager.storeFallback("qname.example", base); !ok {
				t.Fatal("could not store the baseline fallback")
			}
			changed := base
			mutation.apply(&changed)
			if _, ok := manager.fallbackFor("qname.example", changed, true); ok {
				t.Fatalf("fallback was accepted after changing %s", mutation.name)
			}
		})
	}
}

func TestSmartHostsFallbackSurvivesRestartButMustMatchTheNewRuntimeIdentity(t *testing.T) {
	dataDir := t.TempDir()
	rawSource := []byte("8.8.8.8 source.example\n")
	source, err := parseSmartHostsSource(rawSource)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, smartHostsSourceFile), rawSource, 0600); err != nil {
		t.Fatal(err)
	}
	first := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	first.dataDir = dataDir
	identity := smartHostsFallbackIdentity{
		ServerID: "server-a", ActiveDoHGeneration: 21, SelectionGeneration: 8, IPv4: "1.1.1.1",
	}
	if _, ok := first.storeFallback("qname.example", identity); !ok {
		t.Fatal("could not persist fallback before restart")
	}
	first.stop()

	reloaded := newSmartHostsManager(dataDir)
	reloaded.start()
	t.Cleanup(reloaded.stop)
	if entry, ok := reloaded.fallbackFor("qname.example", identity, true); !ok || !entry.matches(identity) {
		t.Fatalf("valid persisted fallback did not survive restart: %+v, present=%t", entry, ok)
	}
	changed := identity
	changed.ActiveDoHGeneration++
	if _, ok := reloaded.fallbackFor("qname.example", changed, true); ok {
		t.Fatal("fallback loaded after restart survived an ActiveDoH config generation change")
	}
}

func TestSmartHostsFallbackCacheWriteFailureAllowsOnlyCurrentMemoryFallback(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 source.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	blockingPath := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blockingPath, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	manager.dataDir = blockingPath
	identity := smartHostsFallbackIdentity{
		ServerID: "server-a", ActiveDoHGeneration: 21, SelectionGeneration: 8, IPv4: "1.1.1.1",
	}
	entry, ok := manager.storeFallback("qname.example", identity)
	if !ok || !entry.matches(identity) {
		t.Fatal("validated current fallback was not retained in memory after disk write failure")
	}
	manager.flushRuntimeCachePersistence()
	manager.mu.RLock()
	lastError := manager.lastError
	manager.mu.RUnlock()
	if lastError == "" {
		t.Fatal("cache write failure was not surfaced operationally")
	}
	if _, ok := manager.fallbackFor("qname.example", identity, true); !ok {
		t.Fatal("disk write failure incorrectly discarded the current in-memory fallback")
	}
	if _, err := os.Stat(filepath.Join(blockingPath, smartHostsRuntimeCacheFile)); err == nil {
		t.Fatal("runtime cache unexpectedly persisted beneath a non-directory path")
	}
}

func TestSmartHostsValidFallbackHitDoesNotWaitForDueBaseProbe(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 example.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	manager := newEnabledSmartHostsForTest(t, source, func(ctx context.Context, _, _ string) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	identity := smartHostsFallbackIdentity{
		ServerID: "selected", ActiveDoHGeneration: 4, SelectionGeneration: 2, IPv4: "1.1.1.1",
	}
	if _, ok := manager.storeFallback("example.test", identity); !ok {
		t.Fatal("could not seed valid fallback cache hit")
	}

	started := time.Now()
	_, lease, ready := manager.resolveAWithWait("example.test", false)
	if ready {
		t.Fatal("unverified base candidate was returned before its probe completed")
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("fallback cache hit waited for base probe: %s", elapsed)
	}

	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("base probe was not started in the background")
	}
	manager.mu.RLock()
	operation := manager.operations["example.test"]
	manager.mu.RUnlock()
	if operation == nil {
		t.Fatal("background base operation disappeared before completion")
	}
	close(release)
	select {
	case <-operation.done:
	case <-time.After(time.Second):
		t.Fatal("background base probe did not finish")
	}
	manager.mu.RLock()
	base := manager.readyAddressesLocked("example.test")
	manager.mu.RUnlock()
	if !reflect.DeepEqual(base, []string{"8.8.8.8"}) {
		t.Fatalf("background base verification did not supersede fallback: %v (lease=%+v)", base, lease)
	}
}
