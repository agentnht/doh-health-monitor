package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestWaitForDaemonStopReturnsHTTPServeFailureWithoutSignal(t *testing.T) {
	signals := make(chan os.Signal)
	serveErrors := make(chan error, 1)
	want := errors.New("injected HTTP listener failure")
	done := make(chan struct{})
	var gotSignal os.Signal
	var gotErr error
	go func() {
		gotSignal, gotErr = waitForDaemonStop(signals, serveErrors)
		close(done)
	}()
	serveErrors <- want
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("daemon shutdown remained blocked waiting for an OS signal after HTTP Serve failed")
	}
	if gotSignal != nil || !errors.Is(gotErr, want) {
		t.Fatalf("shutdown result signal=%v err=%v, want HTTP Serve error %v", gotSignal, gotErr, want)
	}
}

func TestSmartHostsNegativeCacheHasBoundedFIFOAndExpiryCleanup(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 source.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	for i := 0; i < 500000; i++ {
		manager.resolveA(fmt.Sprintf("miss-%06d.example", i))
	}
	manager.mu.RLock()
	entries := len(manager.negative)
	queued := len(manager.negativeOrder) - manager.negativeOrderHead
	manager.mu.RUnlock()
	if entries > smartHostsMaxNegativeEntries {
		t.Fatalf("negative cache grew to %d entries; limit=%d", entries, smartHostsMaxNegativeEntries)
	}
	if queued > 2*smartHostsMaxNegativeEntries+1024 {
		t.Fatalf("negative FIFO index grew to %d entries; expected bounded compaction", queued)
	}

	manager.mu.Lock()
	manager.negative["expired.example"] = time.Now().Add(-time.Second)
	manager.negativeOrder = append(manager.negativeOrder, "expired.example")
	manager.negativeCleanupAt = time.Now().Add(-time.Second)
	manager.mu.Unlock()
	manager.resolveA("fresh.example")
	manager.mu.RLock()
	_, expiredRemains := manager.negative["expired.example"]
	manager.mu.RUnlock()
	if expiredRemains {
		t.Fatal("expired negative-cache entry was not pruned")
	}
}

func TestSmartHostsFallbackPersistenceIsDeferredAndCoalesced(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 source.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	blockingPath := t.TempDir() + "/not-a-directory"
	if err := os.WriteFile(blockingPath, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	manager.dataDir = blockingPath
	identity := smartHostsFallbackIdentity{
		ServerID: "server-a", ActiveDoHGeneration: 7, SelectionGeneration: 3, IPv4: "1.1.1.1",
	}
	if _, ok := manager.storeFallback("first.example", identity); !ok {
		t.Fatal("first validated fallback was not admitted")
	}
	if _, ok := manager.storeFallback("second.example", identity); !ok {
		t.Fatal("second validated fallback was not admitted")
	}
	operation := &smartHostsOperation{cancel: func() {}}
	manager.mu.Lock()
	manager.operations["source.example"] = operation
	lease := smartHostsLease{generation: manager.generation, sourceGeneration: manager.sourceGeneration}
	manager.mu.Unlock()
	if !manager.persistVerifiedAddress("source.example", "8.8.8.8", lease, operation) {
		t.Fatal("verified base candidate was not admitted")
	}
	manager.mu.RLock()
	lastErrorBeforeFlush := manager.lastError
	manager.mu.RUnlock()
	if lastErrorBeforeFlush != "" {
		t.Fatalf("DNS request path performed synchronous disk persistence: lastError=%q", lastErrorBeforeFlush)
	}
	manager.flushRuntimeCachePersistence()
	manager.mu.RLock()
	lastErrorAfterFlush := manager.lastError
	manager.mu.RUnlock()
	if lastErrorAfterFlush == "" {
		t.Fatal("deferred persistence failure was not surfaced after the background writer flushed")
	}
}

func TestSmartHostsRuntimeCacheBytesSupportConfiguredFallbackDomainLimit(t *testing.T) {
	source := smartHostsSource{domains: map[string][]string{}}
	fallbacks := make(map[string]smartHostsFallbackEntry, smartHostsMaxCacheDomains)
	now := time.Now().UTC()
	for i := 0; i < smartHostsMaxCacheDomains; i++ {
		host := fmt.Sprintf("fallback-%05d.example", i)
		fallbacks[host] = smartHostsFallbackEntry{
			Hostname: host, IPv4: "1.1.1.1", ServerID: "server-a",
			ActiveDoHGeneration: 1, SelectionGeneration: 1, CreatedAt: now,
		}
	}
	data, err := marshalSmartHostsRuntimeCache(source, map[string][]string{}, map[smartHostsProbeKey]smartHostsProbeState{}, fallbacks)
	if err != nil {
		t.Fatalf("maximum configured fallback domain count did not fit Runtime Cache byte limit: %v", err)
	}
	if len(data) <= 4<<20 {
		t.Fatalf("test fixture is only %d bytes; it no longer exercises the previous 4 MiB boundary", len(data))
	}
	if len(data) > smartHostsMaxCacheBytes {
		t.Fatalf("serialized cache size=%d exceeds configured limit=%d", len(data), smartHostsMaxCacheBytes)
	}
	_, parsedFallbacks, err := parseSmartHostsRuntimeCache(data, source)
	if err != nil {
		t.Fatalf("maximum-size typed Runtime Cache did not parse: %v", err)
	}
	if len(parsedFallbacks) != smartHostsMaxCacheDomains {
		t.Fatalf("parsed fallback count=%d, want=%d", len(parsedFallbacks), smartHostsMaxCacheDomains)
	}
}

func TestSmartHostsSourceAndBuilderHTTPClientsRejectRedirects(t *testing.T) {
	manager := newSmartHostsManager(t.TempDir())
	builder := newSmartHostsBuilder(t.TempDir(), nil, manager, smartHostsSourceModeMultiSource)
	for name, client := range map[string]*http.Client{
		"source fetch": manager.fetchClient,
		"Builder":      builder.client,
	} {
		if client == nil || client.CheckRedirect == nil {
			t.Fatalf("%s HTTP client has no redirect policy", name)
		}
		if err := client.CheckRedirect(&http.Request{}, nil); !errors.Is(err, http.ErrUseLastResponse) {
			t.Fatalf("%s HTTP client redirect policy=%v, want ErrUseLastResponse", name, err)
		}
	}
}
