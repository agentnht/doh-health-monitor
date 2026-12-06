package main

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

func TestActiveDoHProviderSERVFAILCacheIsShortAndSelectionScoped(t *testing.T) {
	r, snapshot, query := newActiveDoHStaleFixture(t)
	var calls atomic.Int32
	providerSERVFAIL := dnsResponseWithRCode(query, 2)
	r.activeDoHForwarder = func(context.Context, activedoh.Candidate, []byte, time.Duration, *activeDoHForwardMetrics) ([]byte, error) {
		calls.Add(1)
		return providerSERVFAIL, nil
	}
	first := r.activeDoHDNSResponse(query, snapshot)
	if dnsRCode(first) != 2 {
		t.Fatalf("first response rcode=%d, want provider SERVFAIL", dnsRCode(first))
	}
	second := r.activeDoHDNSResponse(query, snapshot)
	if dnsRCode(second) != 2 {
		t.Fatalf("cached response rcode=%d, want SERVFAIL", dnsRCode(second))
	}
	if calls.Load() != 1 {
		t.Fatalf("upstream calls=%d, want one because SERVFAIL was briefly cached", calls.Load())
	}
	selectorGeneration := r.activeDoHSelector.Generation()
	key := fmt.Sprintf("mode1-servfail:%d:%d:%s", snapshot.activeDoHGeneration, selectorGeneration, cacheKey(query))
	r.cacheMu.Lock()
	item, ok := r.cache[key]
	r.cacheMu.Unlock()
	if !ok {
		t.Fatal("provider SERVFAIL cache entry missing")
	}
	if ttl := item.expires.Sub(item.inserted); ttl <= 0 || ttl > 5*time.Second {
		t.Fatalf("provider SERVFAIL TTL=%s, want (0,5s]", ttl)
	}
}

package main

import (
	"context"
	"testing"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

func TestActiveDoHCacheHonorsMinTTLAdmissionThreshold(t *testing.T) {
	for _, tc := range []struct {
		name       string
		responseTTL uint32
		wantCached bool
	}{
		{name: "below minimum", responseTTL: 4, wantCached: false},
		{name: "at minimum", responseTTL: 5, wantCached: true},
		{name: "above minimum", responseTTL: 12, wantCached: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runtime, snapshot, query := newActiveDoHStaleFixture(t)
			snapshot.cfg.Cache = CacheConfig{
				Enabled: true, MinTTL: 5, MaxTTL: 300, NegativeTTL: 15,
				StaleTTL: 0, MaxEntries: 32, MaxBytes: 16 << 10,
			}
			calls := 0
			runtime.activeDoHForwarder = func(_ context.Context, _ activedoh.Candidate, request []byte, _ time.Duration, _ *activeDoHForwardMetrics) ([]byte, error) {
				calls++
				return testAResponse(request, tc.responseTTL), nil
			}
			response := runtime.activeDoHDNSResponse(query, snapshot)
			if dnsRCode(response) != 0 || calls != 1 {
				t.Fatalf("first response rcode=%d upstream calls=%d, want valid response and one call", dnsRCode(response), calls)
			}
			key := "mode1:" + fmt.Sprint(runtime.activeDoHSelector.Generation()) + ":" + activeDoHCacheKey(query, snapshot)
			runtime.cacheMu.Lock()
			_, cached := runtime.cache[key]
			runtime.cacheMu.Unlock()
			if cached != tc.wantCached {
				t.Fatalf("cache entry present=%t, want %t", cached, tc.wantCached)
			}
		})
	}
}
