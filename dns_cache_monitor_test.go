package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

func TestCacheMinTTLIsAdmissionThresholdNotFloor(t *testing.T) {
	runtime := &Runtime{cache: make(map[string]cacheItem)}
	config := CacheConfig{Enabled: true, MinTTL: 5, MaxTTL: 300, MaxEntries: 8, MaxBytes: 4096}

	shortQuery := makeDNSQuery("short-ttl.example.test", 1)
	runtime.cachePut(cacheKey(shortQuery), testAResponse(shortQuery, 4), config)
	if len(runtime.cache) != 0 {
		t.Fatal("response TTL below MinTTL must not be cached")
	}

	longQuery := makeDNSQuery("long-ttl.example.test", 1)
	runtime.cachePut(cacheKey(longQuery), testAResponse(longQuery, 9), config)
	item, ok := runtime.cache[cacheKey(longQuery)]
	if !ok {
		t.Fatal("response TTL above MinTTL should be cached")
	}
	if got := item.expires.Sub(item.inserted); got != 9*time.Second {
		t.Fatalf("cached TTL=%s, want original 9s rather than a MinTTL floor", got)
	}
}

func TestRunChecksUsesSharedSelectionCycle(t *testing.T) {
	if !(&Runtime{}).runChecks(context.Background()) {
		t.Fatal("disabled selector should be treated as a skipped shared cycle")
	}

	runtime, _ := activeDoHTestFixture()
	var calls atomic.Int32
	probe := func(_ context.Context, job activeDoHProbeJob, now time.Time) activedoh.ProbeResult {
		calls.Add(1)
		return activedoh.ProbeResult{ServerID: job.serverID, Domain: job.domain, Success: true, CheckedAt: now}
	}
	if !runtime.runChecksWithProbe(context.Background(), probe) {
		t.Fatal("shared CheckExecutor cycle should select the healthy fixture endpoint")
	}
	if calls.Load() != int32(len(activeDoHTestDomains)) {
		t.Fatalf("shared probe calls=%d, want %d", calls.Load(), len(activeDoHTestDomains))
	}
	selection, ok := runtime.activeDoHSelector.Current(time.Now())
	if !ok || selection.Candidate.ServerID != "primary" {
		t.Fatalf("runChecks did not publish the expected ActiveDoH selection: %+v, present=%t", selection, ok)
	}
}

func TestMonitorLoopCadenceAndFailureReset(t *testing.T) {
	results := []bool{false, false, true, false}
	var runCalls atomic.Int32
	var delays []time.Duration
	trigger := make(chan struct{})
	wait := func(_ context.Context, delay time.Duration, _ <-chan struct{}) bool {
		delays = append(delays, delay)
		return len(delays) < len(results)
	}
	runtime := &Runtime{}
	runtime.monitorLoopWith(context.Background(), func(context.Context) bool {
		index := int(runCalls.Add(1)) - 1
		return results[index]
	}, wait, trigger)

	if runCalls.Load() != int32(len(results)) || len(delays) != len(results) {
		t.Fatalf("run calls=%d delays=%d, want %d", runCalls.Load(), len(delays), len(results))
	}
	if delays[0] != activeDoHRetryDelay(1) || delays[1] != activeDoHRetryDelay(2) {
		t.Fatalf("failure retry delays=%v, want first and second retry delays", delays[:2])
	}
	wantHealthy := sharedCheckCycleInterval(HealthConfig{})
	if delays[2] != wantHealthy {
		t.Fatalf("healthy cadence=%s, want %s", delays[2], wantHealthy)
	}
	if delays[3] != activeDoHRetryDelay(1) {
		t.Fatalf("failure counter was not reset after recovery: next retry=%s, want %s", delays[3], activeDoHRetryDelay(1))
	}
}

func TestMonitorLoopStopsWhenContextIsCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var calls atomic.Int32
	runtime := &Runtime{}
	runtime.monitorLoop(ctx)
	runtime.monitorLoopWith(ctx, func(context.Context) bool {
		calls.Add(1)
		return true
	}, func(context.Context, time.Duration, <-chan struct{}) bool {
		return true
	}, nil)
	if calls.Load() != 0 {
		t.Fatalf("monitor loop executed %d checks after cancellation", calls.Load())
	}
}
