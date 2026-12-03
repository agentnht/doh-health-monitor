package main

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

func primeScenario(t *testing.T) (runtime *Runtime, enabled *Snapshot, generation uint64) {
	t.Helper()
	runtime, snapshot := sdFixture("primary")
	snapshot.cfg.SmartDNSEnabled = false
	var probeMu sync.Mutex
	plans := map[string]sdPlan{"primary": {dur: 10 * time.Millisecond, perDomain: map[string][]string{
		"gemini.google.com":   {"142.250.1.1"},
		"notebook.google.com": {"142.250.2.2"},
		"claude.ai":           {"142.250.1.1"},
	}}}
	runtime.runActiveDoHSelectionWithProbe(context.Background(), sdProbe(plans, &probeMu))
	selection, ok := runtime.activeDoHSelector.Current(time.Now())
	if !ok {
		t.Fatal("precondition: a selection must exist")
	}
	copyOfSnapshot := *snapshot
	copyOfSnapshot.cfg.SmartDNSEnabled = true
	runtime.snapshot.Store(&copyOfSnapshot)
	return runtime, &copyOfSnapshot, selection.Generation
}

func TestSmartDNSPrimeDoesNotOverwriteAnAddressPublishedWhileItWasProbing(t *testing.T) {
	runtime, enabled, generation := primeScenario(t)
	var once sync.Once
	runtime.activeDoHIPVerifier = func(context.Context, Check, string, string) (time.Duration, error) {
		once.Do(func() {
			runtime.setSmartDNSActiveAddress(hystCycleFor([]string{"142.250.9.9"}), "primary", generation)
		})
		return time.Millisecond, nil
	}
	runtime.primeSmartDNSFromLastCycle(enabled)
	current, ok := runtime.smartDNSActive.get(generation)
	if !ok || current.IPv4 != "142.250.9.9" {
		t.Fatalf("priming replaced the address published by the cycle: ok=%v %+v", ok, current)
	}
}

func TestSmartDNSPrimeDoesNotPublishAfterSmartDNSWasSwitchedOff(t *testing.T) {
	runtime, enabled, generation := primeScenario(t)
	var calls atomic.Int32
	runtime.activeDoHIPVerifier = func(context.Context, Check, string, string) (time.Duration, error) {
		if calls.Add(1) == 1 {
			disabled := *enabled
			disabled.cfg.SmartDNSEnabled = false
			runtime.snapshot.Store(&disabled)
		}
		return time.Millisecond, nil
	}
	runtime.primeSmartDNSFromLastCycle(enabled)
	if calls.Load() == 0 {
		t.Fatal("precondition: priming must have cross-probed")
	}
	if _, ok := runtime.smartDNSActive.get(generation); ok {
		t.Fatal("an address was published although SmartDNS had been switched off during priming")
	}
}

func TestSmartDNSPrimeRunsOnceAtATime(t *testing.T) {
	runtime, enabled, _ := primeScenario(t)
	var running, peak, calls atomic.Int32
	release := make(chan struct{})
	runtime.activeDoHIPVerifier = func(context.Context, Check, string, string) (time.Duration, error) {
		calls.Add(1)
		now := running.Add(1)
		for {
			old := peak.Load()
			if now <= old || peak.CompareAndSwap(old, now) {
				break
			}
		}
		<-release
		running.Add(-1)
		return time.Millisecond, nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.primeSmartDNSFromLastCycle(enabled)
		}()
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	if calls.Load() > 2 {
		t.Fatalf("%d verifications: priming was not serialized", calls.Load())
	}
}

func hystCycleFor(addresses []string) []activedoh.ProbeResult {
	addrs := make([]hystAddr, 0, len(addresses))
	for _, ip := range addresses {
		addrs = append(addrs, hystAddr{ip: ip, lat: 10 * time.Millisecond})
	}
	results := []activedoh.ProbeResult{hystResult("gemini.google.com", true, addrs...), hystResult("notebook.google.com", true, addrs...)}
	for i := range results {
		results[i].ServerID = "primary"
	}
	return results
}
