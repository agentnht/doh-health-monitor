package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

func primeScenario(t *testing.T) (runtime *Runtime, enabled *Snapshot, generation uint64) {
	t.Helper()
	runtime, snapshot := sdFixture("primary")
	snapshot.cfg.SmartDNSEnabled = false
	var probeMu sync.Mutex
	plans := map[string]sdPlan{
		"primary": {
			dur: 10 * time.Millisecond,
			perDomain: map[string][]string{
				"gemini.google.com":   {"142.250.1.1"},
				"notebook.google.com": {"142.250.2.2"},
				"claude.ai":           {"142.250.3.3"},
			},
		},
	}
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

func TestSmartDNSPrimeDoesNotOverwriteAnAddressAlreadyPublished(t *testing.T) {
	runtime, enabled, generation := primeScenario(t)
	selection, ok := runtime.activeDoHSelector.Current(time.Now())
	if !ok {
		t.Fatal("precondition: endpoint selection missing")
	}
	runtime.setSmartDNSActiveDoHEndpointAddress(enabled, selection.Candidate, generation)
	current, ok := runtime.smartDNSActive.get(generation)
	if !ok || current.IPv4 != sdEndpointIPv4 {
		t.Fatalf("precondition: endpoint address not published: ok=%v %+v", ok, current)
	}

	bootstrap := enabled.upstreams["primary"].bootstrap
	bootstrap.mu.Lock()
	bootstrap.selectedIP = "45.8.146.110"
	bootstrap.lastProbe = []DoHIPProbeStatus{
		{IP: "45.8.146.110", Result: "ok"},
	}
	bootstrap.mu.Unlock()

	runtime.primeSmartDNSFromLastCycle(enabled)
	current, ok = runtime.smartDNSActive.get(generation)
	if !ok || current.IPv4 != sdEndpointIPv4 {
		t.Fatalf("priming overwrote an already-published address: ok=%v %+v", ok, current)
	}
}

func TestSmartDNSPrimeDoesNotPublishAfterSmartDNSWasSwitchedOff(t *testing.T) {
	runtime, enabled, generation := primeScenario(t)
	disabled := *enabled
	disabled.cfg.SmartDNSEnabled = false
	runtime.snapshot.Store(&disabled)
	runtime.primeSmartDNSFromLastCycle(enabled)
	if _, ok := runtime.smartDNSActive.get(generation); ok {
		t.Fatal("an address was published although SmartDNS had been switched off")
	}
}

func TestSmartDNSPrimeRunsSafelyWhenCalledConcurrently(t *testing.T) {
	runtime, enabled, generation := primeScenario(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.primeSmartDNSFromLastCycle(enabled)
		}()
	}
	wg.Wait()
	current, ok := runtime.smartDNSActive.get(generation)
	if !ok || current.IPv4 != sdEndpointIPv4 {
		t.Fatalf("concurrent priming did not publish the endpoint bootstrap IP: ok=%v %+v", ok, current)
	}
}
