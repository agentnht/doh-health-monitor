package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestSmartDNSKeepsLastKnownGoodAddressAfterTransientRequiredFailure(t *testing.T) {
	runtime, snapshot := sdFixture("primary")
	var mu sync.Mutex
	plans := map[string]sdPlan{"primary": sdGreen("142.250.1.1")}
	probe := sdProbe(plans, &mu)
	runtime.runActiveDoHSelectionWithProbe(context.Background(), probe)
	if rcode, ip := sdAnswer(runtime, snapshot); rcode != 0 || ip != sdEndpointIPv4 {
		t.Fatalf("healthy cycle: rcode=%d ip=%s", rcode, ip)
	}

	bootstrap := snapshot.upstreams["primary"].bootstrap
	bootstrap.mu.Lock()
	bootstrap.lastProbe = []DoHIPProbeStatus{{IP: sdEndpointIPv4, Result: "error"}}
	bootstrap.mu.Unlock()
	mu.Lock()
	plans["primary"] = sdGreen(sdEndpointIPv4)
	mu.Unlock()
	runtime.runActiveDoHSelectionWithProbe(context.Background(), probe)
	if _, ok := runtime.activeDoHSelector.Current(time.Now()); !ok {
		t.Fatal("precondition: the selector must keep the endpoint after one required failure")
	}
	if rcode, ip := sdAnswer(runtime, snapshot); rcode != 0 || ip != sdEndpointIPv4 {
		t.Fatalf("one transient required failure: rcode=%d ip=%s, want the last known good address", rcode, ip)
	}
}

func TestSmartDNSLastKnownGoodExpiresAndWithdrawalClearsImmediately(t *testing.T) {
	runtime, snapshot := sdFixture("primary")
	var mu sync.Mutex
	plans := map[string]sdPlan{"primary": sdGreen("142.250.1.1")}
	probe := sdProbe(plans, &mu)
	runtime.runActiveDoHSelectionWithProbe(context.Background(), probe)

	bootstrap := snapshot.upstreams["primary"].bootstrap
	bootstrap.mu.Lock()
	bootstrap.lastProbe = []DoHIPProbeStatus{{IP: sdEndpointIPv4, Result: "error"}}
	bootstrap.mu.Unlock()
	mu.Lock()
	plans["primary"] = sdGreen(sdEndpointIPv4)
	mu.Unlock()

	// Age the stored address beyond the bound: the next failing cycle must stop serving it.
	runtime.smartDNSActive.mu.Lock()
	runtime.smartDNSActive.current.UpdatedAt = time.Now().Add(-smartDNSLastKnownGoodMaxAge - time.Minute)
	runtime.smartDNSActive.mu.Unlock()
	runtime.runActiveDoHSelectionWithProbe(context.Background(), probe)
	if rcode, ip := sdAnswer(runtime, snapshot); rcode != 2 {
		t.Fatalf("expired last known good address was still served: rcode=%d ip=%s", rcode, ip)
	}

	// A withdrawn selection (every probe failed) must never keep answering.
	runtime2, snapshot2 := sdFixture("primary")
	var mu2 sync.Mutex
	plans2 := map[string]sdPlan{"primary": sdGreen("142.250.1.1")}
	probe2 := sdProbe(plans2, &mu2)
	runtime2.runActiveDoHSelectionWithProbe(context.Background(), probe2)
	mu2.Lock()
	plans2["primary"] = sdPlan{dur: 50 * time.Millisecond, perDomain: map[string][]string{}}
	mu2.Unlock()
	runtime2.runActiveDoHSelectionWithProbe(context.Background(), probe2)
	if rcode, ip := sdAnswer(runtime2, snapshot2); rcode != 2 {
		t.Fatalf("withdrawn selection still answered: rcode=%d ip=%s", rcode, ip)
	}
}
