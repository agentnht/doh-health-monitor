package main

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

func TestSmartDNSPrimeCrossProbesDisjointLastCycleResults(t *testing.T) {
	runtime, snapshot := sdFixture("primary")
	snapshot.cfg.SmartDNSEnabled = false
	var calls atomic.Int32
	runtime.activeDoHIPVerifier = func(context.Context, Check, string, string) (time.Duration, error) {
		calls.Add(1)
		return time.Millisecond, nil
	}
	var probeMu sync.Mutex
	plans := map[string]sdPlan{"primary": {dur: 10 * time.Millisecond, perDomain: map[string][]string{
		"gemini.google.com":   {"142.250.1.1"},
		"notebook.google.com": {"142.250.2.2"},
		"claude.ai":           {"142.250.1.1"},
	}}}
	runtime.runActiveDoHSelectionWithProbe(context.Background(), sdProbe(plans, &probeMu))

	enabled := *snapshot
	enabled.cfg.SmartDNSEnabled = true
	runtime.snapshot.Store(&enabled)
	runtime.primeSmartDNSFromLastCycle(&enabled)
	if rcode, ip := sdAnswer(runtime, &enabled); rcode != 0 || (ip != "142.250.1.1" && ip != "142.250.2.2") {
		t.Fatalf("primed address after cross-probe: rcode=%d ip=%s", rcode, ip)
	}
	if calls.Load() == 0 {
		t.Fatal("runtime enable must cross-probe the disjoint required-domain answers before priming")
	}
}

func TestSmartDNSLastKnownGoodIsNotServedAfterMaxAge(t *testing.T) {
	runtime, snapshot := sdFixture("primary")
	var probeMu sync.Mutex
	plans := map[string]sdPlan{"primary": sdGreen("142.250.1.1")}
	runtime.runActiveDoHSelectionWithProbe(context.Background(), sdProbe(plans, &probeMu))
	selection, ok := runtime.activeDoHSelector.Current(time.Now())
	if !ok {
		t.Fatal("fixture did not select an endpoint")
	}
	active, ok := runtime.smartDNSActive.get(selection.Generation)
	if !ok {
		t.Fatal("fixture did not publish an active address")
	}
	active.LastKnownGood = true
	active.UpdatedAt = time.Now().Add(-smartDNSLastKnownGoodMaxAge - time.Second)
	runtime.smartDNSActive.set(active)
	if _, ok := runtime.smartDNSCurrentAddress(snapshot); ok {
		t.Fatal("expired last-known-good address must not be exposed as active")
	}
	if rcode, _ := sdAnswer(runtime, snapshot); rcode != 2 {
		t.Fatalf("expired last-known-good address must produce SERVFAIL, rcode=%d", rcode)
	}
}

func TestSmartDNSCrossProbeBudgetIsSharedFairlyAcrossServers(t *testing.T) {
	runtime := &Runtime{}
	var calls atomic.Int32
	runtime.activeDoHIPVerifier = func(context.Context, Check, string, string) (time.Duration, error) {
		calls.Add(1)
		return time.Millisecond, nil
	}
	serverIDs := []string{"alpha", "bravo", "charlie"}
	addresses := []string{
		"142.250.1.1", "142.250.1.2", "142.250.1.3", "142.250.1.4",
		"142.250.1.5", "142.250.1.6", "142.250.1.7", "142.250.1.8",
	}
	checks := make(map[string]Check, len(addresses))
	var results []activedoh.ProbeResult
	for i, address := range addresses {
		domain := fmt.Sprintf("required-%d.example.test", i)
		checks[domain] = Check{Domain: domain, Required: true}
		for _, serverID := range serverIDs {
			results = append(results, activedoh.ProbeResult{
				ServerID: serverID, Domain: domain, Required: true, Success: true,
				Addresses: []string{address},
			})
		}
	}
	req := activedoh.CommonIPRequirement{Enabled: true, Usable: isPublicDoHIP}
	verified := runtime.crossProbeRequiredIPs(context.Background(), checks, results, serverIDs, req)
	if calls.Load() != smartDNSCrossProbeMaxPairs {
		t.Fatalf("cross-probe calls=%d, want global cap %d", calls.Load(), smartDNSCrossProbeMaxPairs)
	}
	for _, serverID := range serverIDs {
		added := 0
		for _, result := range verified {
			if result.ServerID == serverID {
				added += len(result.Addresses) - 1
			}
		}
		if added == 0 {
			t.Errorf("server %s received no cross-probes despite being eligible", serverID)
		}
	}
}
