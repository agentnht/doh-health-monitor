package activedoh

import (
	"net"
	"testing"
	"time"
)

func commonIPCandidate(id string, now time.Time) Candidate {
	return Candidate{Type: "doh", ServerID: id, URL: "https://" + id + ".example/dns-query", Hostname: id + ".example", IPv4: []string{"1.1.1.1"}, ResolvedAt: now}
}

func requiredResult(id, domain string, now time.Time, addresses ...string) ProbeResult {
	return ProbeResult{ServerID: id, Domain: domain, Required: true, Success: len(addresses) > 0, CheckedAt: now, Addresses: addresses}
}

func TestCommonRequiredAddressesIntersectsRequiredChecksOnly(t *testing.T) {
	now := time.Now()
	results := []ProbeResult{
		requiredResult("a", "one.example", now, "8.8.8.8", "8.8.4.4", "2001:4860::1"),
		requiredResult("a", "two.example", now, "8.8.4.4", "8.8.8.8"),
		{ServerID: "a", Domain: "optional.example", Success: true, CheckedAt: now, Addresses: []string{"9.9.9.9"}},
	}
	common, required, failed := CommonRequiredAddresses(results, "a", CommonIPRequirement{Enabled: true})
	if failed || required != 2 || len(common) != 2 || common[0] != "8.8.4.4" || common[1] != "8.8.8.8" {
		t.Fatalf("common=%v required=%d failed=%v", common, required, failed)
	}
	// IPv6 only counts when allowed.
	results = []ProbeResult{requiredResult("a", "one.example", now, "2001:4860::1"), requiredResult("a", "two.example", now, "2001:4860::1")}
	if common, _, _ := CommonRequiredAddresses(results, "a", CommonIPRequirement{Enabled: true}); len(common) != 0 {
		t.Fatalf("IPv6 must be ignored when not allowed: %v", common)
	}
	if common, _, _ := CommonRequiredAddresses(results, "a", CommonIPRequirement{Enabled: true, AllowIPv6: true}); len(common) != 1 {
		t.Fatalf("IPv6 must count when allowed: %v", common)
	}
	// The usable predicate is applied.
	onlyGoogle := CommonIPRequirement{Enabled: true, Usable: func(ip net.IP) bool { return ip.String() == "8.8.8.8" }}
	results = []ProbeResult{requiredResult("a", "one.example", now, "8.8.8.8", "8.8.4.4"), requiredResult("a", "two.example", now, "8.8.8.8", "8.8.4.4")}
	if common, _, _ := CommonRequiredAddresses(results, "a", onlyGoogle); len(common) != 1 || common[0] != "8.8.8.8" {
		t.Fatalf("predicate not applied: %v", common)
	}
	// A failed required check reports failure and no addresses.
	results = []ProbeResult{requiredResult("a", "one.example", now, "8.8.8.8"), requiredResult("a", "two.example", now)}
	if common, required, failed := CommonRequiredAddresses(results, "a", CommonIPRequirement{Enabled: true}); !failed || required != 2 || len(common) != 0 {
		t.Fatalf("common=%v required=%d failed=%v", common, required, failed)
	}
}

func TestSelectorCommonIPGateExcludesDisjointServerOnlyWhenEnabled(t *testing.T) {
	now := time.Now()
	candidates := []Candidate{commonIPCandidate("a", now), commonIPCandidate("b", now)}
	results := []ProbeResult{
		requiredResult("a", "one.example", now, "8.8.8.8"), requiredResult("a", "two.example", now, "8.8.4.4"),
		requiredResult("b", "one.example", now, "9.9.9.9"), requiredResult("b", "two.example", now, "9.9.9.9"),
	}
	// Gate off (non-SmartDNS behaviour): the alphabetically first server wins on a tie.
	selector := NewSelector(DefaultPolicy())
	if selection, ok := selector.Select(candidates, results, now); !ok || selection.Candidate.ServerID != "a" {
		t.Fatalf("gate off: %+v ok=%v", selection, ok)
	}
	// Gate on: server a has no common address and is not healthy.
	selector = NewSelector(DefaultPolicy())
	selector.SetCommonIPRequirement(CommonIPRequirement{Enabled: true})
	selection, ok := selector.Select(candidates, results, now)
	if !ok || selection.Candidate.ServerID != "b" {
		t.Fatalf("gate on: %+v ok=%v", selection, ok)
	}
	for _, candidate := range selector.HealthyFallbackCandidates("b") {
		if candidate.ServerID == "a" {
			t.Fatal("a server without a common address must not be a healthy fallback")
		}
	}
	// Nothing healthy at all: withdraw instead of keeping a server that cannot serve an address.
	only := []ProbeResult{requiredResult("a", "one.example", now, "8.8.8.8"), requiredResult("a", "two.example", now, "8.8.4.4")}
	selector = NewSelector(DefaultPolicy())
	selector.SetCommonIPRequirement(CommonIPRequirement{Enabled: true})
	if _, ok := selector.Select(candidates[:1], only, now); ok {
		t.Fatal("a server without any common address must not be selected")
	}
	// No required checks configured: the gate has nothing to enforce.
	optional := []ProbeResult{{ServerID: "a", Domain: "one.example", Success: true, CheckedAt: now, Addresses: []string{"8.8.8.8"}}}
	selector = NewSelector(DefaultPolicy())
	selector.SetCommonIPRequirement(CommonIPRequirement{Enabled: true})
	if _, ok := selector.Select(candidates[:1], optional, now); !ok {
		t.Fatal("without required checks the gate must not reject")
	}
}
