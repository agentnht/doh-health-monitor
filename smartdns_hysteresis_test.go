package main

import (
	"testing"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

const (
	hystA = "142.250.1.1"
	hystB = "142.250.1.2"
)

type hystAddr struct {
	ip  string
	lat time.Duration
}

func hystResult(domain string, required bool, addrs ...hystAddr) activedoh.ProbeResult {
	result := activedoh.ProbeResult{ServerID: "s", Domain: domain, Required: required, Success: len(addrs) > 0, CheckedAt: time.Now()}
	for _, a := range addrs {
		result.Addresses = append(result.Addresses, a.ip)
		result.AddressLatencies = append(result.AddressLatencies, a.lat)
	}
	return result
}

// two required domains verified on both addresses; optional votes for B when requested
func hystCycle(latA, latB time.Duration, optionalForB bool) []activedoh.ProbeResult {
	both := []hystAddr{{hystA, latA}, {hystB, latB}}
	results := []activedoh.ProbeResult{hystResult("one.example", true, both...), hystResult("two.example", true, both...)}
	if optionalForB {
		results = append(results, hystResult("opt.example", false, hystAddr{hystB, latB}))
	}
	return results
}

func hystActive(t *testing.T, r *Runtime, generation uint64) string {
	t.Helper()
	current, ok := r.smartDNSActive.get(generation)
	if !ok {
		t.Fatal("no active address")
	}
	return current.IPv4
}

func ms(v int) time.Duration { return time.Duration(v) * time.Millisecond }

func TestSmartDNSAddressDoesNotFlapOnLatencyNoise(t *testing.T) {
	r := &Runtime{}
	noise := [][2]int{{40, 42}, {43, 41}, {40, 44}, {46, 45}, {41, 43}, {44, 40}, {47, 30}}
	for i, pair := range noise {
		r.setSmartDNSActiveAddress(hystCycle(ms(pair[0]), ms(pair[1]), false), "s", 1)
		if got := hystActive(t, r, 1); got != hystA {
			t.Fatalf("cycle %d latencies %v: address changed to %s", i+1, pair, got)
		}
	}
}

func TestSmartDNSAddressSwitchNeedsDecisiveWinInConsecutiveCycles(t *testing.T) {
	r := &Runtime{}
	r.setSmartDNSActiveAddress(hystCycle(ms(100), ms(100), false), "s", 1)
	if hystActive(t, r, 1) != hystA {
		t.Fatal("initial pick")
	}
	// B becomes decisively faster: first cycle only records the challenger.
	r.setSmartDNSActiveAddress(hystCycle(ms(100), ms(40), false), "s", 1)
	if got := hystActive(t, r, 1); got != hystA {
		t.Fatalf("switched after one cycle: %s", got)
	}
	// Second consecutive win switches.
	r.setSmartDNSActiveAddress(hystCycle(ms(100), ms(40), false), "s", 1)
	if got := hystActive(t, r, 1); got != hystB {
		t.Fatalf("did not switch after two decisive cycles: %s", got)
	}
	// Challenger state is reset after the switch: A needs two cycles to win it back.
	r.setSmartDNSActiveAddress(hystCycle(ms(20), ms(100), false), "s", 1)
	if got := hystActive(t, r, 1); got != hystB {
		t.Fatalf("switched back after one cycle: %s", got)
	}
}

func TestSmartDNSAddressChallengerStreakIsResetByAnIndecisiveCycle(t *testing.T) {
	r := &Runtime{}
	r.setSmartDNSActiveAddress(hystCycle(ms(100), ms(100), false), "s", 1)
	r.setSmartDNSActiveAddress(hystCycle(ms(100), ms(40), false), "s", 1) // 1/2
	r.setSmartDNSActiveAddress(hystCycle(ms(100), ms(90), false), "s", 1) // not decisive: reset
	r.setSmartDNSActiveAddress(hystCycle(ms(100), ms(40), false), "s", 1) // 1/2 again
	if got := hystActive(t, r, 1); got != hystA {
		t.Fatalf("non-consecutive wins must not switch: %s", got)
	}
	// An absolute gain below the minimum is not decisive even when the ratio is.
	r2 := &Runtime{}
	r2.setSmartDNSActiveAddress(hystCycle(ms(30), ms(30), false), "s", 1)
	for i := 0; i < 4; i++ {
		r2.setSmartDNSActiveAddress(hystCycle(ms(30), ms(10), false), "s", 1) // -66% but only 20 ms
	}
	if got := hystActive(t, r2, 1); got != hystA {
		t.Fatalf("a 20 ms gain must not count: %s", got)
	}
}

func TestSmartDNSAddressThatStopsPassingRequiredChecksIsReplacedImmediately(t *testing.T) {
	r := &Runtime{}
	r.setSmartDNSActiveAddress(hystCycle(ms(40), ms(60), false), "s", 1)
	if hystActive(t, r, 1) != hystA {
		t.Fatal("initial pick")
	}
	// A is no longer verified for the second required domain; B still is for both.
	results := []activedoh.ProbeResult{
		hystResult("one.example", true, hystAddr{hystA, ms(40)}, hystAddr{hystB, ms(60)}),
		hystResult("two.example", true, hystAddr{hystB, ms(60)}),
	}
	r.setSmartDNSActiveAddress(results, "s", 1)
	if got := hystActive(t, r, 1); got != hystB {
		t.Fatalf("invalid address kept: %s", got)
	}
}

func TestSmartDNSAddressMoreOptionalVotesAreDecisiveAfterConfirmation(t *testing.T) {
	r := &Runtime{}
	r.setSmartDNSActiveAddress(hystCycle(ms(40), ms(40), false), "s", 1)
	r.setSmartDNSActiveAddress(hystCycle(ms(40), ms(40), true), "s", 1)
	if got := hystActive(t, r, 1); got != hystA {
		t.Fatalf("one cycle of extra votes must not switch: %s", got)
	}
	r.setSmartDNSActiveAddress(hystCycle(ms(40), ms(40), true), "s", 1)
	if got := hystActive(t, r, 1); got != hystB {
		t.Fatalf("two cycles of extra votes must switch: %s", got)
	}
}

func TestSmartDNSAddressHysteresisDoesNotCrossSelections(t *testing.T) {
	r := &Runtime{}
	r.setSmartDNSActiveAddress(hystCycle(ms(40), ms(60), false), "s", 1)
	// A different selection generation starts fresh: the best address wins at once.
	r.setSmartDNSActiveAddress(hystCycle(ms(60), ms(58), false), "s", 2)
	if got := hystActive(t, r, 2); got != hystB {
		t.Fatalf("new selection must pick the best address immediately: %s", got)
	}
	if _, ok := r.smartDNSActive.get(1); ok {
		t.Fatal("the old generation must not be served any more")
	}
}

func TestSmartDNSActiveStateTimestampsAndLastKnownGoodFlag(t *testing.T) {
	r := &Runtime{}
	r.setSmartDNSActiveAddress(hystCycle(ms(40), ms(60), false), "s", 1)
	first, _ := r.smartDNSActive.get(1)
	if first.Since.IsZero() || first.LastKnownGood {
		t.Fatalf("fresh address: %+v", first)
	}
	time.Sleep(15 * time.Millisecond)
	r.setSmartDNSActiveAddress(hystCycle(ms(41), ms(60), false), "s", 1) // same address re-verified
	again, _ := r.smartDNSActive.get(1)
	if !again.Since.Equal(first.Since) || !again.UpdatedAt.After(first.UpdatedAt) {
		t.Fatalf("Since must stay and UpdatedAt advance: first=%+v again=%+v", first, again)
	}
	// A cycle with no usable address keeps the old one and flags it.
	r.setSmartDNSActiveAddress([]activedoh.ProbeResult{hystResult("one.example", true), hystResult("two.example", true)}, "s", 1)
	kept, ok := r.smartDNSActive.get(1)
	if !ok || kept.IPv4 != hystA || !kept.LastKnownGood || !kept.UpdatedAt.Equal(again.UpdatedAt) {
		t.Fatalf("last known good: ok=%v %+v", ok, kept)
	}
	// A fresh result clears the flag again.
	r.setSmartDNSActiveAddress(hystCycle(ms(40), ms(60), false), "s", 1)
	if fresh, _ := r.smartDNSActive.get(1); fresh.LastKnownGood {
		t.Fatal("flag must clear after a successful cycle")
	}
}
