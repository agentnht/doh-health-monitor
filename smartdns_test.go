package main

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

func smartDNSTestResponse(q []byte, ips ...string) []byte {
	_, _, end, err := parseQuestion(q)
	if err != nil {
		panic(err)
	}
	packet := append([]byte(nil), q[:end]...)
	binary.BigEndian.PutUint16(packet[2:4], 0x8180)
	binary.BigEndian.PutUint16(packet[6:8], uint16(len(ips)))
	for _, raw := range ips {
		ip := net.ParseIP(raw).To4()
		packet = append(packet, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		packet = append(packet, ip...)
	}
	return packet
}

func TestSmartDNSKeepAddressSelectsSingleARecord(t *testing.T) {
	query := makeDNSQuery("chatgpt.com", 1)
	response := smartDNSTestResponse(query, "192.0.2.10", "192.0.2.20")
	got, err := smartDNSKeepAddress(response, 1, "192.0.2.20")
	if err != nil {
		t.Fatal(err)
	}
	if count := dnsAnswerCount(got); count != 2 {
		t.Fatalf("answer count=%d, want original RR count 2", count)
	}
	ips, err := parseActiveDoHAddressRecords(got, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || ips[0] != "192.0.2.20" {
		t.Fatalf("selected answers=%v", ips)
	}
}

func TestSmartDNSKeepAddressRejectsMalformedPacket(t *testing.T) {
	if _, err := smartDNSKeepAddress([]byte{1, 2, 3}, 1, "192.0.2.20"); err == nil {
		t.Fatal("expected malformed packet error")
	}
}

func TestActiveDoHCacheKeySeparatesSmartDNSResults(t *testing.T) {
	query := makeDNSQuery("chatgpt.com", 1)
	raw := activeDoHCacheKey(query, &Snapshot{cfg: Config{SmartDNSEnabled: false}})
	selected := activeDoHCacheKey(query, &Snapshot{cfg: Config{SmartDNSEnabled: true}})
	if raw == selected {
		t.Fatal("raw and SmartDNS cache namespaces must differ")
	}
}

func TestSmartDNSUsesEditableConfiguredChecks(t *testing.T) {
	snapshot := &Snapshot{groups: map[string]Group{
		"google": {Checks: []Check{
			{Domain: "custom.example"},
			{Domain: "chatgpt.com"},
			{Domain: "CUSTOM.example."},
		}},
	}}
	checks := smartDNSConfiguredChecks(snapshot)
	if len(checks) != 2 {
		t.Fatalf("configured checks=%d, want 2 unique entries", len(checks))
	}
	if checks[0].Domain != "custom.example" || checks[1].Domain != "chatgpt.com" {
		t.Fatalf("configured domains=%v, want custom.example and chatgpt.com", []string{checks[0].Domain, checks[1].Domain})
	}
}

func TestSmartDNSBestCandidateScoresThenUsesMeanLatency(t *testing.T) {
	results := map[string]*smartDNSProbeResult{
		"192.0.2.10": {ip: "192.0.2.10", optionalScore: 2, successful: 3, latency: 400 * time.Millisecond},
		"192.0.2.20": {ip: "192.0.2.20", optionalScore: 3, successful: 4, latency: 900 * time.Millisecond},
		"192.0.2.30": {ip: "192.0.2.30", optionalScore: 3, successful: 4, latency: 300 * time.Millisecond},
	}
	best := smartDNSBestCandidate(results)
	if best == nil || best.ip != "192.0.2.30" {
		t.Fatalf("best candidate=%v, want 192.0.2.30", best)
	}
}

func TestSmartDNSBestCandidateUsesOptionalChecksForScore(t *testing.T) {
	results := map[string]*smartDNSProbeResult{
		// More successful required checks do not increase the optional score.
		"192.0.2.10": {ip: "192.0.2.10", optionalScore: 1, successful: 4, latency: 400 * time.Millisecond},
		"192.0.2.20": {ip: "192.0.2.20", optionalScore: 2, successful: 3, latency: 600 * time.Millisecond},
	}
	best := smartDNSBestCandidate(results)
	if best == nil || best.ip != "192.0.2.20" {
		t.Fatalf("best candidate=%v, want 192.0.2.20 (higher optional score)", best)
	}
}

func TestSmartDNSBestCandidateAllowsNoOptionalSuccess(t *testing.T) {
	results := map[string]*smartDNSProbeResult{
		"192.0.2.10": {ip: "192.0.2.10", optionalScore: 0, successful: 2, latency: 300 * time.Millisecond},
	}
	best := smartDNSBestCandidate(results)
	if best == nil || best.ip != "192.0.2.10" {
		t.Fatalf("best candidate=%v, want required-only passing IP", best)
	}
}

func TestSmartDNSBestCandidateDoesNotRejectOptionalFailures(t *testing.T) {
	results := map[string]*smartDNSProbeResult{
		"192.0.2.10": {ip: "192.0.2.10", optionalScore: 0, successful: 0},
		"192.0.2.20": {ip: "192.0.2.20", optionalScore: 0, successful: 0},
	}
	best := smartDNSBestCandidate(results)
	if best == nil || best.ip != "192.0.2.10" {
		t.Fatalf("best candidate=%v, want stable lexical tie winner 192.0.2.10", best)
	}
}

func TestSmartDNSBestCandidateRejectsRequiredCheckFailure(t *testing.T) {
	results := map[string]*smartDNSProbeResult{
		"192.0.2.10": {ip: "192.0.2.10", optionalScore: 7, successful: 8, latency: time.Second, requiredFailed: true},
		"192.0.2.20": {ip: "192.0.2.20", optionalScore: 2, successful: 3, latency: 500 * time.Millisecond},
	}
	best := smartDNSBestCandidate(results)
	if best == nil || best.ip != "192.0.2.20" {
		t.Fatalf("best candidate=%v, want 192.0.2.20", best)
	}
}

func TestSmartDNSActiveAddressIsIndependentOfClientQNAME(t *testing.T) {
	for _, domain := range []string{"google.com", "chatgpt.com", "claude.ai"} {
		query := makeDNSQuery(domain, 1)
		_, _, questionEnd, err := parseQuestion(query)
		if err != nil {
			t.Fatal(err)
		}
		response := smartDNSAddressDNSResponse(query, questionEnd, 1, "1.1.1.1")
		ips, err := parseActiveDoHAddressRecords(response, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(ips) != 1 || ips[0] != "1.1.1.1" {
			t.Fatalf("%s received %v, want the same active server IP 1.1.1.1", domain, ips)
		}
	}
}

func TestSmartDNSBestActiveAddressUsesDomainVotesThenLatency(t *testing.T) {
	scores := map[string]*smartDNSAddressScore{
		"1.1.1.1": {ip: "1.1.1.1", optionalCount: 3, successfulCount: 3, latency: 900 * time.Millisecond},
		"1.1.1.2": {ip: "1.1.1.2", optionalCount: 2, successfulCount: 2, latency: 100 * time.Millisecond},
		"1.1.1.3": {ip: "1.1.1.3", optionalCount: 3, successfulCount: 3, latency: 300 * time.Millisecond},
	}
	if got := bestSmartDNSAddress(scores, true); got != "1.1.1.3" {
		t.Fatalf("best IPv4=%q, want 1.1.1.3 (most domain votes, then lowest mean latency)", got)
	}
}

func TestSmartDNSActiveAddressKeepsAddressFamiliesSeparate(t *testing.T) {
	scores := map[string]*smartDNSAddressScore{
		"1.1.1.1":              {ip: "1.1.1.1", optionalCount: 2, successfulCount: 2, latency: 200 * time.Millisecond},
		"2606:4700:4700::1111": {ip: "2606:4700:4700::1111", optionalCount: 2, successfulCount: 2, latency: 100 * time.Millisecond},
	}
	if got := bestSmartDNSAddress(scores, true); got != "1.1.1.1" {
		t.Fatalf("best IPv4=%q", got)
	}
	if got := bestSmartDNSAddress(scores, false); got != "2606:4700:4700::1111" {
		t.Fatalf("best IPv6=%q", got)
	}
}

func TestSmartDNSActiveAddressStoresOnlyCurrentServerIP(t *testing.T) {
	runtime := &Runtime{}
	runtime.setSmartDNSActiveAddress([]activedoh.ProbeResult{
		{ServerID: "selected", Domain: "one.example", Success: true, Addresses: []string{"1.1.1.1"}, AddressLatencies: []time.Duration{100 * time.Millisecond}},
		{ServerID: "selected", Domain: "two.example", Success: true, Addresses: []string{"1.1.1.1", "1.1.1.2"}, AddressLatencies: []time.Duration{200 * time.Millisecond, 50 * time.Millisecond}},
		{ServerID: "other", Domain: "three.example", Success: true, Addresses: []string{"9.9.9.9"}, AddressLatencies: []time.Duration{10 * time.Millisecond}},
	}, "selected", 42)
	active, ok := runtime.smartDNSActive.get(42)
	if !ok {
		t.Fatal("expected active server address")
	}
	if active.IPv4 != "1.1.1.1" {
		t.Fatalf("active IPv4=%q, want most frequently successful selected-server IP 1.1.1.1", active.IPv4)
	}
	if _, ok := runtime.smartDNSActive.get(41); ok {
		t.Fatal("old selector generation must not read current active IP")
	}
}


func TestSmartDNSActiveIPMustPassEveryRequiredDomain(t *testing.T) {
	runtime := &Runtime{}
	runtime.setSmartDNSActiveAddress([]activedoh.ProbeResult{
		{ServerID: "selected", Domain: "required-one.example", Required: true, Success: true, Addresses: []string{"1.1.1.1", "1.1.1.2"}},
		{ServerID: "selected", Domain: "required-two.example", Required: true, Success: true, Addresses: []string{"1.1.1.2"}},
		{ServerID: "selected", Domain: "optional.example", Success: true, Addresses: []string{"1.1.1.1"}},
	}, "selected", 99)
	active, ok := runtime.smartDNSActive.get(99)
	if !ok {
		t.Fatal("expected an address that passed all required checks")
	}
	if active.IPv4 != "1.1.1.2" {
		t.Fatalf("active IPv4=%q, want 1.1.1.2; 1.1.1.1 missed one required domain", active.IPv4)
	}
}
