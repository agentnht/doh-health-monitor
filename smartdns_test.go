package main

import (
	"testing"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

func TestActiveDoHCacheKeySeparatesSmartDNSResults(t *testing.T) {
	query := makeDNSQuery("chatgpt.com", 1)
	raw := activeDoHCacheKey(query, &Snapshot{cfg: Config{SmartDNSEnabled: false}})
	selected := activeDoHCacheKey(query, &Snapshot{cfg: Config{SmartDNSEnabled: true}})
	if raw == selected {
		t.Fatal("raw and SmartDNS cache namespaces must differ")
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
