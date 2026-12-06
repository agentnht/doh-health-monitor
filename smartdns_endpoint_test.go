package main

import (
	"context"
	"sync"
	"testing"

	"lucx-doh-health-monitor/internal/activedoh"
	"time"
)

func TestSmartDNSReturnsSelectedDoHEndpointIPNotControlWebsiteIPs(t *testing.T) {
	runtime, snapshot := sdFixture("primary")
	var mu sync.Mutex
	plans := map[string]sdPlan{"primary": {dur: 10 * time.Millisecond, perDomain: map[string][]string{
		"gemini.google.com":   {"142.250.1.1"},
		"notebook.google.com": {"142.250.2.2"},
		"claude.ai":           {"142.250.3.3"},
	}}}
	if !runtime.runActiveDoHSelectionWithProbe(context.Background(), sdProbe(plans, &mu)) {
		t.Fatal("ActiveDoH selection cycle failed")
	}

	status := runtime.smartDNSStatus(snapshot)
	if !status.Active || status.IPv4 != sdEndpointIPv4 {
		t.Fatalf("SmartDNS status=%+v, want selected DoH endpoint IP %s", status, sdEndpointIPv4)
	}
	for _, domain := range []string{"google.com", "chatgpt.com", "claude.ai"} {
		query := makeDNSQuery(domain, 1)
		response := runtime.activeDoHDNSResponse(query, snapshot)
		ips, err := parseActiveDoHAddressRecords(response, 1)
		if err != nil || dnsRCode(response) != 0 || len(ips) != 1 || ips[0] != sdEndpointIPv4 {
			t.Fatalf("%s: answer=%v rcode=%d err=%v; want endpoint IP %s", domain, ips, dnsRCode(response), err, sdEndpointIPv4)
		}
	}
}

func TestSmartDNSDoesNotPublishResolvedCandidateWithoutEndpointProbe(t *testing.T) {
	_, snapshot := sdFixture("primary")
	upstream := snapshot.upstreams["primary"]
	upstream.bootstrap.mu.Lock()
	upstream.bootstrap.lastProbe = nil
	upstream.bootstrap.mu.Unlock()

	candidate := activedoh.Candidate{
		ServerID: "primary",
		IPv4:     []string{sdEndpointIPv4},
	}
	ipv4, ipv6 := smartDNSActiveDoHEndpointIPs(snapshot, candidate)
	if ipv4 != "" || ipv6 != "" {
		t.Fatalf("bootstrap candidate escaped without endpoint probe: ipv4=%q ipv6=%q", ipv4, ipv6)
	}
}

func TestSmartDNSBootstrapAddressRequiresSuccessfulEndpointProbe(t *testing.T) {
	probes := []DoHIPProbeStatus{
		{IP: "45.8.146.108", Result: "ok", ResponseMS: 80},
		{IP: "45.8.146.110", Result: "ok", ResponseMS: 25},
		{IP: "2001:4860:4860::8888", Result: "ok", ResponseMS: 40},
	}
	if got := smartDNSBootstrapIPForFamily("45.8.146.108", probes, true); got != "45.8.146.108" {
		t.Fatalf("selected IPv4=%q, want selected bootstrap IP", got)
	}
	if got := smartDNSBootstrapIPForFamily("", probes, true); got != "45.8.146.110" {
		t.Fatalf("fallback IPv4=%q, want fastest successful endpoint probe", got)
	}
	if got := smartDNSBootstrapIPForFamily("", probes, false); got != "2001:4860:4860::8888" {
		t.Fatalf("IPv6=%q, want successful IPv6 bootstrap IP", got)
	}
	if got := smartDNSBootstrapIPForFamily("45.8.146.108", []DoHIPProbeStatus{{IP: "45.8.146.108", Result: "error"}}, true); got != "" {
		t.Fatalf("failed bootstrap probe was accepted: %s", got)
	}
	if got := smartDNSBootstrapIPForFamily("45.8.146.108", nil, true); got != "" {
		t.Fatalf("selected bootstrap IP without probe history was accepted: %s", got)
	}
	if got := smartDNSBootstrapIPForFamily("", nil, true); got != "" {
		t.Fatalf("raw resolved bootstrap IP without probe history was accepted: %s", got)
	}
}
