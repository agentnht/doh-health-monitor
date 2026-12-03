package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type probeRoundTrip func(*http.Request) (*http.Response, error)

func (f probeRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// probeDNSAnswer builds a NOERROR answer for query holding the given addresses.
func probeDNSAnswer(query []byte, ips ...string) []byte {
	_, qtype, end, _ := parseQuestion(query)
	response := append([]byte(nil), query[:end]...)
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	binary.BigEndian.PutUint16(response[4:6], 1)
	binary.BigEndian.PutUint16(response[6:8], uint16(len(ips)))
	for _, raw := range ips {
		ip := net.ParseIP(raw)
		var data []byte
		if qtype == 1 {
			data = ip.To4()
		} else {
			data = ip.To16()
		}
		response = append(response, 0xc0, 0x0c, byte(qtype>>8), byte(qtype), 0, 1, 0, 0, 0, 60, byte(len(data)>>8), byte(len(data)))
		response = append(response, data...)
	}
	return response
}

type probeFixture struct {
	mu          sync.Mutex
	qtypes      []uint16
	probedIPs   []string
	upstream    *UpstreamRuntime
	runtime     *Runtime
	dnsError    error
	probeStatus func(ip string) (int, error)
}

// newProbeFixture serves the given A and AAAA answers and records every DNS
// qtype asked and every address that was actually verified over HTTPS.
func newProbeFixture(t *testing.T, v4, v6 []string) *probeFixture {
	t.Helper()
	f := &probeFixture{runtime: &Runtime{}, probeStatus: func(string) (int, error) { return 200, nil }}
	f.upstream = &UpstreamRuntime{
		cfg: Upstream{ID: "p", URL: "https://p.example/dns-query"},
		client: &http.Client{Transport: probeRoundTrip(func(req *http.Request) (*http.Response, error) {
			if f.dnsError != nil {
				return nil, f.dnsError
			}
			query, _ := io.ReadAll(req.Body)
			_, qtype, _, _ := parseQuestion(query)
			f.mu.Lock()
			f.qtypes = append(f.qtypes, qtype)
			f.mu.Unlock()
			answers := v4
			if qtype == 28 {
				answers = v6
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/dns-message"}},
				Body: io.NopCloser(bytes.NewReader(probeDNSAnswer(query, answers...)))}, nil
		})},
	}
	original := probeActiveDoHIPFunc
	t.Cleanup(func() { probeActiveDoHIPFunc = original })
	probeActiveDoHIPFunc = func(_ context.Context, _, _, ip string) (int, []byte, error) {
		f.mu.Lock()
		f.probedIPs = append(f.probedIPs, ip)
		f.mu.Unlock()
		status, err := f.probeStatus(ip)
		return status, nil, err
	}
	return f
}

func (f *probeFixture) probe(plan activeDoHProbePlan) (result struct {
	Success   bool
	Addresses []string
	Error     string
}) {
	job := activeDoHProbeJob{serverID: "p", upstream: f.upstream, domain: "claude.ai", check: Check{Domain: "claude.ai"}, plan: plan}
	r := f.runtime.probeActiveDoHDomain(context.Background(), job, time.Now())
	result.Success, result.Addresses, result.Error = r.Success, r.Addresses, r.Error
	return result
}

func TestActiveDoHProbePlanFollowsConfiguration(t *testing.T) {
	cases := []struct {
		name         string
		smart, ipv6  bool
		wantSkipIPv6 bool
		wantFirst    bool
	}{
		{"forwarding mode keeps AAAA lookups but stops at the first verified address", false, false, false, true},
		{"forwarding mode, IPv6 switch irrelevant", false, true, false, true},
		{"SmartDNS IPv4 only: no IPv6 work, all addresses", true, false, true, false},
		{"SmartDNS with IPv6 answers: everything", true, true, false, false},
	}
	for _, tc := range cases {
		cfg := defaultConfig()
		cfg.SmartDNSEnabled, cfg.IPv6Enabled = tc.smart, tc.ipv6
		plan := activeDoHProbePlanFor(cfg)
		if plan.skipIPv6 != tc.wantSkipIPv6 || plan.stopAtFirstSuccess != tc.wantFirst {
			t.Errorf("%s: plan=%+v", tc.name, plan)
		}
	}
	if q := (activeDoHProbePlan{}).qtypes(); len(q) != 2 || q[0] != 1 || q[1] != 28 {
		t.Fatalf("the zero plan must be the full probe, got %v", q)
	}
}

func TestVerifyActiveDoHWebsiteIPsStopsAtFirstSuccessUnlessAllRequested(t *testing.T) {
	original := probeActiveDoHIPFunc
	t.Cleanup(func() { probeActiveDoHIPFunc = original })
	ips := []string{"142.250.1.1", "142.250.1.2", "142.250.1.3", "142.250.1.4", "142.250.1.5"}
	var calls []string
	probeActiveDoHIPFunc = func(_ context.Context, _, _, ip string) (int, []byte, error) {
		calls = append(calls, ip)
		if ip == "142.250.1.1" || ip == "142.250.1.2" {
			return 0, nil, errors.New("connection refused")
		}
		return 200, nil, nil
	}
	check := Check{Domain: "claude.ai"}

	addresses, latencies, err := verifyActiveDoHWebsiteIPs(context.Background(), check, "claude.ai", "https://claude.ai/", "claude.ai", ips, true)
	if len(calls) != 3 || len(addresses) != 1 || addresses[0] != "142.250.1.3" || len(latencies) != 1 || err == nil {
		t.Fatalf("first-success mode: calls=%v addresses=%v err=%v", calls, addresses, err)
	}
	calls = nil
	addresses, latencies, _ = verifyActiveDoHWebsiteIPs(context.Background(), check, "claude.ai", "https://claude.ai/", "claude.ai", ips, false)
	if len(calls) != 5 || len(addresses) != 3 || len(latencies) != 3 {
		t.Fatalf("all-addresses mode: calls=%v addresses=%v", calls, addresses)
	}
	if addresses[0] != "142.250.1.3" || addresses[2] != "142.250.1.5" {
		t.Fatalf("order changed: %v", addresses)
	}

	ctx, cancel := context.WithCancel(context.Background())
	calls = nil
	probeActiveDoHIPFunc = func(_ context.Context, _, _, ip string) (int, []byte, error) {
		calls = append(calls, ip)
		cancel()
		return 200, nil, nil
	}
	addresses, _, _ = verifyActiveDoHWebsiteIPs(ctx, check, "claude.ai", "https://claude.ai/", "claude.ai", ips, false)
	if len(calls) != 1 || len(addresses) != 1 {
		t.Fatalf("cancelled context: calls=%v addresses=%v", calls, addresses)
	}
}

func TestProbeActiveDoHDomainSkipsIPv6WhenSmartDNSDoesNotServeIt(t *testing.T) {
	f := newProbeFixture(t, []string{"142.250.1.1", "142.250.1.2"}, []string{"2a00:1450::1"})
	result := f.probe(activeDoHProbePlan{skipIPv6: true})
	if !result.Success || len(result.Addresses) != 2 {
		t.Fatalf("result=%+v", result)
	}
	if len(f.qtypes) != 1 || f.qtypes[0] != 1 {
		t.Fatalf("an IPv4-only SmartDNS must not ask for AAAA, qtypes=%v", f.qtypes)
	}
	for _, ip := range f.probedIPs {
		if strings.Contains(ip, ":") {
			t.Fatalf("an IPv6 address was verified: %v", f.probedIPs)
		}
	}
}

func TestProbeActiveDoHDomainStopsAtFirstAddressOutsideSmartDNS(t *testing.T) {
	f := newProbeFixture(t, []string{"142.250.1.1", "142.250.1.2"}, []string{"2a00:1450::1"})
	result := f.probe(activeDoHProbePlan{stopAtFirstSuccess: true})
	if !result.Success || len(result.Addresses) != 1 || result.Addresses[0] != "142.250.1.1" {
		t.Fatalf("result=%+v", result)
	}
	if len(f.probedIPs) != 1 {
		t.Fatalf("forwarding mode must verify one address, verified %v", f.probedIPs)
	}
	if len(f.qtypes) != 2 {
		t.Fatalf("the AAAA lookup still happens (IPv6-only domains), qtypes=%v", f.qtypes)
	}
}

func TestProbeActiveDoHDomainWithSmartDNSAndIPv6VerifiesEverything(t *testing.T) {
	f := newProbeFixture(t, []string{"142.250.1.1", "142.250.1.2"}, []string{"2a00:1450::1"})
	result := f.probe(activeDoHProbePlan{})
	if !result.Success || len(result.Addresses) != 3 || len(f.probedIPs) != 3 || len(f.qtypes) != 2 {
		t.Fatalf("result=%+v probed=%v qtypes=%v", result, f.probedIPs, f.qtypes)
	}
}

func TestProbeActiveDoHDomainBoundsTheAddressBudget(t *testing.T) {
	var many []string
	for i := 1; i <= 12; i++ {
		many = append(many, fmt.Sprintf("142.250.1.%d", i))
	}
	f := newProbeFixture(t, many, []string{"2a00:1450::1"})
	result := f.probe(activeDoHProbePlan{})
	if len(f.probedIPs) != activeDoHMaxWebsiteIPs || len(result.Addresses) != activeDoHMaxWebsiteIPs {
		t.Fatalf("verified %d addresses, want the budget of %d", len(f.probedIPs), activeDoHMaxWebsiteIPs)
	}
	if len(f.qtypes) != 1 {
		t.Fatalf("a full IPv4 answer must not trigger an AAAA lookup, qtypes=%v", f.qtypes)
	}
	f = newProbeFixture(t, many[:6], []string{"2a00:1450::1", "2a00:1450::2", "2a00:1450::3", "2a00:1450::4"})
	f.probe(activeDoHProbePlan{})
	if len(f.probedIPs) != activeDoHMaxWebsiteIPs {
		t.Fatalf("IPv4+IPv6 together must respect the budget, verified %d", len(f.probedIPs))
	}
}

func TestProbeActiveDoHDomainErrorMessages(t *testing.T) {
	f := newProbeFixture(t, []string{"10.0.0.5", "192.168.1.9"}, nil)
	if result := f.probe(activeDoHProbePlan{}); result.Success || !strings.Contains(result.Error, "no globally routable") || len(f.probedIPs) != 0 {
		t.Fatalf("non-public answers: %+v probed=%v", result, f.probedIPs)
	}
	f = newProbeFixture(t, []string{"142.250.1.1", "142.250.1.2"}, nil)
	f.probeStatus = func(string) (int, error) { return 503, nil }
	if result := f.probe(activeDoHProbePlan{}); result.Success || !strings.HasPrefix(result.Error, "HTTPS probe: ") || len(result.Addresses) != 0 {
		t.Fatalf("failing HTTPS: %+v", result)
	}
	f = newProbeFixture(t, nil, nil)
	f.dnsError = errors.New("dial tcp: connection refused")
	if result := f.probe(activeDoHProbePlan{}); result.Success || !strings.Contains(result.Error, "upstream DNS") {
		t.Fatalf("unreachable upstream: %+v", result)
	}
}

func TestProbeActiveDoHDomainSkipsIPv6WhenSmartDNSDoesNotServeIt(t *testing.T) {}
