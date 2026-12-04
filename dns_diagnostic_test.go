package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func appendDNSDiagnosticMarkerForTest(query []byte) []byte {
	opt := []byte{
		0,           // root owner name
		0, 41,       // OPT RR
		0x04, 0xd0,  // UDP payload size 1232
		0, 0, 0, 0, // extended RCODE, version, flags
		0, 12,       // RDATA length
		0xfd, 0xe9, // private/experimental option code 65001
		0, 8,       // option payload length
		'L', 'U', 'C', 'X', 'D', 'N', 'S', '1',
	}
	query = append(append([]byte(nil), query...), opt...)
	binary.BigEndian.PutUint16(query[10:12], binary.BigEndian.Uint16(query[10:12])+1)
	return query
}

func TestDNSDiagnosticEDNSMarkerRequiresExactOptionAndLoopbackPeer(t *testing.T) {
	query := appendDNSDiagnosticMarkerForTest(makeDNSQuery("example.com", 1))
	loopback := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53000}
	remote := &net.UDPAddr{IP: net.ParseIP("8.8.8.8"), Port: 53000}

	if !hasDNSDiagnosticEDNSOption(query) {
		t.Fatal("valid diagnostic EDNS option was not recognized")
	}
	if !isDNSDiagnosticRequest(query, loopback) {
		t.Fatal("diagnostic marker from loopback peer was not recognized")
	}
	if isDNSDiagnosticRequest(query, remote) {
		t.Fatal("remote peer must not be able to request diagnostic cache bypass")
	}
	if isDNSDiagnosticRequest(makeDNSQuery("example.com", 1), loopback) {
		t.Fatal("ordinary loopback DNS query was misclassified as diagnostic")
	}

	stripped := stripDNSDiagnosticEDNSOption(query)
	if hasDNSDiagnosticEDNSOption(stripped) {
		t.Fatal("diagnostic marker was not removed before forwarding")
	}
	if len(stripped) != len(query)-12 {
		t.Fatalf("stripped query size=%d, want %d", len(stripped), len(query)-12)
	}
	records, err := dnsRRsInSection(stripped, 2)
	if err != nil || len(records) != 1 || records[0].typeCode != 41 || records[0].end-records[0].rdata != 0 {
		t.Fatalf("stripped OPT record is invalid: records=%+v err=%v", records, err)
	}
}

func TestWebUIDiagnosticDNSRequestDoesNotFillSmartHostsCache(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 diagnostic.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	var probes atomic.Int32
	manager := newEnabledSmartHostsForTest(t, source, func(_ context.Context, ip, domain string) error {
		if ip != "8.8.8.8" || domain != "diagnostic.example" {
			return errors.New("unexpected Smart Hosts probe pair")
		}
		probes.Add(1)
		return nil
	})
	runtime := &Runtime{
		dnsSem:     make(chan struct{}, 1),
		smartHosts: manager,
	}
	runtime.snapshot.Store(&Snapshot{cfg: Config{SmartHostsEnabled: true}})

	diagnostic := appendDNSDiagnosticMarkerForTest(makeDNSQuery("diagnostic.example", 1))
	peer := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53000}
	_ = runtime.handleDNSFromPeer(diagnostic, peer)
	if got := probes.Load(); got != 0 {
		t.Fatalf("Web UI diagnostic ran %d Smart Hosts client probes; want zero", got)
	}
	if got := smartHostsCacheSnapshot(manager, "diagnostic.example"); len(got) != 0 {
		t.Fatalf("Web UI diagnostic populated Runtime cache: %v", got)
	}

	// An ordinary DNS request from a client must retain the PR #43 on-demand
	// per-IP path and populate only the requested hostname.
	response := runtime.handleDNS(makeDNSQuery("diagnostic.example", 1))
	addresses, err := parseARecords(response)
	if err != nil || !reflect.DeepEqual(addresses, []string{"8.8.8.8"}) {
		t.Fatalf("client A response=%v err=%v, want [8.8.8.8]", addresses, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for probes.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := probes.Load(); got != 1 {
		t.Fatalf("ordinary client request ran %d probes, want exactly one", got)
	}
	if got := smartHostsCacheSnapshot(manager, "diagnostic.example"); !reflect.DeepEqual(got, []string{"8.8.8.8"}) {
		t.Fatalf("client request did not populate Runtime cache: %v", got)
	}
}
