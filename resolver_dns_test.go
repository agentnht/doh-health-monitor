package main

import (
	"encoding/binary"
	"testing"
)

func dnsResponseWithRCode(query []byte, rcode uint16) []byte {
	response := newDNSResponseHeader(query)
	_, _, questionEnd, err := parseQuestion(query)
	if err == nil && questionEnd <= len(query) {
		response = append(response, query[12:questionEnd]...)
	}
	flags := binary.BigEndian.Uint16(response[2:4])
	binary.BigEndian.PutUint16(response[2:4], (flags&0xfff0)|(rcode&0x000f))
	return response
}

func TestRRMeaningOfOPTIsNotARecordTTL(t *testing.T) {
	query := makeDNSQuery("edns.example", 1)
	packet := testAResponse(query, 120)
	binary.BigEndian.PutUint16(packet[10:12], 1)
	packet = append(packet, 0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0, 0)
	positions, err := rrTTLPositions(packet)
	if err != nil {
		t.Fatal(err)
	}
	if len(positions) != 1 {
		t.Fatalf("TTL positions=%v; OPT must be excluded", positions)
	}
	if got := binary.BigEndian.Uint32(packet[positions[0] : positions[0]+4]); got != 120 {
		t.Fatalf("answer TTL=%d, want 120", got)
	}
}

func TestSystemResolverLoopGuardOnlyRejectsPort53Listener(t *testing.T) {
	tests := []struct {
		name      string
		listeners []string
		server    string
		want      bool
	}{
		{name: "same address and port", listeners: []string{"127.0.0.1:53"}, server: "127.0.0.1", want: true},
		{name: "plugin default port 5355 is not a loop", listeners: []string{"127.0.0.1:5355"}, server: "127.0.0.1", want: false},
		{name: "different address", listeners: []string{"127.0.0.1:53"}, server: "8.8.8.8", want: false},
		{name: "wildcard listener", listeners: []string{"0.0.0.0:53"}, server: "127.0.0.1", want: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resolver := &systemDNSResolver{listenerAddresses: test.listeners}
			if got := resolver.pointsBackToPluginListener(test.server); got != test.want {
				t.Fatalf("pointsBackToPluginListener(%q)=%t, want %t", test.server, got, test.want)
			}
		})
	}
}
