package main

import (
	"encoding/binary"
	"testing"
)

func upperDNSQuestionName(query []byte) []byte {
	out := append([]byte(nil), query...)
	end, err := skipName(out, 12)
	if err != nil {
		return out
	}
	for offset := 12; offset < end; {
		length := int(out[offset])
		offset++
		if length == 0 {
			break
		}
		for i := offset; i < offset+length; i++ {
			if out[i] >= 'a' && out[i] <= 'z' {
				out[i] -= 'a' - 'A'
			}
		}
		offset += length
	}
	return out
}

func dnsEDNSOption(code uint16, data []byte) []byte {
	option := make([]byte, 4, 4+len(data))
	binary.BigEndian.PutUint16(option[:2], code)
	binary.BigEndian.PutUint16(option[2:4], uint16(len(data)))
	return append(option, data...)
}

func dnsQueryWithOPT(query []byte, payload uint16, flags uint16, options ...[]byte) []byte {
	out := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(out[10:12], 1)
	opt := []byte{0, 0, 41, byte(payload >> 8), byte(payload), 0, 0, byte(flags >> 8), byte(flags), 0, 0}
	for _, option := range options {
		opt = append(opt, option...)
	}
	binary.BigEndian.PutUint16(opt[9:11], uint16(len(opt)-11))
	return append(out, opt...)
}

func TestCacheKeyCanonicalizesQuestionCaseAndEDNSPadding(t *testing.T) {
	lower := makeDNSQuery("www.example.test", 1)
	upper := upperDNSQuestionName(lower)
	binary.BigEndian.PutUint16(upper[:2], 0x9876)
	paddingA := dnsEDNSOption(12, make([]byte, 16))
	paddingB := dnsEDNSOption(12, make([]byte, 31))
	queryA := dnsQueryWithOPT(lower, 1232, 0x8000, paddingA)
	queryB := dnsQueryWithOPT(upper, 1232, 0x8000, paddingB)

	if gotA, gotB := cacheKey(queryA), cacheKey(queryB); gotA != gotB {
		t.Fatal("case-randomized QNAME and different EDNS Padding lengths should share a cache key")
	}
}

func TestCacheKeyPreservesSemanticDNSAndEDNSInputs(t *testing.T) {
	base := makeDNSQuery("service.example.test", 1)
	cookieA := dnsEDNSOption(10, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	cookieB := dnsEDNSOption(10, []byte{8, 7, 6, 5, 4, 3, 2, 1})
	ecsA := dnsEDNSOption(8, []byte{0, 1, 24, 0xc0, 0x00, 0x02})
	ecsB := dnsEDNSOption(8, []byte{0, 1, 24, 0xc6, 0x33, 0x64})
	baseWithCookie := dnsQueryWithOPT(base, 1232, 0, cookieA)
	cookieChanged := dnsQueryWithOPT(base, 1232, 0, cookieB)
	ecsChanged := dnsQueryWithOPT(base, 1232, 0, ecsA)
	ecsOtherNetwork := dnsQueryWithOPT(base, 1232, 0, ecsB)
	dnssecRequested := dnsQueryWithOPT(base, 1232, 0x8000, cookieA)
	differentType := dnsQueryWithOPT(makeDNSQuery("service.example.test", 28), 1232, 0, cookieA)
	cdRequested := dnsQueryWithOPT(base, 1232, 0x0010, cookieA)

	if cacheKey(ecsChanged) == cacheKey(ecsOtherNetwork) {
		t.Fatal("different ECS prefixes must remain distinct")
	}
	for name, other := range map[string][]byte{
		"DNS COOKIE":           cookieChanged,
		"ECS":                  ecsChanged,
		"different ECS prefix": ecsOtherNetwork,
		"DNSSEC DO flag":       dnssecRequested,
		"QTYPE":                differentType,
		"CD flag":              cdRequested,
	} {
		if cacheKey(baseWithCookie) == cacheKey(other) {
			t.Errorf("%s must remain part of the cache key", name)
		}
	}
	if cacheKey(dnsQueryWithOPT(base, 1232, 0, cookieA)) == cacheKey(dnsQueryWithOPT(base, 1232, 0, cookieA, ecsA)) {
		t.Fatal("adding ECS must change the cache key")
	}
}

func TestCacheGetForQueryRestoresClientQNAMECaseAndID(t *testing.T) {
	originalQuery := makeDNSQuery("www.example.test", 1)
	clientQuery := upperDNSQuestionName(originalQuery)
	binary.BigEndian.PutUint16(clientQuery[:2], 0x4567)
	response := testAResponse(originalQuery, 90)
	config := CacheConfig{Enabled: true, MinTTL: 1, MaxTTL: 120, MaxEntries: 8, MaxBytes: 4096}
	runtime := &Runtime{cache: make(map[string]cacheItem)}
	runtime.cachePut(cacheKey(originalQuery), response, config)

	got, ok := runtime.cacheGetForQuery(cacheKey(clientQuery), clientQuery, 0)
	if !ok {
		t.Fatal("case-randomized query did not hit the normalized cache entry")
	}
	if packetID(got) != packetID(clientQuery) {
		t.Fatalf("response ID=%#x, want %#x", packetID(got), packetID(clientQuery))
	}
	name, qtype, _, err := parseQuestion(got)
	if err != nil || qtype != 1 {
		t.Fatalf("cached response question parse: name=%q type=%d err=%v", name, qtype, err)
	}
	queryName, _, _, _ := parseQuestion(clientQuery)
	if name != queryName {
		t.Fatalf("cached response QNAME case=%q, want client case %q", name, queryName)
	}
}

func TestCacheKeyHandlesShortAndMalformedPackets(t *testing.T) {
	for length := 0; length <= 12; length++ {
		packet := make([]byte, length)
		_ = cacheKey(packet)
		rewriteDNSQuestionCase(packet, packet)
	}
	malformed := makeDNSQuery("bad.example.test", 1)
	malformed[12] = 0xc0
	_ = cacheKey(malformed)
}
