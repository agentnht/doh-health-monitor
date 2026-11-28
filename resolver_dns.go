package main

import (
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"strings"
)

func prepareDNSResponseForCache(response []byte, maxTTL uint32) bool {
	if len(response) < 12 || maxTTL == 0 {
		return false
	}
	rcode := dnsRCode(response)
	answerCount := dnsAnswerCount(response)
	if rcode != 0 && rcode != 3 {
		return false
	}
	negative := rcode == 3
	if rcode == 0 {
		var err error
		negative, err = noErrorResponseIsNODATA(response)
		if err != nil {
			return false
		}
	}
	if negative {
		negativeTTL, ok := negativeSOATTL(response)
		if !ok || negativeTTL == 0 {
			return false
		}
		if negativeTTL > maxTTL {
			negativeTTL = maxTTL
		}
		if !setSOARRTTLs(response, negativeTTL) {
			return false
		}
	} else if answerCount == 0 {
		return false
	}

	positions, err := rrTTLPositions(response)
	if err != nil || len(positions) == 0 {
		return false
	}
	for _, offset := range positions {
		ttl := binary.BigEndian.Uint32(response[offset : offset+4])
		if ttl > maxTTL {
			binary.BigEndian.PutUint32(response[offset:offset+4], maxTTL)
		}
	}
	ttl, ok := minResponseTTL(response)
	return ok && ttl > 0
}

// noErrorResponseIsNODATA recognizes NOERROR responses that do not
// contain the requested RR type in Answer, including responses with CNAME
// records but no terminal A/AAAA. Such responses are cacheable only when
// prepareMode2ResponseForCache can derive a valid negative TTL from SOA.
func mode2NoErrorResponseIsNODATA(response []byte) (bool, error) {
	if len(response) < 12 || binary.BigEndian.Uint16(response[4:6]) != 1 {
		return false, errors.New("DNS response must contain exactly one question")
	}
	_, qtype, _, err := parseQuestion(response)
	if err != nil {
		return false, err
	}
	answers, err := dnsRRsInSection(response, 0)
	if err != nil {
		return false, err
	}
	for _, answer := range answers {
		if answer.typeCode == qtype {
			return false, nil
		}
	}
	return true, nil
}

type dnsRRView struct {
	typeCode  uint16
	ttlOffset int
	rdata     int
	end       int
}

func dnsRRsInSection(packet []byte, wantedSection int) ([]dnsRRView, error) {
	if len(packet) < 12 || wantedSection < 0 || wantedSection > 2 {
		return nil, errors.New("invalid DNS message or section")
	}
	offset := 12
	questionCount := int(binary.BigEndian.Uint16(packet[4:6]))
	for i := 0; i < questionCount; i++ {
		next, err := skipName(packet, offset)
		if err != nil || next+4 > len(packet) {
			return nil, errors.New("truncated DNS question")
		}
		offset = next + 4
	}
	counts := []int{
		int(binary.BigEndian.Uint16(packet[6:8])),
		int(binary.BigEndian.Uint16(packet[8:10])),
		int(binary.BigEndian.Uint16(packet[10:12])),
	}
	records := make([]dnsRRView, 0)
	for section, count := range counts {
		for i := 0; i < count; i++ {
			next, err := skipName(packet, offset)
			if err != nil || next+10 > len(packet) {
				return nil, errors.New("truncated DNS resource record")
			}
			typeCode := binary.BigEndian.Uint16(packet[next : next+2])
			dataLength := int(binary.BigEndian.Uint16(packet[next+8 : next+10]))
			dataOffset := next + 10
			end := dataOffset + dataLength
			if end > len(packet) {
				return nil, errors.New("truncated DNS resource record data")
			}
			if section == wantedSection {
				records = append(records, dnsRRView{
					typeCode: typeCode, ttlOffset: next + 4, rdata: dataOffset, end: end,
				})
			}
			offset = end
		}
	}
	return records, nil
}

func negativeSOATTL(packet []byte) (uint32, bool) {
	records, err := dnsRRsInSection(packet, 1)
	if err != nil {
		return 0, false
	}
	var best uint32
	found := false
	for _, record := range records {
		if record.typeCode != 6 {
			continue
		}
		mnameEnd, err := skipName(packet, record.rdata)
		if err != nil {
			continue
		}
		rnameEnd, err := skipName(packet, mnameEnd)
		if err != nil || rnameEnd+20 != record.end {
			continue
		}
		soaTTL := binary.BigEndian.Uint32(packet[record.ttlOffset : record.ttlOffset+4])
		minimum := binary.BigEndian.Uint32(packet[rnameEnd+16 : rnameEnd+20])
		ttl := soaTTL
		if minimum < ttl {
			ttl = minimum
		}
		if !found || ttl < best {
			best, found = ttl, true
		}
	}
	return best, found
}

func setSOARRTTLs(packet []byte, ttl uint32) bool {
	records, err := dnsRRsInSection(packet, 1)
	if err != nil {
		return false
	}
	found := false
	for _, record := range records {
		if record.typeCode == 6 {
			binary.BigEndian.PutUint32(packet[record.ttlOffset:record.ttlOffset+4], ttl)
			found = true
		}
	}
	return found
}

func (r *systemDNSResolver) pointsBackToPluginListener(server string) bool {
	host, _, _ := strings.Cut(strings.TrimSpace(server), "%")
	serverIP := net.ParseIP(host)
	if serverIP == nil {
		return false
	}
	for _, raw := range r.listenerAddresses {
		listenerHost, listenerPort, err := net.SplitHostPort(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(listenerPort)
		if err != nil || port != 53 {
			continue
		}
		listenerHost = strings.Trim(listenerHost, "[]")
		if listenerHost == "" {
			return true
		}
		if strings.EqualFold(listenerHost, "localhost") {
			if serverIP.IsLoopback() {
				return true
			}
			continue
		}
		listenerIP := net.ParseIP(listenerHost)
		if listenerIP != nil && (listenerIP.IsUnspecified() || listenerIP.Equal(serverIP)) {
			return true
		}
	}
	return false
}
