package main

import (
	"bytes"
	"encoding/binary"
	"net"
)

const (
	// dnsDiagnosticEDNSOptionCode uses the local/experimental EDNS option range.
	// It is accepted only from a loopback peer and only for the exact marker below.
	dnsDiagnosticEDNSOptionCode    uint16 = 65001
	dnsDiagnosticEDNSOptionPayload        = "LUCXDNS1"
	dnsDiagnosticEDNSOptionFlag           = "+ednsopt=65001:4c554358444e5331"
)

// isDNSDiagnosticRequest identifies only Web UI diagnostics originating from a
// loopback client. A remote client cannot disable Smart Hosts or DNS caching by
// setting an EDNS option in its query.
func isDNSDiagnosticRequest(packet []byte, peer net.Addr) bool {
	return dnsPeerIsLoopback(peer) && hasDNSDiagnosticEDNSOption(packet)
}

func dnsPeerIsLoopback(peer net.Addr) bool {
	if peer == nil {
		return false
	}
	switch address := peer.(type) {
	case *net.UDPAddr:
		return address.IP != nil && address.IP.IsLoopback()
	case *net.TCPAddr:
		return address.IP != nil && address.IP.IsLoopback()
	}
	host, _, err := net.SplitHostPort(peer.String())
	if err != nil {
		host = peer.String()
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hasDNSDiagnosticEDNSOption(packet []byte) bool {
	records, err := dnsRRsInSection(packet, 2)
	if err != nil {
		return false
	}
	for _, record := range records {
		if record.typeCode != 41 {
			continue
		}
		for offset := record.rdata; offset < record.end; {
			if offset+4 > record.end {
				return false
			}
			code := binary.BigEndian.Uint16(packet[offset : offset+2])
			length := int(binary.BigEndian.Uint16(packet[offset+2 : offset+4]))
			valueStart := offset + 4
			valueEnd := valueStart + length
			if valueEnd > record.end {
				return false
			}
			if code == dnsDiagnosticEDNSOptionCode &&
				bytes.Equal(packet[valueStart:valueEnd], []byte(dnsDiagnosticEDNSOptionPayload)) {
				return true
			}
			offset = valueEnd
		}
	}
	return false
}

// stripDNSDiagnosticEDNSOption removes the private marker before forwarding a
// diagnostic query upstream. Other EDNS options and the OPT record are kept.
func stripDNSDiagnosticEDNSOption(packet []byte) []byte {
	records, err := dnsRRsInSection(packet, 2)
	if err != nil {
		return packet
	}
	for _, record := range records {
		if record.typeCode != 41 {
			continue
		}
		for offset := record.rdata; offset < record.end; {
			if offset+4 > record.end {
				return packet
			}
			code := binary.BigEndian.Uint16(packet[offset : offset+2])
			length := int(binary.BigEndian.Uint16(packet[offset+2 : offset+4]))
			valueStart := offset + 4
			valueEnd := valueStart + length
			if valueEnd > record.end {
				return packet
			}
			if code == dnsDiagnosticEDNSOptionCode &&
				bytes.Equal(packet[valueStart:valueEnd], []byte(dnsDiagnosticEDNSOptionPayload)) {
				removed := valueEnd - offset
				result := make([]byte, 0, len(packet)-removed)
				result = append(result, packet[:offset]...)
				result = append(result, packet[valueEnd:]...)
				rdLengthOffset := record.rdata - 2
				rdLength := binary.BigEndian.Uint16(result[rdLengthOffset : rdLengthOffset+2])
				binary.BigEndian.PutUint16(result[rdLengthOffset:rdLengthOffset+2], rdLength-uint16(removed))
				return result
			}
			offset = valueEnd
		}
	}
	return packet
}
