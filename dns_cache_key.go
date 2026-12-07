package main

import (
	"crypto/sha256"
	"encoding/binary"
	"strings"
)

// cacheKey identifies DNS requests by their protocol semantics rather than by
// transaction ID, QNAME letter case, or EDNS Padding bytes. DNS COOKIE, ECS,
// DO/CD flags and all other EDNS options remain part of the key because they
// can affect response contents or client-specific response validation.
func cacheKey(packet []byte) string {
	canonical := canonicalDNSCacheQuery(packet)
	sum := sha256.Sum256(canonical)
	return string(sum[:])
}

func canonicalDNSCacheQuery(packet []byte) []byte {
	canonical := append([]byte(nil), packet...)
	if len(canonical) >= 2 {
		canonical[0], canonical[1] = 0, 0
	}
	if len(canonical) < 12 {
		return canonical
	}

	// Queries with a single uncompressed question can safely share a key
	// across DNS 0x20 case randomization. Leave compressed or multi-question
	// messages byte-exact rather than risk aliasing a different wire question.
	if len(canonical) > 12 && binary.BigEndian.Uint16(canonical[4:6]) == 1 && canonical[12]&0xc0 == 0 {
		nameEnd, err := skipName(canonical, 12)
		if err == nil && nameEnd+4 <= len(canonical) {
			for offset := 12; offset < nameEnd; {
				labelLen := int(canonical[offset])
				offset++
				if labelLen == 0 {
					break
				}
				if labelLen > 63 || offset+labelLen > nameEnd {
					break
				}
				for i := offset; i < offset+labelLen; i++ {
					if canonical[i] >= 'A' && canonical[i] <= 'Z' {
						canonical[i] += 'a' - 'A'
					}
				}
				offset += labelLen
			}
		}
	}

	if withoutPadding, changed, ok := stripEDNSPaddingForCacheKey(canonical); ok && changed {
		return withoutPadding
	}
	return canonical
}

// stripEDNSPaddingForCacheKey removes only EDNS option 12 from OPT records.
// Every other option remains byte-for-byte, including DNS COOKIE and ECS.
// It returns ok=false for malformed DNS sections/options, in which case the
// caller retains the original packet as its key material.
func stripEDNSPaddingForCacheKey(packet []byte) ([]byte, bool, bool) {
	if len(packet) < 12 {
		return packet, false, false
	}
	counts := []int{
		int(binary.BigEndian.Uint16(packet[4:6])),
		int(binary.BigEndian.Uint16(packet[6:8])),
		int(binary.BigEndian.Uint16(packet[8:10])),
		int(binary.BigEndian.Uint16(packet[10:12])),
	}
	offset := 12
	for i := 0; i < counts[0]; i++ {
		end, err := skipName(packet, offset)
		if err != nil || end+4 > len(packet) {
			return packet, false, false
		}
		offset = end + 4
	}

	result := append([]byte(nil), packet[:offset]...)
	changed := false
	for section := 0; section < 3; section++ {
		for i := 0; i < counts[section+1]; i++ {
			start := offset
			nameEnd, err := skipName(packet, offset)
			if err != nil || nameEnd+10 > len(packet) {
				return packet, false, false
			}
			rrType := binary.BigEndian.Uint16(packet[nameEnd : nameEnd+2])
			rdLength := int(binary.BigEndian.Uint16(packet[nameEnd+8 : nameEnd+10]))
			rdataStart := nameEnd + 10
			rdataEnd := rdataStart + rdLength
			if rdataEnd > len(packet) {
				return packet, false, false
			}

			if section == 2 && rrType == 41 {
				filtered, removed, valid := stripEDNSPaddingOptions(packet[rdataStart:rdataEnd])
				if !valid {
					return packet, false, false
				}
				if removed {
					result = append(result, packet[start:nameEnd+8]...)
					var length [2]byte
					binary.BigEndian.PutUint16(length[:], uint16(len(filtered)))
					result = append(result, length[:]...)
					result = append(result, filtered...)
					changed = true
				} else {
					result = append(result, packet[start:rdataEnd]...)
				}
			} else {
				result = append(result, packet[start:rdataEnd]...)
			}
			offset = rdataEnd
		}
	}
	if offset != len(packet) {
		return packet, false, false
	}
	return result, changed, true
}

func stripEDNSPaddingOptions(options []byte) ([]byte, bool, bool) {
	filtered := make([]byte, 0, len(options))
	removed := false
	for offset := 0; offset < len(options); {
		if offset+4 > len(options) {
			return nil, false, false
		}
		code := binary.BigEndian.Uint16(options[offset : offset+2])
		length := int(binary.BigEndian.Uint16(options[offset+2 : offset+4]))
		end := offset + 4 + length
		if end > len(options) {
			return nil, false, false
		}
		if code == 12 { // EDNS Padding: transport padding, not answer semantics.
			removed = true
		} else {
			filtered = append(filtered, options[offset:end]...)
		}
		offset = end
	}
	return filtered, removed, true
}

// rewriteDNSQuestionCase adapts a cached/coalesced response to the exact
// QNAME letter case of the receiving client. DNS 0x20 casing is not semantic,
// but DNS clients may expect the response question to echo their query.
func rewriteDNSQuestionCase(response, query []byte) {
	if len(response) <= 12 || len(query) <= 12 ||
		binary.BigEndian.Uint16(response[4:6]) != 1 ||
		binary.BigEndian.Uint16(query[4:6]) != 1 ||
		response[12]&0xc0 != 0 || query[12]&0xc0 != 0 {
		return
	}
	responseEnd, responseErr := skipName(response, 12)
	queryEnd, queryErr := skipName(query, 12)
	if responseErr != nil || queryErr != nil || responseEnd-12 != queryEnd-12 ||
		responseEnd+4 > len(response) || queryEnd+4 > len(query) {
		return
	}
	responseName, responseType, responseQuestionEnd, responseErr := parseQuestion(response)
	queryName, queryType, queryQuestionEnd, queryErr := parseQuestion(query)
	if responseErr != nil || queryErr != nil ||
		!strings.EqualFold(responseName, queryName) ||
		responseType != queryType ||
		binary.BigEndian.Uint16(response[responseQuestionEnd-2:responseQuestionEnd]) !=
			binary.BigEndian.Uint16(query[queryQuestionEnd-2:queryQuestionEnd]) {
		return
	}
	copy(response[12:responseEnd], query[12:queryEnd])
}

func (r *Runtime) cacheGetForQuery(key string, query []byte, staleTTLSeconds int) ([]byte, bool) {
	if len(query) < 2 {
		return nil, false
	}
	response, ok := r.cacheGet(key, packetID(query), staleTTLSeconds)
	if ok {
		rewriteDNSQuestionCase(response, query)
	}
	return response, ok
}

func (r *Runtime) cacheGetStaleForQuery(key string, query []byte, staleTTLSeconds int) ([]byte, bool) {
	if len(query) < 2 {
		return nil, false
	}
	response, ok := r.cacheGetStale(key, packetID(query), staleTTLSeconds)
	if ok {
		rewriteDNSQuestionCase(response, query)
	}
	return response, ok
}
