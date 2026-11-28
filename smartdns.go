package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

type smartDNSProbeResult struct {
	ip             string
	latency        time.Duration
	optionalScore  int
	successful     int
	requiredFailed bool
}

func smartDNSConfiguredChecks(snapshot *Snapshot) []Check {
	if snapshot == nil {
		return nil
	}
	groupIDs := make([]string, 0, len(snapshot.groups))
	for id := range snapshot.groups {
		groupIDs = append(groupIDs, id)
	}
	sort.Strings(groupIDs)
	seen := make(map[string]bool)
	var checks []Check
	for _, groupID := range groupIDs {
		for _, check := range snapshot.groups[groupID].Checks {
			domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(check.Domain)), ".")
			if domain == "" || seen[domain] {
				continue
			}
			check.Domain = domain
			seen[domain] = true
			checks = append(checks, check)
		}
	}
	return checks
}

func smartDNSBestCandidate(results map[string]*smartDNSProbeResult) *smartDNSProbeResult {
	var best *smartDNSProbeResult
	for _, candidate := range results {
		if candidate == nil || candidate.requiredFailed {
			continue
		}
		if best == nil || candidate.optionalScore > best.optionalScore ||
			(candidate.optionalScore == best.optionalScore && smartDNSCandidateFaster(candidate, best)) {
			best = candidate
		}
	}
	return best
}

// smartDNSCandidateFaster compares mean latency across successful checks.
// An IP with no successful checks has no measurable latency and loses a tie
// to one with successful checks; lexical IP order makes all-failed ties stable.
func smartDNSCandidateFaster(candidate, current *smartDNSProbeResult) bool {
	if candidate.successful == 0 {
		return current.successful == 0 && candidate.ip < current.ip
	}
	if current.successful == 0 {
		return true
	}
	candidateMean := candidate.latency / time.Duration(candidate.successful)
	currentMean := current.latency / time.Duration(current.successful)
	if candidateMean == currentMean {
		return candidate.ip < current.ip
	}
	return candidateMean < currentMean
}

// smartDNSKeepAddress preserves the question, CNAME chain, authority and
// additional sections while retaining only the selected A/AAAA RR in the
// answer section. All offsets are validated before any response is returned.
func smartDNSKeepAddress(packet []byte, qtype uint16, selected string) ([]byte, error) {
	if len(packet) < 12 || (qtype != 1 && qtype != 28) {
		return nil, fmt.Errorf("invalid DNS packet or qtype")
	}
	selectedIP := net.ParseIP(selected)
	if qtype == 1 {
		selectedIP = selectedIP.To4()
	} else {
		selectedIP = selectedIP.To16()
		if selectedIP != nil && selectedIP.To4() != nil {
			return nil, fmt.Errorf("selected address family does not match qtype")
		}
	}
	if selectedIP == nil {
		return nil, fmt.Errorf("invalid selected IP")
	}
	_, _, offset, err := parseQuestion(packet)
	if err != nil || offset > len(packet) {
		return nil, fmt.Errorf("invalid DNS question")
	}
	out := append([]byte(nil), packet...)
	counts := [3]int{
		int(binary.BigEndian.Uint16(packet[6:8])),
		int(binary.BigEndian.Uint16(packet[8:10])),
		int(binary.BigEndian.Uint16(packet[10:12])),
	}
	found := false
	for section, count := range counts {
		for i := 0; i < count; i++ {
			_, next, nameErr := decodeName(packet, offset)
			if nameErr != nil || next+10 > len(packet) {
				return nil, fmt.Errorf("malformed DNS RR")
			}
			typ := binary.BigEndian.Uint16(packet[next : next+2])
			class := binary.BigEndian.Uint16(packet[next+2 : next+4])
			rdlen := int(binary.BigEndian.Uint16(packet[next+8 : next+10]))
			end := next + 10 + rdlen
			if end > len(packet) {
				return nil, fmt.Errorf("truncated DNS RDATA")
			}
			if section == 0 && typ == 46 && rdlen >= 2 && binary.BigEndian.Uint16(packet[next+10:next+12]) == qtype {
				return nil, fmt.Errorf("DNSSEC RRSIG covers rewritten RRset")
			}
			if section == 0 && typ == qtype && class == 1 {
				expected := net.IPv4len
				if qtype == 28 {
					expected = net.IPv6len
				}
				if rdlen == expected {
					copy(out[next+10:end], selectedIP)
					found = true
				}
			}
			offset = end
		}
	}
	if offset != len(packet) {
		return nil, fmt.Errorf("unexpected trailing DNS bytes")
	}
	if !found {
		return nil, fmt.Errorf("selected address record not found")
	}
	return out, nil
}

// activeDoHCacheKey isolates raw DoH answers from SmartDNS-selected answers.
func activeDoHCacheKey(query []byte, snapshot *Snapshot) string {
	key := cacheKey(query)
	if snapshot != nil && snapshot.cfg.SmartDNSEnabled {
		return key + "|smartdns"
	}
	return key
}

const smartDNSActiveAnswerTTL = 60

type smartDNSActiveAddress struct {
	IPv4       string
	IPv6       string
	Generation uint64
	UpdatedAt  time.Time
}

type smartDNSActiveState struct {
	mu      sync.RWMutex
	current smartDNSActiveAddress
	valid   bool
}

func (s *smartDNSActiveState) set(value smartDNSActiveAddress) {
	s.mu.Lock()
	s.current = value
	s.valid = value.IPv4 != "" || value.IPv6 != ""
	s.mu.Unlock()
}

func (s *smartDNSActiveState) clear() {
	s.mu.Lock()
	s.current = smartDNSActiveAddress{}
	s.valid = false
	s.mu.Unlock()
}

func (s *smartDNSActiveState) get(generation uint64) (smartDNSActiveAddress, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.valid || s.current.Generation != generation {
		return smartDNSActiveAddress{}, false
	}
	return s.current, true
}

type smartDNSAddressScore struct {
	ip              string
	optionalCount   int
	successfulCount int
	latency         time.Duration
}

func (r *Runtime) setSmartDNSActiveAddress(results []activedoh.ProbeResult, serverID string, generation uint64) {
	scores := make(map[string]*smartDNSAddressScore)
	requiredDomains := make(map[string]struct{})
	requiredSuccess := make(map[string]map[string]struct{})
	for _, result := range results {
		if result.ServerID != serverID {
			continue
		}
		if result.Required {
			requiredDomains[result.Domain] = struct{}{}
		}
		if !result.Success {
			continue
		}
		if result.Required {
			for _, raw := range result.Addresses {
				ip := net.ParseIP(raw)
				if !isPublicDoHIP(ip) {
					continue
				}
				address := ip.String()
				if requiredSuccess[address] == nil {
					requiredSuccess[address] = make(map[string]struct{})
				}
				requiredSuccess[address][result.Domain] = struct{}{}
			}
		}
		seen := make(map[string]bool)
		for index, raw := range result.Addresses {
			ip := net.ParseIP(raw)
			if !isPublicDoHIP(ip) {
				continue
			}
			address := ip.String()
			if seen[address] {
				continue
			}
			seen[address] = true
			latency := result.Duration
			if index < len(result.AddressLatencies) && result.AddressLatencies[index] > 0 {
				latency = result.AddressLatencies[index]
			}
			score := scores[address]
			if score == nil {
				score = &smartDNSAddressScore{ip: address}
				scores[address] = score
			}
			if !result.Required {
				score.optionalCount++
			}
			score.successfulCount++
			score.latency += latency
		}
	}

	for address := range scores {
		if len(requiredDomains) > 0 && len(requiredSuccess[address]) != len(requiredDomains) {
			delete(scores, address)
		}
	}
	ipv4 := bestSmartDNSAddress(scores, true)
	ipv6 := bestSmartDNSAddress(scores, false)
	if ipv4 == "" && ipv6 == "" {
		r.smartDNSActive.clear()
		logLine("WARN", "SMARTDNS active resolver %s produced no working server IP; DNS answers will fail until the next successful probe", serverID)
		return
	}
	r.smartDNSActive.set(smartDNSActiveAddress{
		IPv4: ipv4, IPv6: ipv6, Generation: generation, UpdatedAt: time.Now().UTC(),
	})
	logLine("INFO", "SMARTDNS active server IP selected resolver=%s ipv4=%s ipv6=%s generation=%d",
		serverID, ipv4, ipv6, generation)
}

func bestSmartDNSAddress(scores map[string]*smartDNSAddressScore, wantIPv4 bool) string {
	candidates := make([]*smartDNSAddressScore, 0, len(scores))
	for _, score := range scores {
		ip := net.ParseIP(score.ip)
		if ip == nil || (ip.To4() != nil) != wantIPv4 {
			continue
		}
		candidates = append(candidates, score)
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.optionalCount != b.optionalCount {
			return a.optionalCount > b.optionalCount
		}
		meanA := a.latency / time.Duration(maxInt(a.successfulCount, 1))
		meanB := b.latency / time.Duration(maxInt(b.successfulCount, 1))
		if meanA != meanB {
			return meanA < meanB
		}
		return a.ip < b.ip
	})
	if len(candidates) == 0 {
		return ""
	}
	return candidates[0].ip
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// smartDNSActiveIPResponse ignores the client QNAME when choosing the answer.
// The panel's existing rules decide which names reach this listener; the plugin
// only returns the current globally selected server address.
func (r *Runtime) smartDNSActiveIPResponse(query []byte, snapshot *Snapshot) []byte {
	if len(query) < 12 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return formerrResponse(query)
	}
	_, qtype, questionEnd, err := parseQuestion(query)
	if err != nil || questionEnd > len(query) {
		return formerrResponse(query)
	}
	if qtype != 1 && qtype != 28 {
		return emptyNoErrorDNSResponse(query)
	}
	if qtype == 28 && snapshot != nil && !snapshot.cfg.IPv6Enabled {
		return emptyNoErrorDNSResponse(query)
	}
	current := r.currentSnapshot()
	if snapshot == nil || current == nil || current.activeDoHGeneration != snapshot.activeDoHGeneration ||
		!r.activeDoHConfigMatches(snapshot) || r.activeDoHSelector == nil {
		return servfailResponse(query)
	}
	selection, ok := r.activeDoHSelector.Current(time.Now())
	if !ok || selection.Candidate.ConfigGeneration != current.activeDoHGeneration {
		return servfailResponse(query)
	}
	active, ok := r.smartDNSActive.get(selection.Generation)
	if !ok {
		return servfailResponse(query)
	}
	address := active.IPv4
	if qtype == 28 {
		address = active.IPv6
	}
	return smartDNSAddressDNSResponse(query, questionEnd, qtype, address)
}

func smartDNSAddressDNSResponse(query []byte, questionEnd int, qtype uint16, rawIP string) []byte {
	if questionEnd < 12 || questionEnd > len(query) {
		return formerrResponse(query)
	}
	response := newDNSResponseHeader(query)
	response = append(response, query[12:questionEnd]...)
	if rawIP != "" {
		ip := net.ParseIP(rawIP)
		var rdata []byte
		if qtype == 1 && ip != nil && ip.To4() != nil {
			rdata = ip.To4()
		} else if qtype == 28 && ip != nil && ip.To4() == nil && ip.To16() != nil {
			rdata = ip.To16()
		}
		if len(rdata) > 0 {
			response = append(response, 0xc0, 0x0c, byte(qtype>>8), byte(qtype), 0, 1,
				0, 0, 0, smartDNSActiveAnswerTTL, 0, byte(len(rdata)))
			response = append(response, rdata...)
			binary.BigEndian.PutUint16(response[6:8], 1)
		}
	}
	return appendMinimalResponseOPT(response, query)
}
