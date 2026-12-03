package main

import (
	"encoding/binary"
	"net"
	"strings"
	"sort"
	"sync"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

// activeDoHCacheKey isolates raw DoH answers from SmartDNS-selected answers.
func activeDoHCacheKey(query []byte, snapshot *Snapshot) string {
	key := cacheKey(query)
	if snapshot != nil && snapshot.cfg.SmartDNSEnabled {
		return key + "|smartdns"
	}
	return key
}

const smartDNSActiveAnswerTTL = 60

// smartDNSLastKnownGoodMaxAge bounds how long the previous global address keeps
// being served after probes stop producing a usable one for the SAME selection.
// The selector's own confirmation, hold and cooldown rules decide when the
// selection itself is withdrawn; until then a single bad cycle (one flaky
// required probe) must not turn every routed domain into SERVFAIL.
const smartDNSLastKnownGoodMaxAge = 30 * time.Minute

// Address hysteresis. The selector already protects the active SERVER with hold,
// cooldown and confirmation; the global ADDRESS needs the same protection,
// otherwise 2-3 ms of probe noise between equivalent CDN addresses changes the
// answer for every routed domain on every cycle. An address that still passes
// every required check stays active unless another one is decisively better in
// smartDNSAddressConfirmCycles consecutive cycles.
const (
	smartDNSAddressSwitchRatio   = 0.75
	smartDNSAddressSwitchMinGain = 25 * time.Millisecond
	smartDNSAddressConfirmCycles = 2
)

type smartDNSChallenger struct {
	ip     string
	cycles int
}

type smartDNSActiveAddress struct {
	IPv4       string
	IPv6       string
	Generation uint64
	// UpdatedAt is the last cycle in which this address passed every required check.
	UpdatedAt time.Time
	// Since is when the current IPv4/IPv6 pair became active.
	Since time.Time
	// LastKnownGood reports that the latest cycle produced no usable address and
	// the previous one is being served until the selector decides.
	LastKnownGood bool

	challenger4 smartDNSChallenger
	challenger6 smartDNSChallenger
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

func (s *smartDNSActiveState) markLastKnownGood() {
	s.mu.Lock()
	if s.valid {
		s.current.LastKnownGood = true
	}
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
	previous, hadPrevious := r.smartDNSActive.get(generation)
	ipv4, challenger4 := chooseSmartDNSAddress(previous.IPv4, hadPrevious, scores, true, previous.challenger4)
	ipv6, challenger6 := chooseSmartDNSAddress(previous.IPv6, hadPrevious, scores, false, previous.challenger6)
	if ipv4 == "" && ipv6 == "" {
		if previous, ok := r.smartDNSActive.get(generation); ok && time.Since(previous.UpdatedAt) < smartDNSLastKnownGoodMaxAge {
			r.smartDNSActive.markLastKnownGood()
			logLine("WARN", "SMARTDNS resolver %s produced no address that passed every required check; keeping last known good ipv4=%s ipv6=%s age=%s",
				serverID, previous.IPv4, previous.IPv6, time.Since(previous.UpdatedAt).Round(time.Second))
			return
		}
		r.smartDNSActive.clear()
		logLine("WARN", "SMARTDNS active resolver %s produced no working server IP; DNS answers will fail until the next successful probe", serverID)
		return
	}
	now := time.Now().UTC()
	unchanged := hadPrevious && ipv4 == previous.IPv4 && ipv6 == previous.IPv6
	since := now
	if unchanged {
		since = previous.Since
	}
	r.smartDNSActive.set(smartDNSActiveAddress{
		IPv4: ipv4, IPv6: ipv6, Generation: generation, UpdatedAt: now, Since: since,
		challenger4: challenger4, challenger6: challenger6,
	})
	switch {
	case !unchanged:
		logLine("INFO", "SMARTDNS active server IP selected resolver=%s ipv4=%s ipv6=%s generation=%d",
			serverID, ipv4, ipv6, generation)
	case challenger4.cycles > 0 || challenger6.cycles > 0:
		logLine("INFO", "SMARTDNS keeping ipv4=%s ipv6=%s; better candidate ipv4=%s(%d/%d) ipv6=%s(%d/%d)",
			ipv4, ipv6, challenger4.ip, challenger4.cycles, smartDNSAddressConfirmCycles,
			challenger6.ip, challenger6.cycles, smartDNSAddressConfirmCycles)
	}
}

// chooseSmartDNSAddress applies the hysteresis rules to one address family.
func chooseSmartDNSAddress(previous string, hadPrevious bool, scores map[string]*smartDNSAddressScore, wantIPv4 bool, challenger smartDNSChallenger) (string, smartDNSChallenger) {
	best := bestSmartDNSAddress(scores, wantIPv4)
	if best == "" {
		return "", smartDNSChallenger{}
	}
	if !hadPrevious || previous == "" {
		return best, smartDNSChallenger{}
	}
	current := scores[previous]
	if current == nil {
		// The active address no longer passes every required check: replace it now.
		return best, smartDNSChallenger{}
	}
	if best == previous || !smartDNSDecisivelyBetter(scores[best], current) {
		return previous, smartDNSChallenger{}
	}
	if challenger.ip == best {
		challenger.cycles++
	} else {
		challenger = smartDNSChallenger{ip: best, cycles: 1}
	}
	if challenger.cycles >= smartDNSAddressConfirmCycles {
		return best, smartDNSChallenger{}
	}
	return previous, challenger
}

func smartDNSMeanLatency(score *smartDNSAddressScore) time.Duration {
	return score.latency / time.Duration(max(score.successfulCount, 1))
}

// smartDNSDecisivelyBetter: more optional-check votes, or a clearly lower mean
// latency (both relative and absolute, so noise between close addresses never counts).
func smartDNSDecisivelyBetter(challenger, current *smartDNSAddressScore) bool {
	if challenger.optionalCount != current.optionalCount {
		return challenger.optionalCount > current.optionalCount
	}
	challengerMean, currentMean := smartDNSMeanLatency(challenger), smartDNSMeanLatency(current)
	return float64(challengerMean) <= float64(currentMean)*smartDNSAddressSwitchRatio &&
		currentMean-challengerMean >= smartDNSAddressSwitchMinGain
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
		meanA := a.latency / time.Duration(max(a.successfulCount, 1))
		meanB := b.latency / time.Duration(max(b.successfulCount, 1))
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

// smartDNSBootstrapIPForFamily returns the IP of the DoH endpoint itself.
// Prefer the selected bootstrap IP when its pinned HTTPS probe passed; otherwise
// choose the fastest successful endpoint probe in the requested family. Raw
// resolved addresses are used only before any endpoint probe results exist.
func smartDNSBootstrapIPForFamily(selectedIP string, probes []DoHIPProbeStatus, resolvedIPs []string, wantIPv4 bool) string {
	parse := func(raw string) string {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if !isPublicDoHIP(ip) || (ip.To4() != nil) != wantIPv4 {
			return ""
		}
		return ip.String()
	}
	if selected := parse(selectedIP); selected != "" {
		if len(probes) == 0 {
			return selected
		}
		for _, probe := range probes {
			if probe.Result == "ok" && parse(probe.IP) == selected {
				return selected
			}
		}
	}
	bestIP := ""
	bestLatency := int64(^uint64(0) >> 1)
	for _, probe := range probes {
		if probe.Result != "ok" {
			continue
		}
		ip := parse(probe.IP)
		if ip == "" {
			continue
		}
		if bestIP == "" || probe.ResponseMS < bestLatency ||
			(probe.ResponseMS == bestLatency && ip < bestIP) {
			bestIP, bestLatency = ip, probe.ResponseMS
		}
	}
	if bestIP != "" {
		return bestIP
	}
	if len(probes) == 0 {
		for _, raw := range resolvedIPs {
			if ip := parse(raw); ip != "" {
				return ip
			}
		}
	}
	return ""
}

// smartDNSActiveDoHEndpointIPs reads only the selected upstream bootstrap state.
// Addresses returned for health-check websites must never become DNS answers.
func smartDNSActiveDoHEndpointIPs(snapshot *Snapshot, candidate activedoh.Candidate) (string, string) {
	if snapshot == nil {
		return "", ""
	}
	upstream := snapshot.upstreams[candidate.ServerID]
	if upstream == nil || upstream.bootstrap == nil {
		return "", ""
	}
	bootstrap := upstream.bootstrap.status()
	resolved := append([]string(nil), candidate.IPv4...)
	resolved = append(resolved, candidate.IPv6...)
	if len(resolved) == 0 {
		resolved = append(resolved, bootstrap.ResolvedIPs...)
	}
	ipv4 := smartDNSBootstrapIPForFamily(bootstrap.SelectedIP, bootstrap.LastProbe, resolved, true)
	ipv6 := ""
	if snapshot.cfg.IPv6Enabled {
		ipv6 = smartDNSBootstrapIPForFamily(bootstrap.SelectedIP, bootstrap.LastProbe, resolved, false)
	}
	return ipv4, ipv6
}

func (r *Runtime) setSmartDNSActiveDoHEndpointAddress(snapshot *Snapshot, candidate activedoh.Candidate, generation uint64) {
	if r == nil || snapshot == nil || !snapshot.cfg.SmartDNSEnabled ||
		candidate.ServerID == "" || candidate.ConfigGeneration != snapshot.activeDoHGeneration ||
		!r.activeDoHConfigMatches(snapshot) {
		return
	}
	ipv4, ipv6 := smartDNSActiveDoHEndpointIPs(snapshot, candidate)
	previous, hadPrevious := r.smartDNSActive.get(generation)
	if ipv4 == "" && ipv6 == "" {
		if hadPrevious {
			age := time.Since(previous.UpdatedAt)
			if age >= 0 && age < smartDNSLastKnownGoodMaxAge {
				r.smartDNSActive.markLastKnownGood()
				logLine("WARN", "SMARTDNS resolver %s has no verified endpoint IP; keeping last known good address age=%s",
					candidate.ServerID, age.Round(time.Second))
				return
			}
		}
		r.smartDNSActive.clear()
		logLine("WARN", "SMARTDNS resolver %s has no verified endpoint IP; DNS answers will fail until the next successful bootstrap probe", candidate.ServerID)
		return
	}
	now := time.Now().UTC()
	since := now
	if hadPrevious && ipv4 == previous.IPv4 && ipv6 == previous.IPv6 {
		since = previous.Since
	}
	r.smartDNSActive.set(smartDNSActiveAddress{
		IPv4: ipv4, IPv6: ipv6, Generation: generation, UpdatedAt: now, Since: since,
	})
	logLine("INFO", "SMARTDNS active DoH endpoint IP selected resolver=%s ipv4=%s ipv6=%s generation=%d",
		candidate.ServerID, ipv4, ipv6, generation)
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
	active, ok := r.smartDNSCurrentAddress(snapshot)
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

// smartDNSCurrentAddress is the one place that decides whether SmartDNS has an
// address to serve right now; both the DNS handler and /status use it.
func (r *Runtime) smartDNSCurrentAddress(snapshot *Snapshot) (smartDNSActiveAddress, bool) {
	current := r.currentSnapshot()
	if snapshot == nil || current == nil || current.activeDoHGeneration != snapshot.activeDoHGeneration ||
		!r.activeDoHConfigMatches(snapshot) || r.activeDoHSelector == nil {
		return smartDNSActiveAddress{}, false
	}
	selection, ok := r.activeDoHSelector.Current(time.Now())
	if !ok || selection.Candidate.ConfigGeneration != current.activeDoHGeneration {
		return smartDNSActiveAddress{}, false
	}
	active, ok := r.smartDNSActive.get(selection.Generation)
	if !ok {
		return smartDNSActiveAddress{}, false
	}
	if active.LastKnownGood {
		age := time.Since(active.UpdatedAt)
		if age < 0 || age >= smartDNSLastKnownGoodMaxAge {
			return smartDNSActiveAddress{}, false
		}
	}
	return active, true
}

// SmartDNSStatus is what /status and the Web UI show about the global answer.
type SmartDNSStatus struct {
	Enabled       bool       `json:"enabled"`
	IPv6Enabled   bool       `json:"ipv6_enabled"`
	Active        bool       `json:"active"`
	IPv4          string     `json:"ipv4,omitempty"`
	IPv6          string     `json:"ipv6,omitempty"`
	Generation    uint64     `json:"generation,omitempty"`
	Since         *time.Time `json:"since,omitempty"`
	UpdatedAt     *time.Time `json:"updated_at,omitempty"`
	AgeSeconds    int64      `json:"age_seconds,omitempty"`
	LastKnownGood bool       `json:"last_known_good,omitempty"`
	AnswerTTL     int        `json:"answer_ttl_seconds"`
}

func (r *Runtime) smartDNSStatus(snapshot *Snapshot) SmartDNSStatus {
	status := SmartDNSStatus{AnswerTTL: smartDNSActiveAnswerTTL}
	if snapshot == nil {
		return status
	}
	status.Enabled = snapshot.cfg.SmartDNSEnabled
	status.IPv6Enabled = snapshot.cfg.IPv6Enabled
	if !status.Enabled {
		return status
	}
	active, ok := r.smartDNSCurrentAddress(snapshot)
	if !ok {
		return status
	}
	status.Active = true
	status.IPv4, status.IPv6, status.Generation = active.IPv4, active.IPv6, active.Generation
	status.LastKnownGood = active.LastKnownGood
	since, updated := active.Since, active.UpdatedAt
	status.Since, status.UpdatedAt = &since, &updated
	status.AgeSeconds = int64(time.Since(updated).Seconds())
	return status
}

// smartDNSCycleMemory keeps the results of the latest selection cycle so that
// enabling SmartDNS at runtime can publish an address immediately instead of
// answering SERVFAIL until the next (possibly long) probe cycle finishes.
type smartDNSCycleMemory struct {
	mu         sync.Mutex
	results    []activedoh.ProbeResult
	serverID   string
	generation uint64
	priming    bool
}

func (m *smartDNSCycleMemory) store(results []activedoh.ProbeResult, serverID string, generation uint64) {
	m.mu.Lock()
	m.results = append([]activedoh.ProbeResult(nil), results...)
	m.serverID, m.generation = serverID, generation
	m.mu.Unlock()
}

func (m *smartDNSCycleMemory) load() ([]activedoh.ProbeResult, string, uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]activedoh.ProbeResult(nil), m.results...), m.serverID, m.generation
}

func (m *smartDNSCycleMemory) beginPrime() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.priming {
		return false
	}
	m.priming = true
	return true
}

func (m *smartDNSCycleMemory) endPrime() {
	m.mu.Lock()
	m.priming = false
	m.mu.Unlock()
}

// primeSmartDNSFromLastCycle publishes the selected endpoint bootstrap IP
// immediately when SmartDNS is enabled from a completed ActiveDoH cycle.
func (r *Runtime) primeSmartDNSFromLastCycle(snapshot *Snapshot) {
	if r == nil || snapshot == nil || !snapshot.cfg.SmartDNSEnabled || r.activeDoHSelector == nil {
		return
	}
	if !r.smartDNSCycle.beginPrime() {
		return
	}
	defer r.smartDNSCycle.endPrime()
	results, serverID, generation := r.smartDNSCycle.load()
	if len(results) == 0 {
		return
	}
	selection, ok := r.activeDoHSelector.Current(time.Now())
	if !ok || selection.Candidate.ServerID != serverID || selection.Generation != generation {
		return
	}
	if _, has := r.smartDNSActive.get(generation); has {
		return
	}
	current := r.currentSnapshot()
	if current == nil || !current.cfg.SmartDNSEnabled ||
		current.activeDoHGeneration != snapshot.activeDoHGeneration ||
		!r.activeDoHConfigMatches(snapshot) {
		return
	}
	selection, ok = r.activeDoHSelector.Current(time.Now())
	if !ok || selection.Generation != generation || selection.Candidate.ServerID != serverID {
		return
	}
	if _, has := r.smartDNSActive.get(generation); has {
		return
	}
	r.setSmartDNSActiveDoHEndpointAddress(snapshot, selection.Candidate, generation)
}
