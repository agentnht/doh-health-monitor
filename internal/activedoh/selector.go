package activedoh

import (
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const DefaultEndpointMaxAge = 6 * time.Hour
const DefaultMinimumHold = 10 * time.Minute
const DefaultSwitchCooldown = 10 * time.Minute
const RequiredFailureConfirmCycles = 2

type Candidate struct {
	// Type is doh (default for existing candidates).
	Type             string
	ServerID         string
	URL              string
	Hostname         string
	IPv4             []string
	IPv6             []string
	ResolvedAt       time.Time
	ConfigGeneration uint64
}

type ProbeResult struct {
	ServerID         string
	Domain           string
	Success          bool
	Required         bool
	DNSOK            bool
	HTTPChecked      bool
	HTTPOK           bool
	HTTPStatus       int
	CheckedAt        time.Time
	Duration         time.Duration
	Addresses        []string
	AddressLatencies []time.Duration
	Error            string
}

type Policy struct {
	EndpointMaxAge time.Duration
	MinimumHold    time.Duration
	SwitchCooldown time.Duration
}

func DefaultPolicy() Policy {
	return Policy{EndpointMaxAge: DefaultEndpointMaxAge, MinimumHold: DefaultMinimumHold, SwitchCooldown: DefaultSwitchCooldown}
}

func normalizePolicy(p Policy) Policy {
	d := DefaultPolicy()
	if p.EndpointMaxAge <= 0 {
		p.EndpointMaxAge = d.EndpointMaxAge
	}
	if p.MinimumHold <= 0 {
		p.MinimumHold = d.MinimumHold
	}
	if p.SwitchCooldown <= 0 {
		p.SwitchCooldown = d.SwitchCooldown
	}
	return p
}

type Selection struct {
	Candidate  Candidate
	Generation uint64
	SelectedAt time.Time
	FreshUntil time.Time
	Score      int
	CheckCount int
	Latency    time.Duration
}

// Selector applies deterministic scoring and failover policy to one active DoH candidate.
// It is deliberately independent of Auto Hosts persistence and DNS request handling.
type Selector struct {
	mu sync.Mutex

	policy Policy

	current               *Selection
	generation            uint64
	activeSince           time.Time
	lastSwitch            time.Time
	requiredFailureStreak int

	latencyEWMA       map[string]time.Duration
	healthyCandidates []Candidate
	commonIP          CommonIPRequirement
}

// CommonIPRequirement makes "one address passes every required check" part of
// candidate health. SmartDNS hands out a single global address, so a server
// whose required domains were verified only on disjoint address sets cannot
// serve it and must not stay selected merely because each check passed alone.
type CommonIPRequirement struct {
	Enabled   bool
	AllowIPv6 bool
	// Usable filters addresses (for example "publicly routable"). Nil accepts any valid IP.
	Usable func(net.IP) bool
}

// SetCommonIPRequirement configures the gate applied by the next Select call.
func (s *Selector) SetCommonIPRequirement(req CommonIPRequirement) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.commonIP = req
	s.mu.Unlock()
}

func NewSelector(policy Policy) *Selector {
	return &Selector{policy: normalizePolicy(policy), latencyEWMA: make(map[string]time.Duration)}
}

// Select applies one completed probe cycle. A false result means no fresh, healthy endpoint
// is currently selected; callers must not answer mode-1 queries with an old cached endpoint.
func (s *Selector) Select(candidates []Candidate, results []ProbeResult, now time.Time) (Selection, bool) {
	if s == nil {
		return Selection{}, false
	}
	now = now.UTC()
	s.mu.Lock()
	defer s.mu.Unlock()

	eligible := make(map[string]Candidate, len(candidates))
	for _, raw := range candidates {
		candidate, ok := normalizeCandidate(raw, now, s.policy.EndpointMaxAge)
		if !ok {
			continue
		}
		if _, exists := eligible[candidate.ServerID]; exists {
			continue
		}
		eligible[candidate.ServerID] = candidate
	}

	for id := range s.latencyEWMA {
		if _, exists := eligible[id]; !exists {
			delete(s.latencyEWMA, id)
		}
	}
	scores := scoreResults(results)
	requiredFailed := requiredCheckFailures(results)
	if s.commonIP.Enabled {
		for id := range eligible {
			if requiredFailed[id] {
				continue
			}
			if common, required, _ := CommonRequiredAddresses(results, id, s.commonIP); required > 0 && len(common) == 0 {
				requiredFailed[id] = true
			}
		}
	}
	checkCount := countProbeDomains(results)
	s.updateLatencyEWMA(results)
	s.healthyCandidates = s.healthyCandidates[:0]
	for id, candidate := range eligible {
		if !requiredFailed[id] && scores[id] > 0 {
			s.healthyCandidates = append(s.healthyCandidates, cloneCandidate(candidate))
		}
	}
	sort.Slice(s.healthyCandidates, func(i, j int) bool {
		a, b := s.healthyCandidates[i], s.healthyCandidates[j]
		if scores[a.ServerID] != scores[b.ServerID] {
			return scores[a.ServerID] > scores[b.ServerID]
		}
		if latencyEWMA := s.latencyEWMA; latencyEWMA[a.ServerID] != latencyEWMA[b.ServerID] {
			return latencyLower(latencyEWMA[a.ServerID], latencyEWMA[b.ServerID])
		}
		return a.ServerID < b.ServerID
	})
	candidateIDs := make([]string, 0, len(eligible))
	for id := range eligible {
		candidateIDs = append(candidateIDs, id)
	}
	sort.Strings(candidateIDs)

	bestID, bestScore := "", 0
	for _, id := range candidateIDs {
		if requiredFailed[id] {
			continue
		}
		score := scores[id]
		if score > bestScore || (score == bestScore && latencyLower(s.latencyEWMA[id], s.latencyEWMA[bestID])) {
			bestID, bestScore = id, score
		}
	}

	currentID := ""
	currentPresent := false
	currentScore := 0
	currentRequiredFailed := false
	if s.current != nil {
		currentID = s.current.Candidate.ServerID
		_, currentPresent = eligible[currentID]
		currentScore = scores[currentID]
		currentRequiredFailed = requiredFailed[currentID]
	}

	// A missing/expired endpoint or a complete loss of all probe successes is
	// an emergency: do not wait for anti-flap timers before failing over.
	if s.current == nil || !currentPresent || currentScore == 0 {
		s.requiredFailureStreak = 0
		if bestID == "" || bestScore == 0 {
			s.clearCurrent()
			return Selection{}, false
		}
		return s.setCurrent(eligible[bestID], bestScore, checkCount, now), true
	}

	currentCandidate := eligible[currentID]
	if currentRequiredFailed {
		s.requiredFailureStreak++
		confirmed := s.requiredFailureStreak >= RequiredFailureConfirmCycles
		minimumHoldElapsed := now.Sub(s.activeSince) >= s.policy.MinimumHold
		cooldownElapsed := s.lastSwitch.IsZero() || now.Sub(s.lastSwitch) >= s.policy.SwitchCooldown
		if confirmed && minimumHoldElapsed && cooldownElapsed {
			if bestID != "" && bestScore > 0 && bestID != currentID {
				return s.setCurrent(eligible[bestID], bestScore, checkCount, now), true
			}
			s.clearCurrent()
			return Selection{}, false
		}
		// One transient required-check failure, or a confirmed failure during
		// the hold/cooldown window, must not flap the global active endpoint.
		return s.refreshCurrent(currentCandidate, currentScore, checkCount, now), true
	}

	s.requiredFailureStreak = 0
	// Healthy current endpoint is sticky: score and latency improvements on
	// other candidates never cause a proactive switch.
	return s.refreshCurrent(currentCandidate, currentScore, checkCount, now), true
}

// Current returns a copy of the current selection only while its bootstrap-derived
// endpoint freshness is still valid.
func (s *Selector) Current(now time.Time) (Selection, bool) {
	if s == nil {
		return Selection{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || !now.Before(s.current.FreshUntil) {
		return Selection{}, false
	}
	return cloneSelection(*s.current), true
}

// LastSelection returns the last selected endpoint even if its bootstrap freshness window elapsed.
// It is used only to revalidate retained bootstrap addresses; client DNS queries must use Current.
func (s *Selector) LastSelection() (Selection, bool) {
	if s == nil {
		return Selection{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil {
		return Selection{}, false
	}
	return cloneSelection(*s.current), true
}

// HealthyFallbackCandidates returns only candidates that passed the latest full health cycle.
// It does not change the sticky active selection; callers may use these candidates for
// a single DNS request after a transport failure of the active endpoint.
func (s *Selector) HealthyFallbackCandidates(excludeServerID string) []Candidate {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Candidate, 0, len(s.healthyCandidates))
	for _, candidate := range s.healthyCandidates {
		if candidate.ServerID != excludeServerID {
			out = append(out, cloneCandidate(candidate))
		}
	}
	return out
}

// Generation is increased whenever the active endpoint identity or address set changes,
// and when an active selection is withdrawn. Cache keys for mode 1 must include this value.
func (s *Selector) Generation() uint64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.generation
}

func (s *Selector) setCurrent(candidate Candidate, score, checkCount int, now time.Time) Selection {
	freshUntil := candidate.ResolvedAt.Add(s.policy.EndpointMaxAge)
	changed := s.current == nil || !sameEndpoint(s.current.Candidate, candidate)
	if changed {
		s.generation++
		s.activeSince = now
		if s.current != nil {
			s.lastSwitch = now
		}
		s.requiredFailureStreak = 0
	}
	selectedAt := now
	if !changed && s.current != nil {
		selectedAt = s.current.SelectedAt
	}
	selection := Selection{
		Candidate:  cloneCandidate(candidate),
		Generation: s.generation,
		SelectedAt: selectedAt,
		FreshUntil: freshUntil,
		Score:      score,
		CheckCount: checkCount,
		Latency:    s.latencyEWMA[candidate.ServerID],
	}
	s.current = &selection
	return cloneSelection(selection)
}

func (s *Selector) refreshCurrent(candidate Candidate, score, checkCount int, now time.Time) Selection {
	if s.current == nil {
		return s.setCurrent(candidate, score, checkCount, now)
	}
	// Candidate addresses may refresh while the server ID remains active. In that case
	// setCurrent increments generation so stale mode-1 cache entries cannot survive.
	return s.setCurrent(candidate, score, checkCount, now)
}

func (s *Selector) clearCurrent() {
	if s.current != nil {
		s.generation++
	}
	s.current = nil
}

func normalizeCandidate(raw Candidate, now time.Time, maxAge time.Duration) (Candidate, bool) {
	c := cloneCandidate(raw)
	c.Type = strings.ToLower(strings.TrimSpace(c.Type))
	if c.Type == "" {
		c.Type = "doh"
	}
	c.ServerID = strings.TrimSpace(c.ServerID)
	c.URL = strings.TrimSpace(c.URL)
	c.Hostname = normalizeHostname(c.Hostname)
	if c.ServerID == "" || len(c.ServerID) > 128 ||
		c.ResolvedAt.IsZero() || c.ResolvedAt.After(now) || !now.Before(c.ResolvedAt.Add(maxAge)) {
		return Candidate{}, false
	}
	if c.Type == "doh" {
		if c.URL == "" || c.Hostname == "" {
			return Candidate{}, false
		}
		u, err := url.Parse(c.URL)
		if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil ||
			!strings.EqualFold(normalizeHostname(u.Hostname()), c.Hostname) {
			return Candidate{}, false
		}
		c.IPv4 = normalizeIPs(c.IPv4, true)
		c.IPv6 = normalizeIPs(c.IPv6, false)
		if len(c.IPv4)+len(c.IPv6) == 0 {
			return Candidate{}, false
		}
	} else {
		return Candidate{}, false
	}
	c.ResolvedAt = c.ResolvedAt.UTC()
	return c, true
}

func normalizeIPs(values []string, wantIPv4 bool) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, raw := range values {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil {
			continue
		}
		var normalized string
		if wantIPv4 {
			if v4 := ip.To4(); v4 != nil {
				normalized = v4.String()
			}
		} else if ip.To4() == nil {
			if v6 := ip.To16(); v6 != nil {
				normalized = v6.String()
			}
		}
		if normalized == "" {
			continue
		}
		if _, exists := seen[normalized]; exists {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	sort.Strings(out)
	return out
}

func normalizeHostname(raw string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
}

// updateLatencyEWMA records successful health-probe durations. Probe durations are
// provider-level end-to-end observations, not per-bootstrap-IP measurements.
func (s *Selector) updateLatencyEWMA(results []ProbeResult) {
	if s.latencyEWMA == nil {
		s.latencyEWMA = make(map[string]time.Duration)
	}
	latest := make(map[string]map[string]ProbeResult)
	for _, result := range results {
		id := strings.TrimSpace(result.ServerID)
		domain := normalizeHostname(result.Domain)
		if id == "" || domain == "" {
			continue
		}
		byDomain := latest[id]
		if byDomain == nil {
			byDomain = make(map[string]ProbeResult)
			latest[id] = byDomain
		}
		previous, exists := byDomain[domain]
		if exists && previous.CheckedAt.After(result.CheckedAt) {
			continue
		}
		byDomain[domain] = result
	}

	for id, byDomain := range latest {
		var total time.Duration
		count := 0
		for _, result := range byDomain {
			if result.Success && result.Duration > 0 {
				total += result.Duration
				count++
			}
		}
		if count == 0 {
			continue
		}
		sample := total / time.Duration(count)
		previous := s.latencyEWMA[id]
		if previous <= 0 {
			s.latencyEWMA[id] = sample
			continue
		}
		// alpha=0.3: smooth individual probe-cycle noise without hiding sustained changes.
		s.latencyEWMA[id] = (previous*7 + sample*3) / 10
	}
}

// latencyLower orders candidates by their observed EWMA latency when health scores tie.
func latencyLower(candidate, current time.Duration) bool {
	if candidate <= 0 {
		return false
	}
	return current <= 0 || candidate < current
}

func countProbeDomains(results []ProbeResult) int {
	domains := make(map[string]struct{})
	for _, result := range results {
		if domain := normalizeHostname(result.Domain); domain != "" {
			domains[domain] = struct{}{}
		}
	}
	return len(domains)
}

// latestResults keeps the newest result per (server, domain).
func latestResults(results []ProbeResult) map[string]map[string]ProbeResult {
	latest := make(map[string]map[string]ProbeResult)
	for _, result := range results {
		id := strings.TrimSpace(result.ServerID)
		domain := normalizeHostname(result.Domain)
		if id == "" || domain == "" {
			continue
		}
		byDomain := latest[id]
		if byDomain == nil {
			byDomain = make(map[string]ProbeResult)
			latest[id] = byDomain
		}
		previous, exists := byDomain[domain]
		if exists && previous.CheckedAt.After(result.CheckedAt) {
			continue
		}
		byDomain[domain] = result
	}
	return latest
}

// requiredCheckFailures marks candidates unhealthy if any required check fails.
func requiredCheckFailures(results []ProbeResult) map[string]bool {
	failed := make(map[string]bool)
	for id, byDomain := range latestResults(results) {
		for _, result := range byDomain {
			if result.Required && !result.Success {
				failed[id] = true
				break
			}
		}
	}
	return failed
}

// CommonRequiredAddresses returns the addresses verified by every required
// check of one server in the newest results. requiredDomains is the number of
// required checks seen; requiredFailed reports that at least one of them failed
// (no addresses are returned then).
func CommonRequiredAddresses(results []ProbeResult, serverID string, req CommonIPRequirement) (common []string, requiredDomains int, requiredFailed bool) {
	byDomain := latestResults(results)[strings.TrimSpace(serverID)]
	var intersection map[string]struct{}
	for _, result := range byDomain {
		if !result.Required {
			continue
		}
		requiredDomains++
		if !result.Success {
			requiredFailed = true
			continue
		}
		current := make(map[string]struct{}, len(result.Addresses))
		for _, raw := range result.Addresses {
			ip := net.ParseIP(strings.TrimSpace(raw))
			if ip == nil || (ip.To4() == nil && !req.AllowIPv6) {
				continue
			}
			if req.Usable != nil && !req.Usable(ip) {
				continue
			}
			current[ip.String()] = struct{}{}
		}
		if intersection == nil {
			intersection = current
			continue
		}
		for address := range intersection {
			if _, ok := current[address]; !ok {
				delete(intersection, address)
			}
		}
	}
	if requiredFailed || requiredDomains == 0 {
		return nil, requiredDomains, requiredFailed
	}
	for address := range intersection {
		common = append(common, address)
	}
	sort.Strings(common)
	return common, requiredDomains, false
}

func scoreResults(results []ProbeResult) map[string]int {
	latest := make(map[string]map[string]ProbeResult)
	for _, result := range results {
		id := strings.TrimSpace(result.ServerID)
		domain := normalizeHostname(result.Domain)
		if id == "" || domain == "" {
			continue
		}
		byDomain := latest[id]
		if byDomain == nil {
			byDomain = make(map[string]ProbeResult)
			latest[id] = byDomain
		}
		previous, exists := byDomain[domain]
		if exists && previous.CheckedAt.After(result.CheckedAt) {
			continue
		}
		byDomain[domain] = result
	}

	scores := make(map[string]int, len(latest))
	for id, byDomain := range latest {
		for _, result := range byDomain {
			if result.Success {
				scores[id]++
			}
		}
	}
	return scores
}

func sameEndpoint(a, b Candidate) bool {
	if a.ConfigGeneration != b.ConfigGeneration || a.Type != b.Type ||
		a.ServerID != b.ServerID || a.URL != b.URL || normalizeHostname(a.Hostname) != normalizeHostname(b.Hostname) {
		return false
	}
	if len(a.IPv4) != len(b.IPv4) || len(a.IPv6) != len(b.IPv6) {
		return false
	}
	a4, b4 := normalizeIPs(a.IPv4, true), normalizeIPs(b.IPv4, true)
	a6, b6 := normalizeIPs(a.IPv6, false), normalizeIPs(b.IPv6, false)
	if len(a4) != len(b4) || len(a6) != len(b6) {
		return false
	}
	for i := range a4 {
		if a4[i] != b4[i] {
			return false
		}
	}
	for i := range a6 {
		if a6[i] != b6[i] {
			return false
		}
	}
	return true
}

func cloneCandidate(c Candidate) Candidate {
	c.IPv4 = append([]string(nil), c.IPv4...)
	c.IPv6 = append([]string(nil), c.IPv6...)
	return c
}

func cloneSelection(s Selection) Selection {
	s.Candidate = cloneCandidate(s.Candidate)
	return s
}
