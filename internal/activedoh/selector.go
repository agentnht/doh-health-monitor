package activedoh

import (
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultEndpointMaxAge = 6 * time.Hour
	DefaultMinimumHold    = 10 * time.Minute
	DefaultSwitchCooldown = 10 * time.Minute
)

var controlDomains = [...]string{
	"chatgpt.com",
	"claude.ai",
	"gemini.google.com",
	"elevenlabs.io",
	"grok.com",
	"www.perplexity.ai",
	"aistudio.google.com",
}

// ControlDomains returns the bundled default health-check domains. Select scores every domain supplied in ProbeResult.
func ControlDomains() []string {
	return append([]string(nil), controlDomains[:]...)
}

type Candidate struct {
	// Type is doh (default for existing candidates) or system.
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
	return Policy{
		EndpointMaxAge: DefaultEndpointMaxAge,
		MinimumHold:    DefaultMinimumHold,
		SwitchCooldown: DefaultSwitchCooldown,
	}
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

// Selector applies deterministic scoring and anti-flap policy to one active DoH candidate.
// It is deliberately independent of Auto Hosts persistence and DNS request handling.
type Selector struct {
	mu sync.Mutex

	policy Policy

	current    *Selection
	generation uint64

	activeSince           time.Time
	lastSwitch            time.Time
	betterCandidate       string
	betterCandidateStreak int
	latencyEWMA           map[string]time.Duration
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
	checkCount := countProbeDomains(results)
	s.updateLatencyEWMA(results)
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
	currentEligible := false
	currentScore := 0
	if s.current != nil {
		currentID = s.current.Candidate.ServerID
		_, currentEligible = eligible[currentID]
		currentEligible = currentEligible && !requiredFailed[currentID]
		currentScore = scores[currentID]
	}

	// No currently selected endpoint (or its bootstrap data is stale): select the best
	// healthy candidate immediately. Do not pick the first configured server as a fallback.
	if s.current == nil || !currentEligible {
		if bestID == "" || bestScore == 0 {
			s.clearCurrent()
			return Selection{}, false
		}
		return s.setCurrent(eligible[bestID], bestScore, checkCount, now), true
	}

	currentCandidate := eligible[currentID]
	if currentScore == 0 {
		// A zero score is a hard failure, not an ordinary anti-flap improvement.
		// Never keep returning an endpoint that failed every health probe while a
		// healthy alternative exists. If no candidate is healthy, withdraw it so
		// endpoint_ip answers SERVFAIL instead of querying a stale DoH endpoint.
		s.betterCandidate = ""
		s.betterCandidateStreak = 0
		if bestID != "" && bestScore > 0 && bestID != currentID {
			return s.setCurrent(eligible[bestID], bestScore, checkCount, now), true
		}
		s.clearCurrent()
		return Selection{}, false
	}

	// Keep the current endpoint unless another candidate is materially faster at
	// the same health score, or has a strictly better health score. Latency-only
	// improvements still pass through the repeated-cycle and hold/cooldown gates.
	latencyImprovement := bestScore == currentScore && latencyPreferred(s.latencyEWMA[bestID], s.latencyEWMA[currentID])
	if bestID == currentID || (bestScore <= currentScore && !latencyImprovement) {
		s.betterCandidate = ""
		s.betterCandidateStreak = 0
		return s.refreshCurrent(currentCandidate, currentScore, checkCount, now), true
	}

	if s.betterCandidate == bestID {
		s.betterCandidateStreak++
	} else {
		s.betterCandidate = bestID
		s.betterCandidateStreak = 1
	}

	repeatedImprovement := s.betterCandidateStreak >= 2
	if repeatedImprovement && s.canSwitch(now) {
		return s.setCurrent(eligible[bestID], bestScore, checkCount, now), true
	}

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

func (s *Selector) canSwitch(now time.Time) bool {
	holdElapsed := !s.activeSince.IsZero() && now.Sub(s.activeSince) >= s.policy.MinimumHold
	cooldownElapsed := s.lastSwitch.IsZero() || now.Sub(s.lastSwitch) >= s.policy.SwitchCooldown
	return holdElapsed && cooldownElapsed
}

func (s *Selector) setCurrent(candidate Candidate, score, checkCount int, now time.Time) Selection {
	freshUntil := candidate.ResolvedAt.Add(s.policy.EndpointMaxAge)
	changed := s.current == nil || !sameEndpoint(s.current.Candidate, candidate)
	if changed {
		s.generation++
		s.activeSince = now
		s.lastSwitch = now
		s.betterCandidate = ""
		s.betterCandidateStreak = 0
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
	s.activeSince = time.Time{}
	s.lastSwitch = time.Time{}
	s.betterCandidate = ""
	s.betterCandidateStreak = 0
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
	if c.Type == "system" {
		c.URL, c.Hostname, c.IPv4, c.IPv6 = "", "", nil, nil
	} else if c.Type == "doh" {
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

// latencyPreferred treats health-probe duration as a conservative tie-breaker,
// not as DoH request latency. Require both a 25% relative improvement and at
// least 100ms absolute gain; repeated-cycle and selector hold/cooldown gates
// still apply before a switch.
func latencyPreferred(candidate, current time.Duration) bool {
	if candidate <= 0 {
		return false
	}
	if current <= 0 {
		return true
	}
	improvement := current - candidate
	minimum := current / 4
	if minimum < 100*time.Millisecond {
		minimum = 100 * time.Millisecond
	}
	return improvement >= minimum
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


// requiredCheckFailures marks candidates unhealthy if any required check fails.
func requiredCheckFailures(results []ProbeResult) map[string]bool {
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
	failed := make(map[string]bool)
	for id, byDomain := range latest {
		for _, result := range byDomain {
			if result.Required && !result.Success {
				failed[id] = true
				break
			}
		}
	}
	return failed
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
