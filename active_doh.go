package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

const (
	activeDoHProbeInterval    = 5 * time.Minute
	activeDoHRetryBase        = 15 * time.Second
	activeDoHProbeTimeout     = 9 * time.Second
	activeDoHLookupTimeout    = 4 * time.Second
	activeDoHBootstrapTimeout = 5 * time.Second
	activeDoHProbeWorkers     = 6
	activeDoHMaxServers       = 64
	activeDoHMaxWebsiteIPs    = 8
	activeDoHUserAgent        = "LucX-DoH-HealthMonitor/3.2.0"
)

type activeDoHProbeJob struct {
	serverID string
	upstream *UpstreamRuntime
	domain   string
	check    Check
	plan     activeDoHProbePlan
}

// checkExecutor is the single network executor shared by Health Monitor and
// ActiveDoH selection. Its observations are projected independently into Health
// thresholds and Selector scoring/hysteresis; the DNS/HTTPS work itself runs once.
type checkExecutor struct {
	runtime *Runtime
}

// activeDoHProbePlan bounds the work one domain probe may do. Explicit Check.QTypes
// remain authoritative; IPv4-only SmartDNS narrows only the implicit A+AAAA default.
type activeDoHProbePlan struct {
	stopAtFirstSuccess bool
	skipIPv6           bool
}

func activeDoHProbePlanFor(cfg Config) activeDoHProbePlan {
	return activeDoHProbePlan{
		stopAtFirstSuccess: !cfg.SmartDNSEnabled,
		skipIPv6:           cfg.SmartDNSEnabled && !cfg.IPv6Enabled,
	}
}

func (p activeDoHProbePlan) qtypes(checks ...Check) []uint16 {
	check := Check{}
	if len(checks) > 0 {
		check = checks[0]
	}
	qtypes := activeDoHCheckQTypes(check)
	// An explicit Check.QTypes list is authoritative, including AAAA in
	// IPv4-only SmartDNS mode: DNS health semantics are independent of which
	// address families SmartDNS is allowed to publish. The legacy default plan
	// still suppresses AAAA when SmartDNS is configured IPv4-only.
	if len(check.QTypes) > 0 || !p.skipIPv6 {
		return qtypes
	}
	return []uint16{1}
}

func activeDoHCheckQTypes(check Check) []uint16 {
	if len(check.QTypes) == 0 {
		return []uint16{1, 28}
	}
	out := make([]uint16, 0, len(check.QTypes))
	seen := make(map[uint16]struct{}, len(check.QTypes))
	for _, qtype := range check.QTypes {
		if qtype == 0 {
			continue
		}
		if _, exists := seen[qtype]; exists {
			continue
		}
		seen[qtype] = struct{}{}
		out = append(out, qtype)
	}
	if len(out) == 0 {
		return []uint16{1, 28}
	}
	return out
}

func mergeActiveDoHCheckQTypes(first, second []uint16) []uint16 {
	left := activeDoHCheckQTypes(Check{QTypes: first})
	right := activeDoHCheckQTypes(Check{QTypes: second})
	out := append([]uint16(nil), left...)
	for _, qtype := range right {
		found := false
		for _, existing := range out {
			if existing == qtype {
				found = true
				break
			}
		}
		if !found {
			out = append(out, qtype)
		}
	}
	return out
}

type ActiveDoHStatus struct {
	Type       string    `json:"type"`
	ServerID   string    `json:"server_id"`
	URL        string    `json:"-"` // DoH URLs may contain credentials or query-string secrets.
	Hostname   string    `json:"hostname"`
	IPv4       []string  `json:"ipv4,omitempty"`
	IPv6       []string  `json:"ipv6,omitempty"`
	ResolvedAt time.Time `json:"resolved_at"`
	SelectedAt time.Time `json:"selected_at"`
	FreshUntil time.Time `json:"fresh_until"`
	Generation uint64    `json:"generation"`
	Score      int       `json:"score"`
	CheckCount int       `json:"check_count"`
	LatencyMS  int64     `json:"latency_ms"`
}

// activeDoHRetryDelay returns the wait before re-probing after a withdrawn
// selection: 15s, 30s, 60s, ... capped at the regular probe interval.
func activeDoHRetryDelay(consecutiveFailures int) time.Duration {
	delay := activeDoHRetryBase
	for i := 1; i < consecutiveFailures && delay < activeDoHProbeInterval; i++ {
		delay *= 2
	}
	if delay > activeDoHProbeInterval {
		delay = activeDoHProbeInterval
	}
	return delay
}

type activeDoHWaitFunc func(context.Context, time.Duration, <-chan struct{}) bool
type activeDoHSelectFunc func(context.Context) bool
type activeDoHLogFunc func(string, string, ...any)

func (r *Runtime) activeDoHLoop(ctx context.Context) {
	runActiveDoHLoop(ctx, r.activeDoHTrigger, r.runActiveDoHSelection, waitForActiveDoH, logLine)
}

// runActiveDoHLoop owns retry state. Keeping the wait and selection functions
// injectable makes the outage/recovery cadence deterministic in tests.
func runActiveDoHLoop(ctx context.Context, trigger <-chan struct{}, selectCycle activeDoHSelectFunc, wait activeDoHWaitFunc, logf activeDoHLogFunc) {
	failures := 0
	for {
		delay := activeDoHProbeInterval
		if selectCycle(ctx) {
			if failures > 0 && logf != nil {
				logf("INFO", "ACTIVE_DOH selection recovered; regular probe cadence restored interval=%s", activeDoHProbeInterval)
			}
			failures = 0
		} else {
			failures++
			delay = activeDoHRetryDelay(failures)
			if logf != nil {
				logf("WARN", "ACTIVE_DOH selection withdrawn; retry scheduled failures=%d delay=%s", failures, delay)
			}
		}
		if !wait(ctx, delay, trigger) {
			return
		}
	}
}

func waitForActiveDoH(ctx context.Context, delay time.Duration, trigger <-chan struct{}) bool {
	timer := time.NewTimer(delay)
	select {
	case <-ctx.Done():
		timer.Stop()
		return false
	case <-trigger:
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		return true
	case <-timer.C:
		return true
	}
}

// runActiveDoHSelection reports whether the cycle ended with a healthy selection
// (or was skipped/discarded). A false result means the selection was withdrawn
// and the caller should retry sooner than the regular probe interval.
func (r *Runtime) runActiveDoHSelection(parent context.Context) bool {
	return r.runActiveDoHSelectionWithProbe(parent, r.probeActiveDoHDomain)
}

func (r *Runtime) runActiveDoHSelectionWithProbe(parent context.Context, probeActive func(context.Context, activeDoHProbeJob, time.Time) activedoh.ProbeResult) bool {
	if probeActive == nil {
		probeActive = (checkExecutor{runtime: r}).Execute
	}
	if r.activeDoHSelector == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(parent, 2*activeDoHProbeInterval)
	defer cancel()

	s := r.currentSnapshot()
	if s == nil {
		return true
	}
	candidates := r.activeDoHCandidates(ctx, s)
	if ctx.Err() != nil {
		return true
	}
	if !r.activeDoHConfigMatches(s) {
		logLine("INFO", "ACTIVE_DOH selection cycle discarded: configuration changed during bootstrap lookup")
		return true
	}
	// Capture the selection timestamp after bootstrap lookups: a successful lookup may
	// have refreshed ResolvedAt during candidate collection, so it must not appear future-dated.
	now := time.Now().UTC()
	if len(candidates) == 0 {
		r.publishHealthFromCheckResults(ctx, s, nil, nil)
		r.smartDNSActive.clear()
		previousGeneration := r.activeDoHSelector.Generation()
		_, _ = r.activeDoHSelector.Select(nil, nil, now)
		if r.activeDoHSelector.Generation() != previousGeneration {
			r.clearActiveDoHCache()
		}
		logLine("WARN", "ACTIVE_DOH no fresh bootstrap endpoints are eligible")
		return false
	}

	checks := activeDoHChecks(s)
	domains := make([]string, 0, len(checks))
	for domain := range checks {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	if len(domains) == 0 {
		r.publishHealthFromCheckResults(ctx, s, candidates, nil)
		r.smartDNSActive.clear()
		previousGeneration := r.activeDoHSelector.Generation()
		_, _ = r.activeDoHSelector.Select(nil, nil, now)
		if r.activeDoHSelector.Generation() != previousGeneration {
			r.clearActiveDoHCache()
		}
		logLine("WARN", "ACTIVE_DOH no configured check domains are available")
		return false
	}
	probePlan := activeDoHProbePlanFor(s.cfg)
	jobs := make(chan activeDoHProbeJob)
	jobCount := len(candidates) * len(domains)
	resultsCh := make(chan activedoh.ProbeResult, jobCount)
	workerCount := activeDoHProbeWorkers
	if workerCount > jobCount {
		workerCount = jobCount
	}
	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				probeCtx, probeCancel := context.WithTimeout(ctx, activeDoHProbeTimeout)
				result := probeActive(probeCtx, job, now)
				probeCancel()
				resultsCh <- result
			}
		}()
	}

sendJobs:
	for _, candidate := range candidates {
		upstream := s.upstreams[candidate.ServerID]
		if upstream == nil {
			continue
		}
		for _, domain := range domains {
			check := checks[domain]
			check.Domain = domain
			select {
			case jobs <- activeDoHProbeJob{serverID: candidate.ServerID, upstream: upstream, domain: domain, check: check, plan: probePlan}:
			case <-ctx.Done():
				break sendJobs
			}
		}
	}
	close(jobs)
	wg.Wait()
	close(resultsCh)
	if ctx.Err() != nil {
		return true
	}

	results := make([]activedoh.ProbeResult, 0, jobCount)
	for result := range resultsCh {
		results = append(results, result)
	}
	// Required checks establish DoH endpoint health; website IPs must not
	// become a SmartDNS client answer or impose a shared-address gate.
	successes := 0
	for _, result := range results {
		if result.Success {
			successes++
		}
	}
	if !r.activeDoHConfigMatches(s) {
		logLine("INFO", "ACTIVE_DOH selection cycle discarded: configuration changed during probes")
		return true
	}
	r.publishHealthFromCheckResults(ctx, s, candidates, results)
	previousGeneration := r.activeDoHSelector.Generation()
	selected, ok := r.activeDoHSelector.Select(candidates, results, now)
	if r.activeDoHSelector.Generation() != previousGeneration {
		r.clearActiveDoHCache()
	}
	if !ok {
		r.smartDNSActive.clear()
		logLine("WARN", "ACTIVE_DOH no healthy endpoint selected candidates=%d successful_checks=%d", len(candidates), successes)
		return false
	}
	r.smartDNSCycle.store(results, selected.Candidate.ServerID, selected.Generation)
	if r.smartHostsBuilder != nil {
		r.smartHostsBuilder.triggerNow()
	}
	if s.cfg.SmartDNSEnabled {
		r.setSmartDNSActiveDoHEndpointAddress(s, selected.Candidate, selected.Generation)
	} else {
		r.smartDNSActive.clear()
	}
	logLine("INFO", "ACTIVE_DOH selected server=%s score=%d/%d latency=%s ipv4=%d ipv6=%d generation=%d freshness_until=%s",
		selected.Candidate.ServerID, selected.Score, selected.CheckCount, selected.Latency,
		len(selected.Candidate.IPv4), len(selected.Candidate.IPv6), selected.Generation,
		selected.FreshUntil.UTC().Format(time.RFC3339))
	return true
}

func (r *Runtime) activeDoHCandidates(ctx context.Context, snapshot *Snapshot) []activedoh.Candidate {
	ids := make([]string, 0, len(snapshot.upstreams))
	for id := range snapshot.upstreams {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) > activeDoHMaxServers {
		logLine("WARN", "ACTIVE_DOH endpoint limit reached configured=%d limit=%d", len(ids), activeDoHMaxServers)
		ids = ids[:activeDoHMaxServers]
	}

	candidates := make([]activedoh.Candidate, 0, len(ids))
	var currentSelection activedoh.Selection
	hasCurrentSelection := false
	if r.activeDoHSelector != nil {
		currentSelection, hasCurrentSelection = r.activeDoHSelector.LastSelection()
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return candidates
		}
		upstream := snapshot.upstreams[id]
		if upstream == nil {
			continue
		}
		if upstream.bootstrap == nil || strings.TrimSpace(upstream.cfg.URL) == "" {
			continue
		}

		resolveCtx, cancel := context.WithTimeout(ctx, activeDoHBootstrapTimeout)
		ips, resolveErr := upstream.bootstrap.addresses(resolveCtx, false)
		cancel()
		status := upstream.bootstrap.status()
		if resolveErr != nil {
			logLine("WARN", "ACTIVE_DOH bootstrap refresh warning server=%s error=%s", id, safeLog(resolveErr.Error()))
		}
		resolvedAt := status.ResolvedAt
		// If bootstrap DNS is temporarily unavailable, keep probing the last
		// known addresses of the active endpoint. A failed refresh is not proof
		// that the endpoint itself is unhealthy; the pinned health checks decide.
		if hasCurrentSelection && currentSelection.Candidate.ServerID == id &&
			(len(ips) == 0 || !time.Now().Before(resolvedAt.Add(activedoh.DefaultEndpointMaxAge))) &&
			len(status.ResolvedIPs) > 0 {
			ips = append([]string(nil), status.ResolvedIPs...)
			resolvedAt = time.Now().UTC()
			logLine("WARN", "ACTIVE_DOH revalidating active endpoint with retained bootstrap addresses server=%s", id)
		}
		if len(ips) == 0 {
			continue
		}

		candidate := activedoh.Candidate{
			ServerID:         id,
			URL:              upstream.cfg.URL,
			Hostname:         status.Hostname,
			ResolvedAt:       resolvedAt,
			ConfigGeneration: snapshot.activeDoHGeneration,
		}
		for _, raw := range ips {
			ip := net.ParseIP(raw)
			if !isPublicDoHIP(ip) {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				candidate.IPv4 = append(candidate.IPv4, v4.String())
			} else if v6 := ip.To16(); v6 != nil {
				candidate.IPv6 = append(candidate.IPv6, v6.String())
			}
		}
		if len(candidate.IPv4)+len(candidate.IPv6) == 0 {
			logLine("WARN", "ACTIVE_DOH endpoint rejected: no globally routable IP server=%s", id)
			continue
		}
		candidates = append(candidates, candidate)
	}
	return candidates
}

func activeDoHChecks(snapshot *Snapshot) map[string]Check {
	out := make(map[string]Check)
	if snapshot == nil {
		return out
	}
	groupIDs := make([]string, 0, len(snapshot.groups))
	for id := range snapshot.groups {
		groupIDs = append(groupIDs, id)
	}
	sort.Strings(groupIDs)
	for _, groupID := range groupIDs {
		group := snapshot.groups[groupID]
		for _, check := range group.Checks {
			domain := normalizeDomain(check.Domain)
			if domain == "" {
				continue
			}
			check.Domain = domain
			if existing, exists := out[domain]; exists {
				existing.Required = existing.Required || check.Required
				existing.QTypes = mergeActiveDoHCheckQTypes(existing.QTypes, check.QTypes)
				if existing.HTTPURL == "" {
					existing.HTTPURL = check.HTTPURL
				}
				if len(existing.ExpectedStatus) == 0 {
					existing.ExpectedStatus = append([]int(nil), check.ExpectedStatus...)
				}
				existing.VerifyOIDC = existing.VerifyOIDC || check.VerifyOIDC
				out[domain] = existing
			} else {
				out[domain] = check
			}
		}
	}
	return out
}

// tst-domen.txt is the sole source of health-check domains and DNS QTypes.

// activeDoHProbeTarget returns the HTTPS URL and hostname used to verify one
// website IP for a configured check.
func activeDoHProbeTarget(check Check, domain string) (probeURL, host string, err error) {
	probeURL = strings.TrimSpace(check.HTTPURL)
	if probeURL == "" {
		probeURL = "https://" + domain + "/"
	}
	parsed, parseErr := url.Parse(probeURL)
	if parseErr != nil || !validActiveDoHProbeURL(parsed, domain) {
		return "", "", errors.New("HTTP probe URL must be HTTPS on port 443 and use the checked hostname")
	}
	return probeURL, parsed.Hostname(), nil
}

// probeActiveDoHIPFunc is a seam so the acceptance rules can be tested without the network.
var probeActiveDoHIPFunc = probeActiveDoHIP

// queryActiveDoHDNSFunc keeps the CheckExecutor's configured-QType query path
// deterministic in unit tests while production uses the standard DoH transport.
var queryActiveDoHDNSFunc = func(ctx context.Context, upstream *UpstreamRuntime, query []byte) ([]byte, string, error) {
	response, err := sendUpstreamDNS(ctx, upstream, query)
	serverID := ""
	if upstream != nil {
		serverID = upstream.cfg.ID
	}
	return response, serverID, err
}

// verifyActiveDoHWebsiteIP applies the acceptance rules of one configured
// check (status, Gemini region/redirect rules, OIDC issuer) to one website IP.
func verifyActiveDoHWebsiteIP(ctx context.Context, check Check, domain, probeURL, host, ip string) error {
	_, err := verifyActiveDoHWebsiteIPStatus(ctx, check, domain, probeURL, host, ip)
	return err
}

func verifyActiveDoHWebsiteIPStatus(ctx context.Context, check Check, domain, probeURL, host, ip string) (int, error) {
	status, body, probeErr := probeActiveDoHIPFunc(ctx, probeURL, host, ip)
	if probeErr != nil {
		return status, probeErr
	}
	accepted := len(check.ExpectedStatus) == 0 && status >= 200 && status < 400
	for _, expected := range check.ExpectedStatus {
		if status == expected {
			accepted = true
			break
		}
	}
	if strings.EqualFold(domain, "gemini.google.com") {
		accepted = status >= 200 && status < 400
		if geminiRegionBlocked(body) {
			return status, fmt.Errorf("gemini regional restriction detected")
		}
	}
	if !accepted {
		return status, fmt.Errorf("unexpected HTTP status %d", status)
	}
	if check.VerifyOIDC {
		if err := verifyOIDCIssuer(body, probeURL); err != nil {
			return status, err
		}
	}
	return status, nil
}

// verifyActiveDoHIP verifies one (domain, IP) pair; tests may inject a verifier.
func (r *Runtime) verifyActiveDoHIP(ctx context.Context, check Check, domain, ip string) (time.Duration, error) {
	if r != nil && r.activeDoHIPVerifier != nil {
		return r.activeDoHIPVerifier(ctx, check, domain, ip)
	}
	probeURL, host, err := activeDoHProbeTarget(check, domain)
	if err != nil {
		return 0, err
	}
	started := time.Now()
	err = verifyActiveDoHWebsiteIP(ctx, check, domain, probeURL, host, ip)
	return time.Since(started), err
}

func (r *Runtime) probeActiveDoHDomain(ctx context.Context, job activeDoHProbeJob, now time.Time) activedoh.ProbeResult {
	return (checkExecutor{runtime: r}).Execute(ctx, job, now)
}

func (executor checkExecutor) Execute(ctx context.Context, job activeDoHProbeJob, now time.Time) (result activedoh.ProbeResult) {
	r := executor.runtime
	result = activedoh.ProbeResult{
		ServerID: job.serverID, Domain: job.domain, Required: job.check.Required, CheckedAt: now,
	}
	if r == nil {
		result.Error = "CheckExecutor runtime is unavailable"
		return result
	}
	started := time.Now()
	defer func() { result.Duration = time.Since(started) }()

	websiteIPs, dnsOK, lastErr := r.lookupActiveDoHWebsiteIPs(ctx, job)
	result.DNSOK = dnsOK
	if !dnsOK {
		if lastErr == nil {
			lastErr = fmt.Errorf("none of the configured DNS QTypes returned an answer")
		}
		result.Error = "DNS: " + lastErr.Error()
		return result
	}
	if len(websiteIPs) == 0 {
		if lastErr == nil {
			lastErr = fmt.Errorf("DNS returned no globally routable address for pinned HTTPS verification")
		}
		result.Error = lastErr.Error()
		return result
	}

	probeURL, probeHost, targetErr := activeDoHProbeTarget(job.check, job.domain)
	if targetErr != nil {
		result.Error = targetErr.Error()
		return result
	}
	result.HTTPChecked = true
	addresses, latencies, status, verifyErr := verifyActiveDoHWebsiteIPsDetailed(
		ctx, job.check, job.domain, probeURL, probeHost, websiteIPs, job.plan.stopAtFirstSuccess,
	)
	result.HTTPStatus = status
	result.HTTPOK = len(addresses) > 0
	if len(addresses) > 0 {
		result.Success = true
		result.Addresses, result.AddressLatencies = addresses, latencies
		return result
	}
	if verifyErr != nil {
		result.Error = "HTTPS probe: " + verifyErr.Error()
	}
	return result
}

// lookupActiveDoHWebsiteIPs executes the Check's configured DNS QTypes and, when
// needed, performs auxiliary A/AAAA discovery solely to pin the required HTTPS check.
func (r *Runtime) lookupActiveDoHWebsiteIPs(ctx context.Context, job activeDoHProbeJob) ([]string, bool, error) {
	websiteIPs := make([]string, 0, activeDoHMaxWebsiteIPs)
	requested := make(map[uint16]struct{})
	var dnsOK bool
	var lastErr error

	queryType := func(qtype uint16, configuredCheck bool) {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			return
		}
		query := makeDNSQuery(job.domain, qtype)
		queryCtx, cancel := context.WithTimeout(ctx, activeDoHLookupTimeout)
		response, _, queryErr := queryActiveDoHDNSFunc(queryCtx, job.upstream, query)
		cancel()
		if queryErr != nil {
			lastErr = fmt.Errorf("upstream DNS qtype=%d query: %w", qtype, queryErr)
			return
		}
		if err := validateDNSResponse(query, response, job.serverID); err != nil {
			lastErr = fmt.Errorf("invalid DoH DNS response: %w", err)
			return
		}
		if dnsRCode(response) != 0 {
			lastErr = fmt.Errorf("DNS qtype=%d rcode=%d", qtype, dnsRCode(response))
			return
		}
		if dnsTruncated(response) {
			lastErr = fmt.Errorf("DNS qtype=%d response is truncated", qtype)
			return
		}
		if configuredCheck && dnsAnswerCount(response) > 0 {
			dnsOK = true
		}
		if qtype != 1 && qtype != 28 {
			return
		}
		if qtype == 28 && job.plan.skipIPv6 {
			return
		}
		ips, parseErr := parseActiveDoHAddressRecords(response, qtype)
		if parseErr != nil {
			lastErr = fmt.Errorf("DNS qtype=%d parse: %w", qtype, parseErr)
			return
		}
		for _, raw := range ips {
			if isPublicDoHIP(net.ParseIP(raw)) {
				websiteIPs = appendUniqueString(websiteIPs, raw)
				if len(websiteIPs) >= activeDoHMaxWebsiteIPs {
					break
				}
			}
		}
	}

	// QTypes are alternatives: one configured type with an answer is enough
	// for DNS health. All enabled types are queried, unless the address budget
	// is already full or SmartDNS IPv4-only policy excludes AAAA.
	configuredQTypes := job.plan.qtypes(job.check)
	if len(configuredQTypes) == 0 {
		return nil, false, fmt.Errorf("all configured DNS QTypes are disabled by the IPv4-only SmartDNS policy")
	}
	for _, qtype := range configuredQTypes {
		requested[qtype] = struct{}{}
		queryType(qtype, true)
		if len(websiteIPs) >= activeDoHMaxWebsiteIPs {
			break
		}
	}
	if !dnsOK {
		return websiteIPs, false, lastErr
	}

	// HTTPS verification requires a pinned destination. For non-address QTypes,
	// or when configured A/AAAA answers contain no public IP, obtain a public
	// address only for pinning; this lookup never changes the configured DNSOK.
	if len(websiteIPs) == 0 {
		for _, qtype := range []uint16{1, 28} {
			if qtype == 28 && job.plan.skipIPv6 {
				continue
			}
			if _, checked := requested[qtype]; checked {
				continue
			}
			queryType(qtype, false)
		}
	}
	if len(websiteIPs) == 0 && lastErr == nil {
		lastErr = fmt.Errorf("DNS returned no globally routable address for pinned HTTPS verification (configured QTypes succeeded but no public A/AAAA address was available)")
	}
	return websiteIPs, dnsOK, lastErr
}

// verifyActiveDoHWebsiteIPs checks the addresses one by one. With stopAtFirst it
// returns after the first verified address; otherwise it verifies all of them.
// It stops early when the cycle context is cancelled.
func verifyActiveDoHWebsiteIPs(ctx context.Context, check Check, domain, probeURL, host string, ips []string, stopAtFirst bool) (addresses []string, latencies []time.Duration, lastErr error) {
	addresses, latencies, _, lastErr = verifyActiveDoHWebsiteIPsDetailed(ctx, check, domain, probeURL, host, ips, stopAtFirst)
	return addresses, latencies, lastErr
}

func verifyActiveDoHWebsiteIPsDetailed(ctx context.Context, check Check, domain, probeURL, host string, ips []string, stopAtFirst bool) (addresses []string, latencies []time.Duration, status int, lastErr error) {
	for _, ip := range ips {
		if ctx.Err() != nil {
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			break
		}
		started := time.Now()
		probeStatus, err := verifyActiveDoHWebsiteIPStatus(ctx, check, domain, probeURL, host, ip)
		if probeStatus > 0 {
			status = probeStatus
		}
		if err != nil {
			lastErr = err
			continue
		}
		addresses = append(addresses, ip)
		latencies = append(latencies, time.Since(started))
		if stopAtFirst {
			break
		}
	}
	return addresses, latencies, status, lastErr
}

func validActiveDoHProbeURL(parsed *url.URL, domain string) bool {
	if parsed == nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Hostname() == "" ||
		parsed.Fragment != "" {
		return false
	}
	if parsed.Port() != "" && parsed.Port() != "443" {
		return false
	}
	return strings.EqualFold(strings.TrimSuffix(parsed.Hostname(), "."), domain)
}

func probeActiveDoHIP(ctx context.Context, targetURL, host, ip string) (int, []byte, error) {
	if !isPublicDoHIP(net.ParseIP(ip)) {
		return 0, nil, fmt.Errorf("refusing non-public website IP")
	}
	client := newPinnedHTTPClient(ip, host, activeDoHProbeTimeout)
	defer client.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("User-Agent", activeDoHUserAgent)
	response, err := client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	body, err := readHTTPProbeBody(response.Body)
	if err != nil {
		return response.StatusCode, nil, err
	}
	if response.StatusCode >= 300 && response.StatusCode < 400 && strings.EqualFold(host, "gemini.google.com") {
		if !geminiRedirectAllowed(response) {
			location := ""
			if target, locationErr := response.Location(); locationErr == nil {
				location = target.String()
			}
			return response.StatusCode, body, fmt.Errorf("unexpected Gemini redirect to %q", location)
		}
	}
	return response.StatusCode, body, nil
}

func parseActiveDoHAddressRecords(packet []byte, qtype uint16) ([]string, error) {
	if len(packet) < 12 {
		return nil, fmt.Errorf("short DNS response")
	}
	if qtype != 1 && qtype != 28 {
		return nil, fmt.Errorf("unsupported address qtype %d", qtype)
	}
	questionCount := int(binary.BigEndian.Uint16(packet[4:6]))
	answerCount := int(binary.BigEndian.Uint16(packet[6:8]))
	authorityCount := int(binary.BigEndian.Uint16(packet[8:10]))
	additionalCount := int(binary.BigEndian.Uint16(packet[10:12]))
	offset := 12
	for i := 0; i < questionCount; i++ {
		_, next, err := decodeName(packet, offset)
		if err != nil {
			return nil, err
		}
		offset = next + 4
		if offset > len(packet) {
			return nil, fmt.Errorf("truncated DNS question")
		}
	}
	var ips []string
	totalRecords := answerCount + authorityCount + additionalCount
	for i := 0; i < totalRecords; i++ {
		_, next, err := decodeName(packet, offset)
		if err != nil {
			return ips, err
		}
		offset = next
		if offset+10 > len(packet) {
			return ips, fmt.Errorf("truncated DNS RR header")
		}
		recordType := binary.BigEndian.Uint16(packet[offset : offset+2])
		recordClass := binary.BigEndian.Uint16(packet[offset+2 : offset+4])
		recordLength := int(binary.BigEndian.Uint16(packet[offset+8 : offset+10]))
		offset += 10
		if offset+recordLength > len(packet) {
			return ips, fmt.Errorf("truncated DNS RDATA")
		}
		if i < answerCount && recordClass == 1 && recordType == qtype {
			if qtype == 1 && recordLength == net.IPv4len {
				ips = appendUniqueString(ips, net.IP(packet[offset:offset+recordLength]).String())
			} else if qtype == 28 && recordLength == net.IPv6len {
				ips = appendUniqueString(ips, net.IP(packet[offset:offset+recordLength]).String())
			}
		}
		offset += recordLength
	}
	return ips, nil
}

func filterPublicDoHIPs(values []string) []string {
	filtered := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))
	for _, raw := range values {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if !isPublicDoHIP(ip) {
			continue
		}
		value := ip.String()
		if !seen[value] {
			seen[value] = true
			filtered = append(filtered, value)
		}
	}
	return filtered
}

func isPublicDoHIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		a, b := int(v4[0]), int(v4[1])
		switch {
		case a == 0 || a == 10 || a == 127 || a >= 224:
			return false
		case a == 100 && b >= 64 && b <= 127:
			return false
		case a == 169 && b == 254:
			return false
		case a == 172 && b >= 16 && b <= 31:
			return false
		case a == 192 && b == 168:
			return false
		case a == 192 && b == 0 && (v4[2] == 0 || v4[2] == 2):
			return false
		case a == 192 && b == 88 && v4[2] == 99:
			return false
		case a == 198 && (b == 18 || b == 19):
			return false
		case a == 198 && b == 51 && v4[2] == 100:
			return false
		case a == 203 && b == 0 && v4[2] == 113:
			return false
		}
		return true
	}
	v6 := ip.To16()
	if v6 == nil || (v6[0]&0xe0) != 0x20 {
		return false
	}
	if v6[0] == 0x20 && v6[1] == 0x01 && v6[2] <= 0x01 {
		return false
	}
	if v6[0] == 0x20 && v6[1] == 0x01 && v6[2] == 0x0d && v6[3] == 0xb8 {
		return false
	}
	if v6[0] == 0x20 && v6[1] == 0x02 {
		return false
	}
	return true
}

func statusSafeDoHURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	parsed.User = nil
	parsed.Path = ""
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func (r *Runtime) activeDoHConfigMatches(snapshot *Snapshot) bool {
	if snapshot == nil {
		return false
	}
	current := r.currentSnapshot()
	return current != nil && current.activeDoHGeneration == snapshot.activeDoHGeneration
}

func (r *Runtime) activeDoHStatus() *ActiveDoHStatus {
	if r.activeDoHSelector == nil {
		return nil
	}
	snapshot := r.currentSnapshot()
	if snapshot == nil {
		return nil
	}
	selection, ok := r.activeDoHSelector.Current(time.Now())
	if !ok || selection.Candidate.ConfigGeneration != snapshot.activeDoHGeneration ||
		!r.activeDoHConfigMatches(snapshot) {
		return nil
	}
	return &ActiveDoHStatus{
		Type:       selection.Candidate.Type,
		ServerID:   selection.Candidate.ServerID,
		URL:        statusSafeDoHURL(selection.Candidate.URL),
		Hostname:   selection.Candidate.Hostname,
		IPv4:       append([]string(nil), selection.Candidate.IPv4...),
		IPv6:       append([]string(nil), selection.Candidate.IPv6...),
		ResolvedAt: selection.Candidate.ResolvedAt,
		SelectedAt: selection.SelectedAt,
		FreshUntil: selection.FreshUntil,
		Generation: selection.Generation,
		Score:      selection.Score,
		CheckCount: selection.CheckCount,
		LatencyMS:  selection.Latency.Milliseconds(),
	}
}
