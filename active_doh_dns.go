package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"runtime/debug"
	"sort"
	"strings"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

const activeDoHMaxCacheTTL = 300 * time.Second

const activeDoHTriggerMinInterval = 30 * time.Second

// triggerActiveDoHOnTransportFailure coalesces DNS-triggered selector runs.
// Query-scoped DNS results such as SERVFAIL/REFUSED must not trigger probes.
func (r *Runtime) triggerActiveDoHOnTransportFailure() {
	if r == nil || r.activeDoHTrigger == nil {
		return
	}
	now := time.Now()
	for {
		previous := r.activeDoHTriggerLast.Load()
		if previous != 0 && now.Sub(time.Unix(0, previous)) < activeDoHTriggerMinInterval {
			return
		}
		if !r.activeDoHTriggerLast.CompareAndSwap(previous, now.UnixNano()) {
			continue
		}
		select {
		case r.activeDoHTrigger <- struct{}{}:
		default:
		}
		return
	}
}

// activeDoHDNSResponse forwards the original A/AAAA query through the healthy
// DoH endpoint selected by ActiveDoHSelector and returns its DNS response.
func (r *Runtime) activeDoHDNSResponse(query []byte, snapshot *Snapshot) []byte {
	if snapshot != nil && snapshot.cfg.SmartDNSEnabled {
		return r.smartDNSActiveIPResponse(query, snapshot)
	}
	if snapshot == nil || r.activeDoHSelector == nil {
		return r.activeDoHDNSResponseUncoalesced(query, snapshot)
	}
	// Serve a fresh cache hit before allocating/looking up a singleflight entry.
	// The authoritative path repeats the check to handle races with a concurrent
	// cache fill after this fast-path lookup.
	if snapshot.cfg.Cache.Enabled && len(query) >= 12 &&
		binary.BigEndian.Uint16(query[4:6]) == 1 {
		_, qtype, questionEnd, err := parseQuestion(query)
		if err == nil && questionEnd >= 2 && questionEnd <= len(query) &&
			binary.BigEndian.Uint16(query[questionEnd-2:questionEnd]) == 1 &&
			(qtype == 1 || qtype == 28) {
			current := r.currentSnapshot()
			selection, ok := r.activeDoHSelector.Current(time.Now())
			if ok && current != nil &&
				current.activeDoHGeneration == snapshot.activeDoHGeneration &&
				selection.Candidate.ConfigGeneration == current.activeDoHGeneration {
				key := fmt.Sprintf("mode1:%d:%s", selection.Generation, activeDoHCacheKey(query, snapshot))
				if cached, found := r.cacheGet(key, packetID(query), snapshot.cfg.Cache.StaleTTL); found {
					if r.activeDoHConfigMatches(snapshot) &&
						r.activeDoHSelector.Generation() == selection.Generation {
						r.cacheHits.Add(1)
						return cached
					}
				}
			}
		}
	}
	key := fmt.Sprintf("mode1-flight:%d:%d:%s",
		snapshot.activeDoHGeneration, r.activeDoHSelector.Generation(), activeDoHCacheKey(query, snapshot))
	return r.coalesceDNSResponse(key, query, func() []byte {
		return r.activeDoHDNSResponseUncoalesced(query, snapshot)
	})
}

func (r *Runtime) activeDoHDNSResponseUncoalesced(query []byte, snapshot *Snapshot) []byte {
	if snapshot != nil && snapshot.cfg.SmartDNSEnabled {
		return r.smartDNSActiveIPResponse(query, snapshot)
	}
	_, qtype, questionEnd, err := parseQuestion(query)
	if err != nil || len(query) < 12 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return formerrResponse(query)
	}
	// The Geosite listener currently handles address lookups only. Forward the
	// original A/AAAA query to the selected DoH endpoint; do not synthesize the
	// endpoint's bootstrap address as the answer for the requested name.
	if qtype != 1 && qtype != 28 {
		return emptyNoErrorDNSResponse(query)
	}
	if questionEnd < 2 || binary.BigEndian.Uint16(query[questionEnd-2:questionEnd]) != 1 {
		return emptyNoErrorDNSResponse(query)
	}
	if r.activeDoHSelector == nil || snapshot == nil {
		return servfailResponse(query)
	}

	current := r.currentSnapshot()
	if current == nil || current.activeDoHGeneration != snapshot.activeDoHGeneration {
		return servfailResponse(query)
	}

	// Keep stale answers in a configuration-scoped namespace rather than the
	// selector generation. A withdrawn selection increments Generation, but
	// that must not make the last known-good answer unreachable during outage.
	staleKey := fmt.Sprintf("mode1-stale:%d:%s", snapshot.activeDoHGeneration, activeDoHCacheKey(query, snapshot))
	selection, ok := r.activeDoHSelector.Current(time.Now())
	if !ok || selection.Candidate.ConfigGeneration != current.activeDoHGeneration {
		if snapshot.cfg.Cache.Enabled {
			if stale, found := r.cacheGetStale(staleKey, packetID(query), snapshot.cfg.Cache.StaleTTL); found {
				r.cacheHits.Add(1)
				r.markStaleRecheck(staleKey, time.Now())
				return stale
			}
		}
		return servfailResponse(query)
	}

	servfailKey := fmt.Sprintf("mode1-servfail:%d:%d:%s", snapshot.activeDoHGeneration, selection.Generation, activeDoHCacheKey(query, snapshot))
	key := fmt.Sprintf("mode1:%d:%s", selection.Generation, activeDoHCacheKey(query, snapshot))
	cacheConfig := snapshot.cfg.Cache
	if cacheConfig.Enabled {
		if cached, found := r.cacheGet(key, packetID(query), cacheConfig.StaleTTL); found {
			r.cacheHits.Add(1)
			if !r.activeDoHConfigMatches(snapshot) ||
				selection.Candidate.ConfigGeneration != snapshot.activeDoHGeneration ||
				r.activeDoHSelector.Generation() != selection.Generation {
				return servfailResponse(query)
			}
			return cached
		}
		if cached, found := r.cacheGet(servfailKey, packetID(query), 0); found {
			r.cacheHits.Add(1)
			return cached
		}
		if r.staleRecheckSuppressed(staleKey, time.Now()) {
			if stale, found := r.cacheGetStale(staleKey, packetID(query), cacheConfig.StaleTTL); found {
				r.cacheHits.Add(1)
				return stale
			}
		}
	}

	totalTimeout := 15 * time.Second
	if snapshot.cfg.DNSQueryTimeoutSeconds > 0 {
		totalTimeout = time.Duration(snapshot.cfg.DNSQueryTimeoutSeconds) * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), totalTimeout)
	dohTimeout := 10 * time.Second
	if snapshot.cfg.DoHTimeoutSeconds > 0 {
		dohTimeout = time.Duration(snapshot.cfg.DoHTimeoutSeconds) * time.Second
	}
	if totalTimeout < dohTimeout {
		dohTimeout = totalTimeout
	}
	metrics := &activeDoHForwardMetrics{
		extraAttempts:     &r.resilience.bootstrapExtraAttempts,
		hedgeWins:         &r.resilience.hedgeWins,
		qualityRejections: &r.resilience.dnsQualityRejections,
		hedgeDelay:        r.activeDoHHedgeDelay(selection.Candidate),
		recordLatency:     r.recordPinnedDoHLatency,
	}
	result := make(chan dnsAttemptResult, 1)
	go func() {
		// This forwarding attempt runs in its own goroutine, so worker- and
		// singleflight-level recovery cannot contain a panic from the forwarder.
		// The buffered result channel lets recovery always release the waiter.
		defer func() {
			if recovered := recover(); recovered != nil {
				logLine("ERROR", "ActiveDoH forwarding goroutine panicked: %v\\n%s", recovered, debug.Stack())
				result <- dnsAttemptResult{
					response: servfailResponse(query),
					err:      fmt.Errorf("ActiveDoH forwarder panicked: %v", recovered),
				}
			}
		}()
		var response []byte
		var err error
		if r.activeDoHForwarder != nil {
			// Preserve the injectable forwarding seam used by integration tests.
			response, err = r.activeDoHForwarder(ctx, selection.Candidate, query, dohTimeout, metrics)
		} else if selection.Candidate.Type == "system" {
			response, err = r.forwardActiveDoHSystemDNS(ctx, snapshot, selection.Candidate, query)
		} else {
			response, err = sendActiveDoHWithClientFactoryAndMetrics(
				ctx, selection.Candidate, query, dohTimeout, r.pinnedDoHHTTPClient, metrics,
			)
		}
		result <- dnsAttemptResult{response: response, err: err}
	}()
	response, queryErr, servedStale := awaitDNSWithStaleBudget(
		result, activeDoHStaleResponseBudget,
		func() ([]byte, bool) {
			if !cacheConfig.Enabled {
				return nil, false
			}
			stale, found := r.cacheGetStale(staleKey, packetID(query), cacheConfig.StaleTTL)
			if found {
				r.cacheHits.Add(1)
			}
			return stale, found
		},
	)
	if servedStale {
		cancel()
		r.markStaleRecheck(staleKey, time.Now())
		return response
	}
	cancel()
	if queryErr != nil {
		// Only transport-level failures justify an early selector cycle.
		// DNS policy responses (SERVFAIL/REFUSED) are returned to the client and
		// must not amplify into repeated provider-wide health probes.
		var forwardErr *activeDoHForwardError
		if errors.As(queryErr, &forwardErr) && forwardErr.transportOnly {
			r.triggerActiveDoHOnTransportFailure()
			// Preserve the v2.2 gateway's request-level fallback: after a
			// transport failure, try a small number of other configured DoH
			// endpoints before returning stale data or SERVFAIL. This path is
			// only used by ordinary mode 1; SmartDNS never forwards client QNAMEs.
			if fallback := r.activeDoHFastFallback(query, snapshot, selection.Candidate.ServerID, dohTimeout); len(fallback) > 0 &&
				r.activeDoHConfigMatches(snapshot) &&
				r.activeDoHSelector.Generation() == selection.Generation {
				return fallback
			}
		}
		if cacheConfig.Enabled {
			if stale, found := r.cacheGetStale(staleKey, packetID(query), cacheConfig.StaleTTL); found {
				r.cacheHits.Add(1)
				r.markStaleRecheck(staleKey, time.Now())
				return stale
			}
		}
		r.failures.Add(1)
		return servfailResponse(query)
	}

	// Do not return a response obtained from an endpoint after a concurrent
	// configuration reload or selector switch invalidated that selection.
	if !r.activeDoHConfigMatches(snapshot) ||
		selection.Candidate.ConfigGeneration != snapshot.activeDoHGeneration ||
		r.activeDoHSelector.Generation() != selection.Generation {
		return servfailResponse(query)
	}

	if dnsRCode(response) == 2 && !dnsTruncated(response) {
		if cacheConfig.Enabled && cacheConfig.NegativeTTL > 0 {
			r.cachePutFixedTTL(servfailKey, response,
				time.Duration(cacheConfig.NegativeTTL)*time.Second, 5*time.Second, cacheConfig)
		}
		return response
	}

	if cacheConfig.Enabled {
		cacheResponse := append([]byte(nil), response...)
		maxTTL := activeDoHMaxCacheTTL
		if cacheConfig.MaxTTL > 0 && time.Duration(cacheConfig.MaxTTL)*time.Second < maxTTL {
			maxTTL = time.Duration(cacheConfig.MaxTTL) * time.Second
		}
		cacheable := prepareMode2ResponseForCache(cacheResponse, uint32(maxTTL/time.Second))
		if cacheable && r.activeDoHSelector.Generation() == selection.Generation &&
			r.activeDoHConfigMatches(snapshot) {
			cacheConfig.MinTTL = 0
			cacheConfig.MaxTTL = int(maxTTL / time.Second)
			r.cachePut(key, cacheResponse, cacheConfig)
			if cacheConfig.StaleTTL > 0 {
				// A generation-independent stale copy survives selector withdrawal;
				// it is consulted only after upstream failure or loss of selection.
				r.cachePut(staleKey, cacheResponse, cacheConfig)
			}
		}
	}
	return response
}

const (
	activeDoHFastFallbackMaxCandidates = 3
	activeDoHFastFallbackTimeout       = 3 * time.Second
)

// activeDoHFastFallback tries other configured DoH endpoints after a transport
// failure on the selected endpoint. It does not alter selector state or cache
// the alternate answer under the selected endpoint's generation.
func (r *Runtime) activeDoHFastFallback(query []byte, snapshot *Snapshot, failedServerID string, dohTimeout time.Duration) []byte {
	if snapshot == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), activeDoHFastFallbackTimeout*time.Duration(activeDoHFastFallbackMaxCandidates))
	defer cancel()

	ids := make([]string, 0, len(snapshot.upstreams))
	for id := range snapshot.upstreams {
		if id != failedServerID {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)

	attempted := 0
	for _, id := range ids {
		if attempted >= activeDoHFastFallbackMaxCandidates || ctx.Err() != nil {
			break
		}
		upstream := snapshot.upstreams[id]
		if upstream == nil {
			continue
		}
		if upstream.systemDNS != nil {
			attempted++
			candidate := activedoh.Candidate{
				Type:             "system",
				ServerID:         id,
				ResolvedAt:       time.Now().UTC(),
				ConfigGeneration: snapshot.activeDoHGeneration,
			}
			attemptCtx, attemptCancel := context.WithTimeout(ctx, activeDoHFastFallbackTimeout)
			response, forwardErr := r.forwardActiveDoHSystemDNS(attemptCtx, snapshot, candidate, query)
			attemptCancel()
			if forwardErr == nil {
				logLine("WARN", "ACTIVE_DOH request-level fallback succeeded failed_server=%s fallback_server=%s", failedServerID, id)
				return response
			}
			continue
		}
		if upstream.bootstrap == nil || strings.TrimSpace(upstream.cfg.URL) == "" {
			continue
		}
		lookupCtx, lookupCancel := context.WithTimeout(ctx, activeDoHBootstrapTimeout)
		ips, err := upstream.bootstrap.addresses(lookupCtx, false)
		lookupCancel()
		if err != nil || len(ips) == 0 {
			continue
		}
		status := upstream.bootstrap.status()
		candidate := activedoh.Candidate{
			ServerID: id, URL: upstream.cfg.URL, Hostname: status.Hostname,
			ResolvedAt: status.ResolvedAt, ConfigGeneration: snapshot.activeDoHGeneration,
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
			continue
		}
		attempted++
		attemptCtx, attemptCancel := context.WithTimeout(ctx, activeDoHFastFallbackTimeout)
		timeout := dohTimeout
		if timeout <= 0 || timeout > activeDoHFastFallbackTimeout {
			timeout = activeDoHFastFallbackTimeout
		}
		response, forwardErr := sendActiveDoHWithClientFactoryAndMetrics(
			attemptCtx, candidate, query, timeout, r.pinnedDoHHTTPClient, &activeDoHForwardMetrics{},
		)
		attemptCancel()
		if forwardErr == nil && activeDoHResponseQualityError(response) == nil {
			logLine("WARN", "ACTIVE_DOH request-level fallback succeeded failed_server=%s fallback_server=%s", failedServerID, id)
			return response
		}
	}
	return nil
}

func emptyNoErrorDNSResponse(query []byte) []byte {
	if len(query) < 12 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return formerrResponse(query)
	}
	_, _, questionEnd, err := parseQuestion(query)
	if err != nil || questionEnd > len(query) {
		return formerrResponse(query)
	}
	response := newDNSResponseHeader(query)
	response = append(response, query[12:questionEnd]...)
	return appendMinimalResponseOPT(response, query)
}

func newDNSResponseHeader(query []byte) []byte {
	response := make([]byte, 12)
	copy(response[:2], query[:2])
	queryFlags := binary.BigEndian.Uint16(query[2:4])
	// Preserve opcode and RD; set QR and RA. Do not assert AD on a synthetic answer.
	responseFlags := (queryFlags & 0x7900) | 0x8080
	binary.BigEndian.PutUint16(response[2:4], responseFlags)
	binary.BigEndian.PutUint16(response[4:6], 1)
	return response
}

// appendMinimalResponseOPT preserves the client's UDP payload size and DO bit,
// but does not reflect request options such as COOKIE or ECS into the response.
func appendMinimalResponseOPT(response, query []byte) []byte {
	raw := extractEDNSOPT(query)
	if len(raw) < 11 {
		return response
	}
	payloadSize := binary.BigEndian.Uint16(raw[3:5])
	version := raw[6]
	requestFlags := binary.BigEndian.Uint16(raw[7:9])
	responseFlags := requestFlags & 0x8000 // retain only DNSSEC OK
	response = append(response,
		0,     // root owner name
		0, 41, // OPT
		byte(payloadSize>>8), byte(payloadSize),
		0, version, byte(responseFlags>>8), byte(responseFlags),
		0, 0, // zero-length RDATA: no client COOKIE/ECS reflection
	)
	binary.BigEndian.PutUint16(response[10:12], 1)
	return response
}

func (r *Runtime) clearActiveDoHCache() {
	r.cacheMu.Lock()
	defer r.cacheMu.Unlock()
	for key, item := range r.cache {
		if strings.HasPrefix(key, "mode1:") {
			delete(r.cache, key)
			r.cacheBytes -= item.size
		}
	}
	if r.cacheBytes < 0 {
		r.cacheBytes = 0
	}
	maxEntries := 8192
	if snapshot := r.currentSnapshot(); snapshot != nil && snapshot.cfg.Cache.MaxEntries > 0 {
		maxEntries = snapshot.cfg.Cache.MaxEntries
	}
	r.compactCacheOrderLocked(maxEntries)
}

// forwardActiveDoHSystemDNS sends the original mode-1 client query through the
// selected VPS system resolver. SmartDNS selection is applied by the common
// response path after this function returns.
func (r *Runtime) forwardActiveDoHSystemDNS(ctx context.Context, snapshot *Snapshot, candidate activedoh.Candidate, query []byte) ([]byte, error) {
	if snapshot == nil {
		return nil, fmt.Errorf("system DNS snapshot is unavailable")
	}
	upstream := snapshot.upstreams[candidate.ServerID]
	if upstream == nil || upstream.systemDNS == nil {
		return nil, fmt.Errorf("selected system DNS upstream %q is unavailable", candidate.ServerID)
	}
	response, _, err := r.queryVia(ctx, upstream, query)
	if err != nil {
		return nil, &activeDoHForwardError{err: err, transportOnly: true}
	}
	if err := validateDNSResponse(query, response, candidate.ServerID); err != nil {
		return nil, fmt.Errorf("invalid system DNS response: %w", err)
	}
	if err := activeDoHResponseQualityError(response); err != nil {
		return response, err
	}
	return response, nil
}
