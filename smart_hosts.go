package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	smartHostsSourceFile              = "smart-hosts-source.txt"
	smartHostsCacheFile               = "smart-hosts-cache.txt"
	smartHostsSourceURL               = "https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/main/lists/hosts/smart.hosts"
	smartHostsFetchTimeout            = 20 * time.Second
	smartHostsProbeTimeout            = activeDoHProbeTimeout
	smartHostsWaitBudget              = 750 * time.Millisecond
	smartHostsSuccessRecheckInterval  = 10 * time.Minute
	smartHostsCacheRefreshInterval    = 3 * time.Hour
	smartHostsCacheRefreshTimeout     = 2 * time.Hour
	smartHostsNegativeTTL             = time.Minute
	smartHostsMaxNegativeEntries      = 16384
	smartHostsNegativeCleanupInterval = 10 * time.Second
	smartHostsMaxSourceBytes          = 8 << 20
	smartHostsMaxCacheBytes           = 16 << 20
	smartHostsMaxDomains              = 100000
	smartHostsMaxIPsPerDomain         = 16
	smartHostsMaxInFlight             = 64
	smartHostsMaxProbeWorkers         = 32
	smartHostsMaxCacheDomains         = 20000
	smartHostsAnswerTTL               = 60
)

type smartHostsSource struct {
	domains map[string][]string
	hash    string
}

type smartHostsLease struct {
	generation       uint64
	sourceGeneration uint64
}

type smartHostsProbeKey struct {
	host string
	ip   string
}

// smartHostsProbeState tracks one hostname/IP pair independently. Failed
// candidates remain in the source and become eligible again after backoff.
type smartHostsProbeState struct {
	lastChecked         time.Time
	nextProbeAt         time.Time
	consecutiveFailures int
	verified            bool
}

type smartHostsOperation struct {
	mu        sync.Mutex
	ctx       context.Context
	done      chan struct{}
	updates   chan struct{}
	cancel    context.CancelFunc
	successes []string
	finished  bool
}

type smartHostsManager struct {
	mu                sync.RWMutex
	dataDir           string
	sourceURL         string
	externalRefresh   bool
	enabled           bool
	generation        uint64
	sourceGeneration  uint64
	ctx               context.Context
	cancel            context.CancelFunc
	source            smartHostsSource
	cache             map[string][]string
	fallbacks         map[string]smartHostsFallbackEntry
	probeStates       map[smartHostsProbeKey]smartHostsProbeState
	operations        map[string]*smartHostsOperation
	negative          map[string]time.Time
	negativeOrder     []string
	negativeOrderHead int
	negativeCleanupAt time.Time
	probeSem          chan struct{}
	fetchClient       *http.Client
	probe             func(context.Context, string, string) error
	etag              string
	lastSuccess       time.Time
	lastAttempt       time.Time
	lastError         string
	probeSuccesses    uint64
	probeFailures     uint64

	runtimeCachePersistRevision  uint64
	runtimeCachePersistDiskMu    sync.Mutex
	runtimeCachePersistAttempted uint64
	runtimeCachePersistAsyncMu   sync.Mutex
	runtimeCachePersistWake      chan struct{}
	runtimeCachePersistStop      chan struct{}
	runtimeCachePersistDone      chan struct{}
}

// SmartHostsStatus exposes operational counters without disclosing local paths,
// client query names, source URLs, or raw transport errors.
type SmartHostsStatus struct {
	Enabled              bool      `json:"enabled"`
	LastSuccess          time.Time `json:"last_success,omitempty"`
	LastAttempt          time.Time `json:"last_attempt,omitempty"`
	LastError            string    `json:"last_error,omitempty"`
	SourceSHA256         string    `json:"source_sha256,omitempty"`
	SourceDomains        int       `json:"source_domains"`
	SourceIPv4Candidates int       `json:"source_ipv4_candidates"`
	CacheDomains         int       `json:"cache_domains"`
	CacheIPv4            int       `json:"cache_ipv4"`
	ProbeSuccesses       uint64    `json:"probe_successes"`
	ProbeFailures        uint64    `json:"probe_failures"`
	ActiveOperations     int       `json:"active_operations"`
	ActiveProbes         int       `json:"active_probes"`
}

// hasSourceDomainsWithoutCandidates reports whether the published Builder
// catalog still contains domains that have not obtained a warmed endpoint IP.
func (m *smartHostsManager) hasSourceDomainsWithoutCandidates() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.source.domains) == 0 {
		return false
	}
	for _, candidates := range m.source.domains {
		if len(candidates) == 0 {
			return true
		}
	}
	return false
}

func (m *smartHostsManager) status() SmartHostsStatus {
	if m == nil {
		return SmartHostsStatus{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return SmartHostsStatus{
		Enabled:              m.enabled,
		LastSuccess:          m.lastSuccess,
		LastAttempt:          m.lastAttempt,
		LastError:            m.lastError,
		SourceSHA256:         m.source.hash,
		SourceDomains:        len(m.source.domains),
		SourceIPv4Candidates: smartHostsCandidateCount(m.source),
		CacheDomains:         len(m.cache),
		CacheIPv4:            smartHostsCacheAddressCount(m.cache),
		ProbeSuccesses:       m.probeSuccesses,
		ProbeFailures:        m.probeFailures,
		ActiveOperations:     len(m.operations),
		ActiveProbes:         len(m.probeSem),
	}
}

func smartHostsSafeRefreshError(err error) string {
	if err == nil {
		return ""
	}
	message := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.DeadlineExceeded), strings.Contains(message, "timeout"):
		return "source request timed out"
	case strings.Contains(message, "http "):
		return "source returned an unsuccessful HTTP status"
	case strings.Contains(message, "exceeds"):
		return "source exceeds configured size limits"
	case strings.Contains(message, "invalid"), strings.Contains(message, "hostname"), strings.Contains(message, "no valid"):
		return "source validation failed"
	case strings.Contains(message, "read source"):
		return "source response could not be read"
	default:
		return "source request failed"
	}
}

var (
	smartHostsExcludedIPOnce sync.Once
	smartHostsExcludedIPNets []*net.IPNet
)

func newSmartHostsHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func newSmartHostsManager(dataDir string, sourceURLs ...string) *smartHostsManager {
	sourceURL := smartHostsSourceURL
	if len(sourceURLs) > 0 && strings.TrimSpace(sourceURLs[0]) != "" {
		sourceURL = strings.TrimSpace(sourceURLs[0])
	}
	return &smartHostsManager{
		dataDir:         dataDir,
		sourceURL:       sourceURL,
		externalRefresh: false,
		source:          smartHostsSource{domains: map[string][]string{}},
		cache:           map[string][]string{},
		fallbacks:       map[string]smartHostsFallbackEntry{},
		probeStates:     map[smartHostsProbeKey]smartHostsProbeState{},
		operations:      map[string]*smartHostsOperation{},
		negative:        map[string]time.Time{},
		probeSem:        make(chan struct{}, smartHostsMaxProbeWorkers),
		fetchClient:     newSmartHostsHTTPClient(smartHostsFetchTimeout),
		probe:           probeSmartHostsHTTPS,
	}
}

// Legacy URL-poller compatibility. The production Builder owns the source and
// the manager's externalRefresh flag defaults to false.
// setSourceURL changes the legacy managed source and clears old snapshots.
func (m *smartHostsManager) setSourceURL(sourceURL string) error {
	if m == nil {
		return errors.New("smart hosts manager is unavailable")
	}
	sourceURL = strings.TrimSpace(sourceURL)
	if sourceURL == "" {
		sourceURL = smartHostsSourceURL
	}
	if err := validateSmartHostsSourceURL(sourceURL); err != nil {
		return err
	}
	m.mu.RLock()
	currentURL, wasEnabled := m.sourceURL, m.enabled
	m.mu.RUnlock()
	if sourceURL == currentURL {
		return nil
	}
	if wasEnabled {
		m.stop()
	}
	if err := writeAtomicFile(filepath.Join(m.dataDir, smartHostsSourceFile), nil, 0600); err != nil {
		return fmt.Errorf("clear previous Smart Hosts source: %w", err)
	}
	if err := writeAtomicFile(filepath.Join(m.dataDir, smartHostsCacheFile), serializeSmartHostsCache(map[string][]string{}), 0600); err != nil {
		return fmt.Errorf("clear previous Smart Hosts cache: %w", err)
	}
	m.mu.Lock()
	m.sourceURL = sourceURL
	m.source = smartHostsSource{domains: map[string][]string{}}
	m.cache = map[string][]string{}
	m.probeStates = map[smartHostsProbeKey]smartHostsProbeState{}
	m.negative = map[string]time.Time{}
	m.negativeOrder = nil
	m.negativeOrderHead = 0
	m.negativeCleanupAt = time.Time{}
	m.etag = ""
	m.lastSuccess = time.Time{}
	m.lastAttempt = time.Time{}
	m.lastError = ""
	m.mu.Unlock()
	if wasEnabled {
		m.start()
	}
	logLine("INFO", "SMART_HOSTS source URL changed; previous source and verified cache cleared")
	return nil
}

// setEnabled is the lifecycle boundary for all dynamic source and probe work.
// Disabled mode does not read the persisted source/cache files.
func (m *smartHostsManager) setEnabled(enabled bool) {
	if m == nil {
		return
	}
	if enabled {
		m.start()
		return
	}
	m.stop()
}

func (m *smartHostsManager) start() {
	m.mu.Lock()
	if m.enabled {
		m.mu.Unlock()
		return
	}

	source := smartHostsSource{domains: map[string][]string{}}
	sourcePath := filepath.Join(m.dataDir, smartHostsSourceFile)
	if data, err := readRegularPluginFileNoFollow(sourcePath, smartHostsMaxSourceBytes); err == nil {
		if parsed, parseErr := parseSmartHostsSource(data); parseErr == nil {
			source = parsed
		} else {
			logLine("WARN", "SMART_HOSTS saved source rejected: %s", smartHostsSafeRefreshError(parseErr))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		logLine("WARN", "SMART_HOSTS saved source unavailable: read failed")
	}

	cache := map[string][]string{}
	fallbacks := map[string]smartHostsFallbackEntry{}
	runtimeCachePath := filepath.Join(m.dataDir, smartHostsRuntimeCacheFile)
	typedCachePresent := false
	if data, err := readRegularPluginFileNoFollow(runtimeCachePath, smartHostsMaxCacheBytes); err == nil {
		typedCachePresent = true
		if parsedBase, parsedFallbacks, parseErr := parseSmartHostsRuntimeCache(data, source); parseErr == nil {
			cache, fallbacks = parsedBase, parsedFallbacks
		} else {
			logLine("WARN", "SMART_HOSTS typed runtime cache rejected: validation failed")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		// One-time migration: the legacy text format can represent base
		// candidates only. It never contains evidence for smartdns_fallback.
		cachePath := filepath.Join(m.dataDir, smartHostsCacheFile)
		if data, readErr := readRegularPluginFileNoFollow(cachePath, smartHostsMaxCacheBytes); readErr == nil {
			if parsed, parseErr := parseSmartHostsCache(data, source); parseErr == nil {
				cache = parsed
			} else {
				logLine("WARN", "SMART_HOSTS legacy cache rejected: validation failed")
			}
		} else if !errors.Is(readErr, os.ErrNotExist) {
			logLine("WARN", "SMART_HOSTS legacy cache unavailable: read failed")
		}
	} else {
		typedCachePresent = true
		logLine("WARN", "SMART_HOSTS typed runtime cache unavailable: read failed; cache rejected")
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.generation++
	m.sourceGeneration++
	m.ctx, m.cancel = ctx, cancel
	m.source, m.cache, m.fallbacks = source, cache, fallbacks
	// Persisted base entries have no trustworthy in-memory probe state after
	// restart. They are revalidated before they can become a client answer.
	m.probeStates = map[smartHostsProbeKey]smartHostsProbeState{}
	m.operations = map[string]*smartHostsOperation{}
	m.negative = map[string]time.Time{}
	m.negativeOrder = nil
	m.negativeOrderHead = 0
	m.negativeCleanupAt = time.Time{}
	m.etag = ""
	m.enabled = true
	generation := m.generation
	refreshExternal := m.externalRefresh
	if !typedCachePresent {
		if err := m.persistRuntimeCacheLocked(cache, m.probeStates, fallbacks); err != nil {
			logLine("WARN", "SMART_HOSTS legacy runtime cache migration could not be persisted")
		}
	}
	m.mu.Unlock()

	logLine("INFO", "SMART_HOSTS enabled source_domains=%d source_ipv4=%d cached_domains=%d cached_ipv4=%d sha256=%s",
		len(source.domains), smartHostsCandidateCount(source), len(cache), smartHostsCacheAddressCount(cache), smartHostsShortHash(source.hash))
	if refreshExternal {
		go m.refreshLoop(ctx, generation)
	}
	go m.cacheRefreshLoop(ctx, generation)
}

// setExternalRefresh explicitly opts into or out of the legacy URL poller.
// Production leaves it disabled: Smart Hosts Builder owns source refreshes.
// The legacy mode exists only for compatibility and focused tests.
func (m *smartHostsManager) setExternalRefresh(enabled bool) {
	if m == nil {
		return
	}
	m.mu.RLock()
	current, wasEnabled := m.externalRefresh, m.enabled
	m.mu.RUnlock()
	if current == enabled {
		return
	}
	if wasEnabled {
		m.stop()
	}
	m.mu.Lock()
	m.externalRefresh = enabled
	m.mu.Unlock()
	if wasEnabled {
		m.start()
	}
}

func (m *smartHostsManager) stop() {
	m.mu.Lock()
	if !m.enabled {
		m.mu.Unlock()
		return
	}
	m.enabled = false
	m.generation++
	cancel := m.cancel
	m.cancel = nil
	operations := make([]*smartHostsOperation, 0, len(m.operations))
	for _, operation := range m.operations {
		operations = append(operations, operation)
	}
	m.operations = map[string]*smartHostsOperation{}
	m.probeStates = map[smartHostsProbeKey]smartHostsProbeState{}
	m.negative = map[string]time.Time{}
	m.negativeOrder = nil
	m.negativeOrderHead = 0
	m.negativeCleanupAt = time.Time{}
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, operation := range operations {
		operation.cancel()
	}
	m.flushRuntimeCachePersistence()
	if m.fetchClient != nil {
		m.fetchClient.CloseIdleConnections()
	}
	logLine("INFO", "SMART_HOSTS disabled; active source fetches and candidate probes cancelled")
}

// cacheRefreshLoop periodically revalidates the IPs already present in the
// Builder-produced source. It never contacts GitHub, performs DNS discovery, or
// changes smart-hosts-source.txt; only the active verified cache is refreshed.
func (m *smartHostsManager) cacheRefreshLoop(ctx context.Context, generation uint64) {
	for {
		timer := time.NewTimer(smartHostsCacheRefreshInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			cycleCtx, cancel := context.WithTimeout(ctx, smartHostsCacheRefreshTimeout)
			m.refreshVerifiedCache(cycleCtx, generation)
			cancel()
		}
	}
}

type smartHostsCacheRefreshPair struct {
	host string
	ip   string
}

// refreshVerifiedCache rechecks only the domain/IP pairs already recorded in
// source and atomically replaces the Runtime cache with the successful results.
// The source snapshot remains untouched so failed candidates can be retried by
// later periodic sweeps or by the normal on-demand Runtime path.
func (m *smartHostsManager) refreshVerifiedCache(ctx context.Context, generation uint64) {
	if m == nil || ctx == nil || ctx.Err() != nil {
		return
	}

	m.mu.Lock()
	if !m.enabled || m.generation != generation {
		m.mu.Unlock()
		return
	}
	sourceGeneration := m.sourceGeneration
	cycleStarted := time.Now().UTC()
	// Refresh only pairs already admitted to Runtime cache by client lookups.
	// Never promote the Builder's full source catalog into the lazy cache.
	pairs := make([]smartHostsCacheRefreshPair, 0, smartHostsCacheAddressCount(m.cache))
	for host, addresses := range m.cache {
		for _, ip := range addresses {
			if smartHostsContains(m.source.domains[host], ip) {
				pairs = append(pairs, smartHostsCacheRefreshPair{host: host, ip: ip})
			}
		}
	}
	m.mu.Unlock()

	if len(pairs) == 0 {
		logLine("INFO", "SMART_HOSTS periodic cache refresh skipped: Runtime cache has no client-requested pairs")
		return
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].host == pairs[j].host {
			return pairs[i].ip < pairs[j].ip
		}
		return pairs[i].host < pairs[j].host
	})

	jobs := make(chan smartHostsCacheRefreshPair)
	var workers sync.WaitGroup
	var resultsMu sync.Mutex
	results := make(map[smartHostsProbeKey]bool, len(pairs))
	workerCount := smartHostsMaxProbeWorkers
	if workerCount > len(pairs) {
		workerCount = len(pairs)
	}
	for i := 0; i < workerCount; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for pair := range jobs {
				select {
				case m.probeSem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				probeCtx, cancel := context.WithTimeout(ctx, smartHostsProbeTimeout)
				err := m.probe(probeCtx, pair.ip, pair.host)
				cancel()
				<-m.probeSem
				if ctx.Err() != nil {
					return
				}
				resultsMu.Lock()
				results[smartHostsProbeKey(pair)] = err == nil
				resultsMu.Unlock()
			}
		}()
	}

sendJobs:
	for _, pair := range pairs {
		select {
		case jobs <- pair:
		case <-ctx.Done():
			break sendJobs
		}
	}
	close(jobs)
	workers.Wait()
	if ctx.Err() != nil {
		logLine("WARN", "SMART_HOSTS periodic cache refresh cancelled; previous cache retained")
		return
	}
	if len(results) != len(pairs) {
		logLine("WARN", "SMART_HOSTS periodic cache refresh incomplete; previous cache retained")
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled || m.generation != generation || m.sourceGeneration != sourceGeneration || ctx.Err() != nil {
		logLine("INFO", "SMART_HOSTS periodic cache refresh discarded because source or Runtime generation changed")
		return
	}

	now := time.Now().UTC()
	nextStates := make(map[smartHostsProbeKey]smartHostsProbeState, len(m.probeStates)+len(pairs))
	for key, state := range m.probeStates {
		nextStates[key] = state
	}
	nextCache := make(map[string][]string)
	var successCount, failureCount int
	for _, pair := range pairs {
		key := smartHostsProbeKey(pair)
		state := nextStates[key]
		verified := results[key]
		// Preserve a fresher result from a concurrent on-demand operation that
		// completed after this sweep began.
		if state.lastChecked.After(cycleStarted) {
			verified = state.verified
		} else {
			state.lastChecked = now
			if verified {
				state.nextProbeAt = now.Add(smartHostsSuccessRecheckInterval)
				state.consecutiveFailures = 0
				state.verified = true
				successCount++
			} else {
				state.consecutiveFailures++
				state.nextProbeAt = now.Add(activeDoHRetryDelay(state.consecutiveFailures))
				state.verified = false
				failureCount++
			}
			nextStates[key] = state
		}
		if verified {
			nextCache[pair.host] = smartHostsAppendUnique(nextCache[pair.host], pair.ip)
		}
	}

	// A client may populate another pair after this sweep snapshots the cache.
	// Keep those newer successful entries rather than dropping them at publish.
	checked := make(map[smartHostsProbeKey]struct{}, len(pairs))
	for _, pair := range pairs {
		checked[smartHostsProbeKey(pair)] = struct{}{}
	}
	for host, addresses := range m.cache {
		for _, ip := range addresses {
			key := smartHostsProbeKey{host: host, ip: ip}
			if _, wasChecked := checked[key]; wasChecked {
				continue
			}
			state, exists := nextStates[key]
			if exists && state.verified && smartHostsContains(m.source.domains[host], ip) {
				nextCache[host] = smartHostsAppendUnique(nextCache[host], ip)
			}
		}
	}

	// A completely unsuccessful sweep can indicate a temporary network outage.
	// Keep both the previous cache and probe timestamps so it remains usable and
	// eligible for retry instead of turning one outage into an empty cache.
	if len(nextCache) == 0 {
		logLine("WARN", "SMART_HOSTS periodic cache refresh found no reachable candidates; previous cache retained")
		return
	}
	for host := range nextCache {
		sort.Strings(nextCache[host])
	}
	nextFallbacks := make(map[string]smartHostsFallbackEntry, len(m.fallbacks))
	for host, fallback := range m.fallbacks {
		if len(nextCache[host]) == 0 {
			nextFallbacks[host] = fallback
		}
	}
	if err := m.persistRuntimeCacheLocked(nextCache, nextStates, nextFallbacks); err != nil {
		m.lastError = "could not persist periodically verified cache"
		logLine("WARN", "SMART_HOSTS periodic typed cache refresh could not be persisted; previous cache retained")
		return
	}
	m.cache = nextCache
	m.probeStates = nextStates
	m.fallbacks = nextFallbacks
	m.probeSuccesses += uint64(successCount)
	m.probeFailures += uint64(failureCount)
	m.lastError = ""
	logLine("INFO", "SMART_HOSTS periodic cache refresh completed candidates=%d verified=%d failed=%d cached_domains=%d cached_ipv4=%d; source snapshot unchanged",
		len(pairs), successCount, failureCount, len(nextCache), smartHostsCacheAddressCount(nextCache))
}

// refreshLoop belongs to the opt-in legacy URL-poller mode; Builder does not call it.
func (m *smartHostsManager) refreshLoop(ctx context.Context, generation uint64) {
	m.refresh(ctx, generation)
	for {
		timer := time.NewTimer(time.Until(nextSmartHostsRefresh(time.Now())))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			m.refresh(ctx, generation)
		}
	}
}

// nextSmartHostsRefresh returns the next 00:00/03:00/... boundary in fixed UTC+3.
func nextSmartHostsRefresh(now time.Time) time.Time {
	location := time.FixedZone("UTC+03:00", 3*60*60)
	local := now.In(location)
	nextHour := (local.Hour()/3 + 1) * 3
	day := local
	if nextHour >= 24 {
		day = local.AddDate(0, 0, 1)
		nextHour = 0
	}
	return time.Date(day.Year(), day.Month(), day.Day(), nextHour, 0, 0, 0, location)
}

// refresh performs one legacy URL-based source fetch. It is not the Builder path.
func (m *smartHostsManager) refresh(ctx context.Context, generation uint64) {
	m.mu.Lock()
	if !m.enabled || m.generation != generation {
		m.mu.Unlock()
		return
	}
	m.lastAttempt = time.Now().UTC()
	etag := m.etag
	sourceURL := m.sourceURL
	m.mu.Unlock()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, sourceURL, nil)
	if err != nil {
		m.recordRefreshFailure(generation, err)
		return
	}
	request.Header.Set("User-Agent", activeDoHUserAgent)
	if etag != "" {
		request.Header.Set("If-None-Match", etag)
	}
	response, err := m.fetchClient.Do(request)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			m.recordRefreshFailure(generation, err)
		}
		return
	}
	defer response.Body.Close()

	if response.StatusCode == http.StatusNotModified {
		m.mu.Lock()
		if m.enabled && m.generation == generation {
			m.lastAttempt = time.Now().UTC()
			m.lastSuccess = m.lastAttempt
			m.lastError = ""
			if value := response.Header.Get("ETag"); value != "" {
				m.etag = value
			}
		}
		m.mu.Unlock()
		logLine("INFO", "SMART_HOSTS source unchanged (HTTP 304)")
		return
	}
	if response.StatusCode != http.StatusOK {
		m.recordRefreshFailure(generation, fmt.Errorf("source returned HTTP %d", response.StatusCode))
		return
	}

	data, err := io.ReadAll(io.LimitReader(response.Body, smartHostsMaxSourceBytes+1))
	if err != nil {
		m.recordRefreshFailure(generation, fmt.Errorf("read source: %w", err))
		return
	}
	if len(data) > smartHostsMaxSourceBytes {
		m.recordRefreshFailure(generation, fmt.Errorf("source exceeds %d bytes", smartHostsMaxSourceBytes))
		return
	}
	parsed, err := parseSmartHostsSource(data)
	if err != nil {
		m.recordRefreshFailure(generation, err)
		return
	}
	m.publishSource(ctx, generation, parsed, data, response.Header.Get("ETag"))
}

func (m *smartHostsManager) recordRefreshFailure(generation uint64, err error) {
	safeError := smartHostsSafeRefreshError(err)
	m.mu.Lock()
	if m.enabled && m.generation == generation {
		m.lastError = safeError
	}
	m.mu.Unlock()
	logLine("WARN", "SMART_HOSTS source refresh failed: %s", safeError)
}

// publishSource publishes content fetched by the opt-in legacy URL poller.
func (m *smartHostsManager) publishSource(ctx context.Context, generation uint64, parsed smartHostsSource, raw []byte, etag string) {
	m.mu.Lock()
	if !m.enabled || m.generation != generation || ctx.Err() != nil {
		m.mu.Unlock()
		return
	}
	now := time.Now().UTC()
	m.lastAttempt = now
	if m.source.hash != "" && m.source.hash == parsed.hash {
		m.lastSuccess = now
		m.lastError = ""
		if etag != "" {
			m.etag = etag
		}
		m.mu.Unlock()
		logLine("INFO", "SMART_HOSTS source unchanged domains=%d sha256=%s", len(parsed.domains), smartHostsShortHash(parsed.hash))
		return
	}

	sourcePath := filepath.Join(m.dataDir, smartHostsSourceFile)
	cachePath := filepath.Join(m.dataDir, smartHostsCacheFile)
	previousSource, sourceErr := readRegularPluginFileNoFollow(sourcePath, smartHostsMaxSourceBytes)
	sourceExists := sourceErr == nil
	if sourceErr != nil && !errors.Is(sourceErr, os.ErrNotExist) {
		m.lastError = "previous source snapshot unavailable"
		message := m.lastError
		m.mu.Unlock()
		logLine("WARN", "SMART_HOSTS source replacement skipped: %s", message)
		return
	}
	if err := writeAtomicFile(sourcePath, raw, 0600); err != nil {
		m.lastError = "could not persist source snapshot"
		m.mu.Unlock()
		logLine("WARN", "SMART_HOSTS source replacement failed: could not persist snapshot")
		return
	}
	if err := writeAtomicFile(cachePath, serializeSmartHostsCache(map[string][]string{}), 0600); err != nil {
		if sourceExists {
			_ = writeAtomicFile(sourcePath, previousSource, 0600)
		} else {
			_ = os.Remove(sourcePath)
		}
		m.lastError = "could not clear verified cache; source update rolled back"
		m.mu.Unlock()
		logLine("WARN", "SMART_HOSTS source update rolled back: verified cache could not be cleared")
		return
	}

	operations := make([]*smartHostsOperation, 0, len(m.operations))
	for _, operation := range m.operations {
		operations = append(operations, operation)
	}
	m.operations = map[string]*smartHostsOperation{}
	m.source = parsed
	m.cache = map[string][]string{}
	m.probeStates = map[smartHostsProbeKey]smartHostsProbeState{}
	m.sourceGeneration++
	m.negative = map[string]time.Time{}
	m.negativeOrder = nil
	m.negativeOrderHead = 0
	m.negativeCleanupAt = time.Time{}
	m.etag = etag
	m.lastSuccess = now
	m.lastError = ""
	m.mu.Unlock()

	for _, operation := range operations {
		operation.cancel()
	}
	logLine("INFO", "SMART_HOSTS source updated domains=%d ipv4_candidates=%d sha256=%s; verified cache cleared",
		len(parsed.domains), smartHostsCandidateCount(parsed), smartHostsShortHash(parsed.hash))
}

// clearLegacyBuilderCache removes the eager full-catalog cache written by
// the pre-lazy Builder. The verified source database is retained; requested
// domains refill Runtime cache only through subsequent client lookups.
func (m *smartHostsManager) clearLegacyBuilderCache() error {
	if m == nil {
		return errors.New("smart hosts manager is unavailable")
	}
	emptyCache := map[string][]string{}
	serialized := serializeSmartHostsCache(emptyCache)

	m.mu.Lock()
	cachePath := filepath.Join(m.dataDir, smartHostsCacheFile)
	if err := writeAtomicFile(cachePath, serialized, 0600); err != nil {
		m.mu.Unlock()
		return errors.New("could not clear legacy eager Runtime cache")
	}
	if err := m.persistRuntimeCacheLocked(emptyCache,
		map[smartHostsProbeKey]smartHostsProbeState{}, m.fallbacks); err != nil {
		m.mu.Unlock()
		return errors.New("could not clear typed base Runtime cache")
	}
	operations := make([]*smartHostsOperation, 0, len(m.operations))
	for _, operation := range m.operations {
		operations = append(operations, operation)
	}
	m.operations = map[string]*smartHostsOperation{}
	m.cache = emptyCache
	m.probeStates = map[smartHostsProbeKey]smartHostsProbeState{}
	m.sourceGeneration++
	m.negative = map[string]time.Time{}
	m.negativeOrder = nil
	m.negativeOrderHead = 0
	m.negativeCleanupAt = time.Time{}
	m.mu.Unlock()

	for _, operation := range operations {
		operation.cancel()
	}
	logLine("INFO", "SMART_HOSTS legacy Builder cache cleared; verified source retained and Runtime cache will refill on client requests")
	return nil
}

// publishVerifiedSource atomically installs a Builder-produced domain catalog.
//
// Every imported domain must be present in parsed.domains and verified. The
// candidate slice may be empty when none of the warmed DoH endpoints passed
// prewarm; serialization represents that membership-only entry as 0.0.0.0.
// The sentinel is parsed as an empty candidate set and is never admitted to
// Runtime cache or returned as a client address.
func (m *smartHostsManager) publishVerifiedSource(ctx context.Context, parsed smartHostsSource, raw []byte, verified map[string][]string) error {
	if m == nil {
		return errors.New("smart hosts manager is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if len(raw) == 0 || len(raw) > smartHostsMaxSourceBytes || len(parsed.domains) == 0 {
		return errors.New("verified Smart Hosts source is empty or exceeds the configured limit")
	}
	if len(verified) == 0 || len(verified) > smartHostsMaxDomains || len(verified) != len(parsed.domains) {
		return errors.New("builder catalog does not match the published Smart Hosts source")
	}

	verifiedPairs := 0
	for host, addresses := range verified {
		normalized := normalizeDomain(host)
		if !validDNSHostname(normalized) || len(addresses) > smartHostsMaxIPsPerDomain {
			return fmt.Errorf("invalid Builder catalog entry for %q", host)
		}
		sourceAddresses, exists := parsed.domains[normalized]
		if !exists {
			return fmt.Errorf("builder catalog hostname %s is absent from source", normalized)
		}
		seen := make(map[string]struct{}, len(addresses))
		for _, rawIP := range addresses {
			ip := net.ParseIP(rawIP)
			if ip == nil || ip.To4() == nil || !isPublicSmartHostsIPv4(ip.To4().String()) {
				return fmt.Errorf("verified candidate has invalid public IPv4 for %s", normalized)
			}
			address := ip.To4().String()
			if !smartHostsContains(sourceAddresses, address) {
				return fmt.Errorf("verified candidate %s for %s is absent from source", address, normalized)
			}
			if _, duplicate := seen[address]; duplicate {
				return fmt.Errorf("verified candidate has duplicate address for %s", normalized)
			}
			seen[address] = struct{}{}
			verifiedPairs++
		}
	}

	// Builder discovery is not a client lookup. Always publish an empty Runtime
	// cache alongside the new source, even though the source pairs were verified.
	emptyCache := map[string][]string{}
	serializedCache := serializeSmartHostsCache(emptyCache)
	if len(serializedCache) > smartHostsMaxCacheBytes {
		return errors.New("empty Smart Hosts cache exceeds the configured size limit")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}

	m.mu.Lock()
	if !m.enabled {
		m.mu.Unlock()
		return errors.New("smart hosts is disabled")
	}
	sourcePath := filepath.Join(m.dataDir, smartHostsSourceFile)
	cachePath := filepath.Join(m.dataDir, smartHostsCacheFile)
	previousSource, sourceErr := readRegularPluginFileNoFollow(sourcePath, smartHostsMaxSourceBytes)
	sourceExists := sourceErr == nil
	if sourceErr != nil && !errors.Is(sourceErr, os.ErrNotExist) {
		m.mu.Unlock()
		return errors.New("previous Smart Hosts source snapshot is unavailable")
	}
	previousCache, cacheErr := readRegularPluginFileNoFollow(cachePath, smartHostsMaxCacheBytes)
	cacheExists := cacheErr == nil
	if cacheErr != nil && !errors.Is(cacheErr, os.ErrNotExist) {
		m.mu.Unlock()
		return errors.New("previous Smart Hosts cache snapshot is unavailable")
	}
	if err := writeAtomicFile(sourcePath, raw, 0600); err != nil {
		m.mu.Unlock()
		return errors.New("could not persist generated Smart Hosts source")
	}
	if err := writeAtomicFile(cachePath, serializedCache, 0600); err != nil {
		if sourceExists {
			_ = writeAtomicFile(sourcePath, previousSource, 0600)
		} else {
			_ = os.Remove(sourcePath)
		}
		if cacheExists {
			_ = writeAtomicFile(cachePath, previousCache, 0600)
		} else {
			_ = os.Remove(cachePath)
		}
		m.mu.Unlock()
		return errors.New("could not reset Runtime cache; source update rolled back")
	}
	if err := m.persistRuntimeCacheLocked(emptyCache,
		map[smartHostsProbeKey]smartHostsProbeState{}, m.fallbacks); err != nil {
		if sourceExists {
			_ = writeAtomicFile(sourcePath, previousSource, 0600)
		} else {
			_ = os.Remove(sourcePath)
		}
		if cacheExists {
			_ = writeAtomicFile(cachePath, previousCache, 0600)
		} else {
			_ = os.Remove(cachePath)
		}
		m.mu.Unlock()
		return errors.New("could not reset typed Runtime cache; source update rolled back")
	}

	operations := make([]*smartHostsOperation, 0, len(m.operations))
	for _, operation := range m.operations {
		operations = append(operations, operation)
	}
	m.operations = map[string]*smartHostsOperation{}
	m.source = parsed
	m.cache = emptyCache
	m.probeStates = map[smartHostsProbeKey]smartHostsProbeState{}
	m.sourceGeneration++
	m.negative = map[string]time.Time{}
	m.negativeOrder = nil
	m.negativeOrderHead = 0
	m.negativeCleanupAt = time.Time{}
	m.etag = ""
	now := time.Now().UTC()
	m.lastSuccess, m.lastAttempt = now, now
	m.lastError = ""
	m.mu.Unlock()

	for _, operation := range operations {
		operation.cancel()
	}
	logLine("INFO", "SMART_HOSTS verified source published domains=%d verified_pairs=%d runtime_cache=empty sha256=%s",
		len(parsed.domains), verifiedPairs, smartHostsShortHash(parsed.hash))
	return nil
}

func (m *smartHostsManager) rememberNegativeLocked(host string, now time.Time) {
	if m.negative == nil {
		m.negative = make(map[string]time.Time)
	}
	if !m.negativeCleanupAt.After(now) {
		for name, expiresAt := range m.negative {
			if !expiresAt.After(now) {
				delete(m.negative, name)
			}
		}
		m.negativeCleanupAt = now.Add(smartHostsNegativeCleanupInterval)
		m.compactNegativeOrderLocked()
	}
	if _, exists := m.negative[host]; !exists {
		for len(m.negative) >= smartHostsMaxNegativeEntries {
			if m.negativeOrderHead >= len(m.negativeOrder) {
				// Defensive recovery if the FIFO index was lost or compacted.
				for name := range m.negative {
					delete(m.negative, name)
					break
				}
				break
			}
			oldest := m.negativeOrder[m.negativeOrderHead]
			m.negativeOrderHead++
			delete(m.negative, oldest)
		}
		m.negativeOrder = append(m.negativeOrder, host)
	}
	m.negative[host] = now.Add(smartHostsNegativeTTL)
	m.compactNegativeOrderLocked()
}

func (m *smartHostsManager) compactNegativeOrderLocked() {
	if m.negativeOrderHead == len(m.negativeOrder) {
		m.negativeOrder = nil
		m.negativeOrderHead = 0
		return
	}
	if m.negativeOrderHead < 1024 && len(m.negativeOrder) <= 2*smartHostsMaxNegativeEntries+1024 {
		return
	}
	compacted := make([]string, 0, len(m.negative))
	for i := m.negativeOrderHead; i < len(m.negativeOrder); i++ {
		name := m.negativeOrder[i]
		if _, exists := m.negative[name]; exists {
			compacted = append(compacted, name)
		}
	}
	m.negativeOrder = compacted
	m.negativeOrderHead = 0
}

func (m *smartHostsManager) resolveA(rawHost string) ([]string, smartHostsLease, bool) {
	return m.resolveAWithWait(rawHost, true)
}

// resolveAWithWait starts all due base checks but may skip the 750 ms client
// wait when a currently matching per-domain SmartDNS fallback is already cached.
func (m *smartHostsManager) resolveAWithWait(rawHost string, waitForBase bool) ([]string, smartHostsLease, bool) {
	if m == nil {
		return nil, smartHostsLease{}, false
	}
	host := normalizeDomain(rawHost)
	if !validDNSHostname(host) {
		return nil, smartHostsLease{}, false
	}

	m.mu.Lock()
	if !m.enabled || m.ctx == nil {
		m.mu.Unlock()
		return nil, smartHostsLease{}, false
	}
	lease := smartHostsLease{generation: m.generation, sourceGeneration: m.sourceGeneration}
	now := time.Now().UTC()
	if until, exists := m.negative[host]; exists {
		if until.After(now) {
			m.mu.Unlock()
			return nil, lease, false
		}
		delete(m.negative, host)
	}
	candidates, exists := m.source.domains[host]
	if !exists || len(candidates) == 0 {
		m.rememberNegativeLocked(host, now)
		m.mu.Unlock()
		return nil, lease, false
	}
	if m.probeStates == nil {
		m.probeStates = map[smartHostsProbeKey]smartHostsProbeState{}
	}

	// A cached IP is usable only while its own verification is fresh. Missing
	// state (for example after restart) means the persisted IP must be rechecked.
	ready := make([]string, 0, len(m.cache[host]))
	due := make([]string, 0, len(candidates))
	cached := m.cache[host]
	for _, ip := range candidates {
		state, hasState := m.probeStates[smartHostsProbeKey{host: host, ip: ip}]
		if hasState && now.Before(state.nextProbeAt) {
			if state.verified && smartHostsContains(cached, ip) {
				ready = append(ready, ip)
			}
			continue
		}
		due = append(due, ip)
	}

	operation := m.operations[host]
	if operation == nil && len(due) > 0 {
		if len(m.operations) >= smartHostsMaxInFlight {
			m.mu.Unlock()
			if len(ready) > 0 && m.leaseCurrent(lease) {
				return ready, lease, true
			}
			return nil, lease, false
		}
		operationCtx, cancel := context.WithCancel(m.ctx)
		operation = &smartHostsOperation{
			ctx: operationCtx, done: make(chan struct{}), updates: make(chan struct{}, 1), cancel: cancel,
		}
		m.operations[host] = operation
		go m.runOperation(operationCtx, host, append([]string(nil), due...), lease, operation)
	}

	// Healthy cached addresses are returned without waiting for retries of other
	// candidates. Those retries still run in the background for this domain.
	if len(ready) > 0 {
		m.mu.Unlock()
		if m.leaseCurrent(lease) {
			return ready, lease, true
		}
		return nil, lease, false
	}
	if operation == nil {
		// All candidates are either in their individual cooldown or there are
		// no fresh verified addresses. Do not probe again until a retry is due.
		m.mu.Unlock()
		return nil, lease, false
	}

	if !waitForBase {
		m.mu.Unlock()
		return nil, lease, false
	}
	waitCtx := m.ctx
	m.mu.Unlock()

	timer := time.NewTimer(smartHostsWaitBudget)
	defer timer.Stop()
	for {
		if addresses, finished := operation.snapshot(); len(addresses) > 0 {
			if m.leaseCurrent(lease) {
				return addresses, lease, true
			}
			return nil, lease, false
		} else if finished {
			return nil, lease, false
		}

		select {
		case <-operation.updates:
		case <-operation.done:
		case <-operation.ctx.Done():
			if addresses, _ := operation.snapshot(); len(addresses) > 0 && m.leaseCurrent(lease) {
				return addresses, lease, true
			}
			return nil, lease, false
		case <-timer.C:
			if addresses, _ := operation.snapshot(); len(addresses) > 0 && m.leaseCurrent(lease) {
				return addresses, lease, true
			}
			return nil, lease, false
		case <-waitCtx.Done():
			return nil, lease, false
		}
	}
}

func (op *smartHostsOperation) snapshot() ([]string, bool) {
	op.mu.Lock()
	defer op.mu.Unlock()
	return append([]string(nil), op.successes...), op.finished
}

func (m *smartHostsManager) runOperation(ctx context.Context, host string, candidates []string, lease smartHostsLease, operation *smartHostsOperation) {
	var workers sync.WaitGroup
	for _, candidate := range candidates {
		ip := candidate
		workers.Add(1)
		go func() {
			defer workers.Done()
			select {
			case m.probeSem <- struct{}{}:
				defer func() { <-m.probeSem }()
			case <-ctx.Done():
				return
			}

			probeCtx, cancel := context.WithTimeout(ctx, smartHostsProbeTimeout)
			err := m.probe(probeCtx, ip, host)
			cancel()
			if err != nil {
				if ctx.Err() == nil {
					m.recordProbeFailure(host, ip, lease, operation)
				}
				return
			}
			if !m.persistVerifiedAddress(host, ip, lease, operation) {
				return
			}
			operation.mu.Lock()
			operation.successes = smartHostsAppendUnique(operation.successes, ip)
			operation.mu.Unlock()
			select {
			case operation.updates <- struct{}{}:
			default:
			}
		}()
	}
	workers.Wait()

	m.mu.Lock()
	if m.operations[host] == operation {
		delete(m.operations, host)
	}
	m.mu.Unlock()

	operation.mu.Lock()
	operation.finished = true
	close(operation.done)
	operation.mu.Unlock()
	operation.cancel()
}

func (m *smartHostsManager) persistVerifiedAddress(host, ip string, lease smartHostsLease, operation *smartHostsOperation) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled || m.generation != lease.generation || m.sourceGeneration != lease.sourceGeneration ||
		m.operations[host] != operation {
		return false
	}
	candidates, exists := m.source.domains[host]
	if !exists || !smartHostsContains(candidates, ip) || !isPublicSmartHostsIPv4(ip) {
		return false
	}

	now := time.Now().UTC()
	key := smartHostsProbeKey{host: host, ip: ip}
	state := m.probeStates[key]
	state.lastChecked = now
	state.nextProbeAt = now.Add(smartHostsSuccessRecheckInterval)
	state.consecutiveFailures = 0
	state.verified = true
	m.probeSuccesses++
	nextStates := make(map[smartHostsProbeKey]smartHostsProbeState, len(m.probeStates)+1)
	for existingKey, existingState := range m.probeStates {
		nextStates[existingKey] = existingState
	}
	nextStates[key] = state
	nextFallbacks := make(map[string]smartHostsFallbackEntry, len(m.fallbacks))
	for fallbackHost, fallback := range m.fallbacks {
		if fallbackHost != host {
			nextFallbacks[fallbackHost] = fallback
		}
	}

	current := m.cache[host]
	if smartHostsContains(current, ip) {
		if err := m.persistRuntimeCacheLocked(m.cache, nextStates, nextFallbacks); err != nil {
			m.lastError = "could not persist verified cache"
			logLine("WARN", "SMART_HOSTS typed verified cache update failed")
		}
		m.probeStates = nextStates
		m.fallbacks = nextFallbacks
		return true
	}
	if len(m.cache) >= smartHostsMaxCacheDomains && len(current) == 0 {
		// Do not mark an uncacheable address fresh: a later request must be able
		// to retry after capacity becomes available.
		logLine("WARN", "SMART_HOSTS verified cache reached its %d-domain limit", smartHostsMaxCacheDomains)
		return true
	}

	next := make(map[string][]string, len(m.cache)+1)
	for name, addresses := range m.cache {
		next[name] = append([]string(nil), addresses...)
	}
	next[host] = smartHostsAppendUnique(next[host], ip)
	sort.Strings(next[host])
	if err := m.persistRuntimeCacheLocked(next, nextStates, nextFallbacks); err != nil {
		m.lastError = "could not persist verified cache"
		logLine("WARN", "SMART_HOSTS typed verified cache write failed; keeping the verified address in memory only")
	}
	m.cache = next
	m.probeStates = nextStates
	m.fallbacks = nextFallbacks
	return true
}

// recordProbeFailure keeps a failed candidate in source but removes any previously
// verified copy from the active cache. Retry timing is independent for each IP.
func (m *smartHostsManager) recordProbeFailure(host, ip string, lease smartHostsLease, operation *smartHostsOperation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled || m.generation != lease.generation || m.sourceGeneration != lease.sourceGeneration ||
		m.operations[host] != operation {
		return
	}
	candidates, exists := m.source.domains[host]
	if !exists || !smartHostsContains(candidates, ip) {
		return
	}
	if m.probeStates == nil {
		m.probeStates = map[smartHostsProbeKey]smartHostsProbeState{}
	}
	now := time.Now().UTC()
	key := smartHostsProbeKey{host: host, ip: ip}
	state := m.probeStates[key]
	state.lastChecked = now
	state.consecutiveFailures++
	state.nextProbeAt = now.Add(activeDoHRetryDelay(state.consecutiveFailures))
	state.verified = false
	m.probeStates[key] = state
	m.probeFailures++

	current := m.cache[host]
	if smartHostsContains(current, ip) {
		next := make(map[string][]string, len(m.cache))
		for name, addresses := range m.cache {
			next[name] = append([]string(nil), addresses...)
		}
		retained := make([]string, 0, len(current)-1)
		for _, address := range current {
			if address != ip {
				retained = append(retained, address)
			}
		}
		if len(retained) == 0 {
			delete(next, host)
		} else {
			next[host] = retained
		}
		if err := m.persistRuntimeCacheLocked(next, m.probeStates, m.fallbacks); err != nil {
			m.lastError = "could not persist verified cache after failed probe"
			logLine("WARN", "SMART_HOSTS typed failed-address cache update could not be persisted")
		}
		m.cache = next
	}
	logLine("WARN", "SMART_HOSTS candidate probe failed; retry scheduled failures=%d delay=%s",
		state.consecutiveFailures, time.Until(state.nextProbeAt).Round(time.Second))
}

func (m *smartHostsManager) leaseCurrent(lease smartHostsLease) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.enabled && m.generation == lease.generation && m.sourceGeneration == lease.sourceGeneration
}

// withActiveResponse holds a read lease until the DNS response is built. A
// disable/source transition therefore cannot race publication of a late result.
func (m *smartHostsManager) withActiveResponse(lease smartHostsLease, build func() []byte) ([]byte, bool) {
	if m == nil || build == nil {
		return nil, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.enabled || m.generation != lease.generation || m.sourceGeneration != lease.sourceGeneration {
		return nil, false
	}
	return build(), true
}

func (m *smartHostsManager) aaaaResponse(query []byte, host string, localHosts map[string]LocalHost) ([]byte, bool) {
	if m == nil {
		return nil, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.enabled {
		return nil, false
	}
	if _, exists := localHosts[host]; exists {
		response, matched := localHostsResponse(query, host, 28, map[string]LocalHost{host: {}})
		return response, matched
	}
	if _, exists := m.source.domains[host]; exists {
		return emptyNoErrorDNSResponse(query), true
	}
	if _, exists := m.cache[host]; exists {
		return emptyNoErrorDNSResponse(query), true
	}
	return nil, false
}

func parseSmartHostsSource(data []byte) (smartHostsSource, error) {
	if len(data) == 0 || len(data) > smartHostsMaxSourceBytes {
		return smartHostsSource{}, fmt.Errorf("source size must be between 1 and %d bytes", smartHostsMaxSourceBytes)
	}
	domains := make(map[string][]string)
	seen := make(map[string]map[string]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 64<<10)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if lineNumber == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if comment := strings.IndexByte(line, '#'); comment >= 0 {
			line = strings.TrimSpace(line[:comment])
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return smartHostsSource{}, fmt.Errorf("source line %d has no hostname fields", lineNumber)
		}
		ip := net.ParseIP(fields[0])
		if ip == nil {
			return smartHostsSource{}, fmt.Errorf("source line %d has invalid IP address", lineNumber)
		}
		candidate := ""
		if ip4 := ip.To4(); ip4 != nil && isPublicSmartHostsIPv4(ip4.String()) {
			candidate = ip4.String()
		}
		for _, rawHost := range fields[1:] {
			host := normalizeDomain(rawHost)
			if !validDNSHostname(host) {
				return smartHostsSource{}, fmt.Errorf("source line %d has invalid hostname %q", lineNumber, rawHost)
			}
			if _, exists := domains[host]; !exists {
				if len(domains) >= smartHostsMaxDomains {
					return smartHostsSource{}, fmt.Errorf("source exceeds %d domains", smartHostsMaxDomains)
				}
				domains[host] = []string{}
				seen[host] = map[string]struct{}{}
			}
			if candidate == "" {
				continue
			}
			if _, exists := seen[host][candidate]; exists {
				continue
			}
			if len(domains[host]) >= smartHostsMaxIPsPerDomain {
				return smartHostsSource{}, fmt.Errorf("domain %s exceeds %d public IPv4 candidates", host, smartHostsMaxIPsPerDomain)
			}
			seen[host][candidate] = struct{}{}
			domains[host] = append(domains[host], candidate)
		}
	}
	if err := scanner.Err(); err != nil {
		return smartHostsSource{}, fmt.Errorf("read source lines: %w", err)
	}
	if len(domains) == 0 {
		return smartHostsSource{}, errors.New("source contains no valid hostnames")
	}

	keys := make([]string, 0, len(domains))
	for host := range domains {
		keys = append(keys, host)
	}
	sort.Strings(keys)
	var normalized strings.Builder
	for _, host := range keys {
		sort.Strings(domains[host])
		normalized.WriteString(host)
		normalized.WriteByte(';')
		normalized.WriteString(strings.Join(domains[host], ","))
		normalized.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(normalized.String()))
	return smartHostsSource{domains: domains, hash: hex.EncodeToString(sum[:])}, nil
}

func parseSmartHostsCache(data []byte, source smartHostsSource) (map[string][]string, error) {
	if len(data) > smartHostsMaxCacheBytes {
		return nil, fmt.Errorf("cache exceeds %d bytes", smartHostsMaxCacheBytes)
	}
	cache := make(map[string][]string)
	seen := make(map[string]map[string]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 64<<10)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ";", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("cache line %d must use hostname;ipv4[,ipv4...]", lineNumber)
		}
		host := normalizeDomain(parts[0])
		if !validDNSHostname(host) {
			return nil, fmt.Errorf("cache line %d has invalid hostname", lineNumber)
		}
		sourceCandidates, exists := source.domains[host]
		if !exists {
			continue
		}
		for _, rawIP := range strings.Split(parts[1], ",") {
			ip := net.ParseIP(strings.TrimSpace(rawIP))
			if ip == nil || ip.To4() == nil {
				return nil, fmt.Errorf("cache line %d contains an invalid IPv4 address", lineNumber)
			}
			value := ip.To4().String()
			if !isPublicSmartHostsIPv4(value) || !smartHostsContains(sourceCandidates, value) {
				continue
			}
			if seen[host] == nil {
				seen[host] = map[string]struct{}{}
			}
			if _, exists := seen[host][value]; exists {
				continue
			}
			seen[host][value] = struct{}{}
			cache[host] = append(cache[host], value)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read cache lines: %w", err)
	}
	for host := range cache {
		sort.Strings(cache[host])
	}
	return cache, nil
}

func serializeSmartHostsCache(cache map[string][]string) []byte {
	var output strings.Builder
	output.WriteString("# hostname;ipv4[,ipv4...]\n")
	hosts := make([]string, 0, len(cache))
	for host, addresses := range cache {
		if len(addresses) > 0 {
			hosts = append(hosts, host)
		}
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		addresses := append([]string(nil), cache[host]...)
		sort.Strings(addresses)
		output.WriteString(host)
		output.WriteByte(';')
		output.WriteString(strings.Join(addresses, ","))
		output.WriteByte('\n')
	}
	return []byte(output.String())
}

func isPublicSmartHostsIPv4(raw string) bool {
	ip := net.ParseIP(raw).To4()
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	smartHostsExcludedIPOnce.Do(func() {
		for _, cidr := range []string{
			"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
			"192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24",
			"203.0.113.0/24", "240.0.0.0/4",
		} {
			_, network, err := net.ParseCIDR(cidr)
			if err == nil {
				smartHostsExcludedIPNets = append(smartHostsExcludedIPNets, network)
			}
		}
	})
	for _, network := range smartHostsExcludedIPNets {
		if network.Contains(ip) {
			return false
		}
	}
	return true
}

// probeSmartHostsTargetAccess preserves the PR #44 reachability check: the
// domain's A answer is used only as the pinned destination for HTTPS/SNI
// validation. It is never returned or written into Smart Hosts source/cache.
func (r *Runtime) probeSmartHostsTargetAccess(ctx context.Context, targetIP, domain string) error {
	if r == nil {
		return errors.New("runtime is unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validDNSHostname(normalizeDomain(domain)) || !isPublicSmartHostsIPv4(targetIP) {
		return errors.New("target access probe requires a valid domain and public IPv4 address")
	}
	if r.smartHostsHTTPSProbe != nil {
		return r.smartHostsHTTPSProbe(ctx, targetIP, domain)
	}
	probeCtx, cancel := context.WithTimeout(ctx, smartHostsProbeTimeout)
	defer cancel()
	return probeSmartHostsHTTPS(probeCtx, targetIP, domain)
}

func probeSmartHostsHTTPS(ctx context.Context, ip, domain string) error {
	client := newPinnedHTTPClient(ip, domain, smartHostsProbeTimeout)
	defer client.CloseIdleConnections()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+"/", nil)
	if err != nil {
		return err
	}
	request.Host = domain
	request.Header.Set("User-Agent", activeDoHUserAgent)
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()

	body, err := readHTTPProbeBody(response.Body)
	if err != nil {
		return fmt.Errorf("read HTTPS probe response: %w", err)
	}
	isGemini := strings.EqualFold(domain, "gemini.google.com")
	if isGemini && geminiRegionBlocked(body) {
		return errors.New("gemini regional restriction detected")
	}
	ok := response.StatusCode >= 200 && response.StatusCode < 400
	if isGemini {
		ok = (response.StatusCode >= 200 && response.StatusCode < 300) || geminiRedirectAllowed(response)
	}
	if !ok {
		return fmt.Errorf("unexpected HTTPS status %d", response.StatusCode)
	}
	return nil
}

func smartHostsDNSResponse(query []byte, addresses []string) []byte {
	_, qtype, questionEnd, err := parseQuestion(query)
	if err != nil || qtype != 1 || questionEnd < 12 || questionEnd > len(query) {
		return formerrResponse(query)
	}
	response := newDNSResponseHeader(query)
	response = append(response, query[12:questionEnd]...)
	answers := 0
	for _, rawIP := range addresses {
		ip := net.ParseIP(strings.TrimSpace(rawIP)).To4()
		if ip == nil || !isPublicSmartHostsIPv4(ip.String()) {
			continue
		}
		response = append(response, 0xc0, 0x0c, 0, 1, 0, 1)
		response = append(response, 0, 0, 0, smartHostsAnswerTTL, 0, 4)
		response = append(response, ip...)
		answers++
	}
	binary.BigEndian.PutUint16(response[6:8], uint16(answers))
	return appendMinimalResponseOPT(response, query)
}

func smartHostsCandidateCount(source smartHostsSource) int {
	total := 0
	for _, addresses := range source.domains {
		total += len(addresses)
	}
	return total
}

func smartHostsCacheAddressCount(cache map[string][]string) int {
	total := 0
	for _, addresses := range cache {
		total += len(addresses)
	}
	return total
}

func smartHostsShortHash(value string) string {
	if len(value) > 12 {
		return value[:12]
	}
	return value
}

func smartHostsContains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func smartHostsAppendUnique(values []string, value string) []string {
	if !smartHostsContains(values, value) {
		return append(values, value)
	}
	return values
}
