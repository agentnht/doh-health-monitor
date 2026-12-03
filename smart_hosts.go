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
	smartHostsSourceFile      = "smart-hosts-source.txt"
	smartHostsCacheFile       = "smart-hosts-cache.txt"
	smartHostsSourceURL       = "https://raw.githubusercontent.com/Noktomezo/RussiaFancyLists/main/lists/hosts/smart.hosts"
	smartHostsFetchTimeout    = 20 * time.Second
	smartHostsProbeTimeout    = activeDoHProbeTimeout
	smartHostsWaitBudget      = 750 * time.Millisecond
	smartHostsNegativeTTL     = time.Minute
	smartHostsMaxSourceBytes  = 8 << 20
	smartHostsMaxCacheBytes   = 4 << 20
	smartHostsMaxDomains      = 100000
	smartHostsMaxIPsPerDomain = 16
	smartHostsMaxInFlight     = 64
	smartHostsMaxProbeWorkers = 32
	smartHostsMaxCacheDomains = 20000
	smartHostsAnswerTTL       = 60
)

type smartHostsSource struct {
	domains map[string][]string
	hash    string
}

type smartHostsLease struct {
	generation       uint64
	sourceGeneration uint64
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
	mu               sync.RWMutex
	dataDir          string
	sourceURL        string
	enabled          bool
	generation       uint64
	sourceGeneration uint64
	ctx              context.Context
	cancel           context.CancelFunc
	source           smartHostsSource
	cache            map[string][]string
	operations       map[string]*smartHostsOperation
	negative         map[string]time.Time
	probeSem         chan struct{}
	fetchClient      *http.Client
	probe            func(context.Context, string, string) error
	etag             string
	lastSuccess      time.Time
	lastAttempt      time.Time
	lastError        string
	probeSuccesses   uint64
	probeFailures    uint64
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

func newSmartHostsManager(dataDir string, sourceURLs ...string) *smartHostsManager {
	sourceURL := smartHostsSourceURL
	if len(sourceURLs) > 0 && strings.TrimSpace(sourceURLs[0]) != "" {
		sourceURL = strings.TrimSpace(sourceURLs[0])
	}
	return &smartHostsManager{
		dataDir:     dataDir,
		sourceURL:   sourceURL,
		source:      smartHostsSource{domains: map[string][]string{}},
		cache:       map[string][]string{},
		operations:  map[string]*smartHostsOperation{},
		negative:    map[string]time.Time{},
		probeSem:    make(chan struct{}, smartHostsMaxProbeWorkers),
		fetchClient: &http.Client{Timeout: smartHostsFetchTimeout},
		probe:       probeSmartHostsHTTPS,
	}
}

// setSourceURL changes the managed source and clears data tied to the previous list.
// When enabled, the manager restarts and refreshes the new URL immediately.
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
	m.negative = map[string]time.Time{}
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
	cachePath := filepath.Join(m.dataDir, smartHostsCacheFile)
	if data, err := readRegularPluginFileNoFollow(cachePath, smartHostsMaxCacheBytes); err == nil {
		if parsed, parseErr := parseSmartHostsCache(data, source); parseErr == nil {
			cache = parsed
		} else {
			logLine("WARN", "SMART_HOSTS saved cache rejected: validation failed")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		logLine("WARN", "SMART_HOSTS saved cache unavailable: read failed")
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.generation++
	m.sourceGeneration++
	m.ctx, m.cancel = ctx, cancel
	m.source, m.cache = source, cache
	m.operations = map[string]*smartHostsOperation{}
	m.negative = map[string]time.Time{}
	m.etag = ""
	m.enabled = true
	generation := m.generation
	m.mu.Unlock()

	logLine("INFO", "SMART_HOSTS enabled source_domains=%d source_ipv4=%d cached_domains=%d cached_ipv4=%d sha256=%s",
		len(source.domains), smartHostsCandidateCount(source), len(cache), smartHostsCacheAddressCount(cache), smartHostsShortHash(source.hash))
	go m.refreshLoop(ctx, generation)
	go m.cacheRevalidationLoop(ctx, generation)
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
	m.negative = map[string]time.Time{}
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, operation := range operations {
		operation.cancel()
	}
	m.fetchClient.CloseIdleConnections()
	logLine("INFO", "SMART_HOSTS disabled; active source fetches and candidate probes cancelled")
}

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

// cacheRevalidationLoop checks every cached (hostname, IPv4) pair hourly.
// Its UTC schedule is fixed to HH:05, beginning at 00:05 UTC.
func (m *smartHostsManager) cacheRevalidationLoop(ctx context.Context, generation uint64) {
	for {
		timer := time.NewTimer(time.Until(nextSmartHostsCacheRevalidation(time.Now())))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			m.revalidateCache(ctx, generation)
		}
	}
}

// nextSmartHostsCacheRevalidation returns the next HH:05 UTC boundary.
func nextSmartHostsCacheRevalidation(now time.Time) time.Time {
	utc := now.UTC()
	next := time.Date(utc.Year(), utc.Month(), utc.Day(), utc.Hour(), 5, 0, 0, time.UTC)
	if !next.After(utc) {
		next = next.Add(time.Hour)
	}
	return next
}

type smartHostsCacheProbeJob struct {
	host string
	ip   string
}

type smartHostsCacheProbeResult struct {
	smartHostsCacheProbeJob
	verified bool
}

// revalidateCache rechecks every address currently in the verified cache.
// Failed addresses are removed, while new entries added concurrently are kept
// for the next scheduled pass. A source/lifecycle generation change discards
// the entire result so an old refresh can never overwrite a newer source.
func (m *smartHostsManager) revalidateCache(ctx context.Context, generation uint64) {
	if m == nil || ctx == nil || ctx.Err() != nil {
		return
	}

	m.mu.RLock()
	if !m.enabled || m.generation != generation || ctx.Err() != nil {
		m.mu.RUnlock()
		return
	}
	lease := smartHostsLease{generation: m.generation, sourceGeneration: m.sourceGeneration}
	snapshot := make(map[string][]string, len(m.cache))
	jobsList := make([]smartHostsCacheProbeJob, 0, smartHostsCacheAddressCount(m.cache))
	for host, addresses := range m.cache {
		copyAddresses := append([]string(nil), addresses...)
		snapshot[host] = copyAddresses
		for _, ip := range copyAddresses {
			jobsList = append(jobsList, smartHostsCacheProbeJob{host: host, ip: ip})
		}
	}
	m.mu.RUnlock()

	if len(jobsList) == 0 {
		return
	}

	workerCount := min(len(jobsList), smartHostsMaxProbeWorkers)
	jobs := make(chan smartHostsCacheProbeJob)
	results := make(chan smartHostsCacheProbeResult, len(jobsList))
	var workers sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for job := range jobs {
				select {
				case m.probeSem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				probeCtx, cancel := context.WithTimeout(ctx, smartHostsProbeTimeout)
				err := m.probe(probeCtx, job.ip, job.host)
				cancel()
				<-m.probeSem

				m.mu.Lock()
				if m.enabled && m.generation == lease.generation && m.sourceGeneration == lease.sourceGeneration {
					if err == nil {
						m.probeSuccesses++
					} else {
						m.probeFailures++
					}
				}
				m.mu.Unlock()

				select {
				case results <- smartHostsCacheProbeResult{smartHostsCacheProbeJob: job, verified: err == nil}:
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	sendJobs:
	for _, job := range jobsList {
		select {
		case jobs <- job:
		case <-ctx.Done():
			break sendJobs
		}
	}
	close(jobs)
	workers.Wait()
	close(results)
	if ctx.Err() != nil {
		return
	}

	checked := make(map[string]map[string]struct{}, len(snapshot))
	verified := make(map[string]map[string]struct{}, len(snapshot))
	checkedCount := 0
	for host, addresses := range snapshot {
		checked[host] = make(map[string]struct{}, len(addresses))
		for _, ip := range addresses {
			checked[host][ip] = struct{}{}
			checkedCount++
		}
	}
	completed := 0
	for result := range results {
		completed++
		if result.verified {
			if verified[result.host] == nil {
				verified[result.host] = map[string]struct{}{}
			}
			verified[result.host][result.ip] = struct{}{}
		}
	}
	if completed != checkedCount {
		logLine("WARN", "SMART_HOSTS cache revalidation incomplete checked=%d completed=%d; previous cache retained", checkedCount, completed)
		return
	}

	m.mu.Lock()
	if !m.enabled || m.generation != lease.generation || m.sourceGeneration != lease.sourceGeneration || ctx.Err() != nil {
		m.mu.Unlock()
		return
	}
	next := make(map[string][]string, len(m.cache))
	for host, addresses := range m.cache {
		next[host] = append([]string(nil), addresses...)
	}
	removed := 0
	for host, checkedIPs := range checked {
		current := m.cache[host]
		retained := make([]string, 0, len(current))
		for _, ip := range current {
			if _, wasChecked := checkedIPs[ip]; !wasChecked {
				// Preserve a newly verified address added after this pass began.
				retained = append(retained, ip)
				continue
			}
			if _, stillHealthy := verified[host][ip]; stillHealthy {
				retained = append(retained, ip)
			} else {
				removed++
			}
		}
		if len(retained) == 0 {
			delete(next, host)
		} else {
			next[host] = retained
		}
	}
	serialized := serializeSmartHostsCache(next)
	if len(serialized) > smartHostsMaxCacheBytes {
		m.lastError = "verified cache exceeds configured size limit"
		m.mu.Unlock()
		logLine("WARN", "SMART_HOSTS cache revalidation could not persist: size limit exceeded")
		return
	}
	if err := writeAtomicFile(filepath.Join(m.dataDir, smartHostsCacheFile), serialized, 0600); err != nil {
		m.lastError = "could not persist verified cache after revalidation"
		m.mu.Unlock()
		logLine("WARN", "SMART_HOSTS cache revalidation could not persist updated cache")
		return
	}
	m.cache = next
	m.mu.Unlock()

	logLine("INFO", "SMART_HOSTS cache revalidation completed checked=%d removed=%d remaining=%d",
		checkedCount, removed, smartHostsCacheAddressCount(next))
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
	m.sourceGeneration++
	m.negative = map[string]time.Time{}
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

func (m *smartHostsManager) resolveA(rawHost string) ([]string, smartHostsLease, bool) {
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
	if addresses := m.cache[host]; len(addresses) > 0 {
		result := append([]string(nil), addresses...)
		m.mu.Unlock()
		return result, lease, true
	}
	now := time.Now()
	if until := m.negative[host]; until.After(now) {
		m.mu.Unlock()
		return nil, lease, false
	}
	candidates, exists := m.source.domains[host]
	if !exists || len(candidates) == 0 {
		m.negative[host] = now.Add(smartHostsNegativeTTL)
		m.mu.Unlock()
		return nil, lease, false
	}

	operation := m.operations[host]
	if operation == nil {
		if len(m.operations) >= smartHostsMaxInFlight {
			m.mu.Unlock()
			return nil, lease, false
		}
		operationCtx, cancel := context.WithCancel(m.ctx)
		operation = &smartHostsOperation{
			ctx: operationCtx, done: make(chan struct{}), updates: make(chan struct{}, 1), cancel: cancel,
		}
		m.operations[host] = operation
		go m.runOperation(operationCtx, host, append([]string(nil), candidates...), lease, operation)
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
					m.mu.Lock()
					if m.enabled && m.generation == lease.generation && m.sourceGeneration == lease.sourceGeneration {
						m.probeFailures++
					}
					m.mu.Unlock()
				}
				return
			}
			m.mu.Lock()
			if m.enabled && m.generation == lease.generation && m.sourceGeneration == lease.sourceGeneration {
				m.probeSuccesses++
			}
			m.mu.Unlock()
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

	addresses, _ := operation.snapshot()
	m.mu.Lock()
	if m.operations[host] == operation {
		delete(m.operations, host)
	}
	if m.enabled && m.generation == lease.generation && m.sourceGeneration == lease.sourceGeneration && len(addresses) == 0 {
		m.negative[host] = time.Now().Add(smartHostsNegativeTTL)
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
	current := m.cache[host]
	if smartHostsContains(current, ip) {
		return true
	}
	if len(m.cache) >= smartHostsMaxCacheDomains && len(current) == 0 {
		logLine("WARN", "SMART_HOSTS verified cache reached its %d-domain limit", smartHostsMaxCacheDomains)
		return true
	}

	next := make(map[string][]string, len(m.cache)+1)
	for name, addresses := range m.cache {
		next[name] = append([]string(nil), addresses...)
	}
	next[host] = smartHostsAppendUnique(next[host], ip)
	serialized := serializeSmartHostsCache(next)
	if len(serialized) <= smartHostsMaxCacheBytes {
		if err := writeAtomicFile(filepath.Join(m.dataDir, smartHostsCacheFile), serialized, 0600); err != nil {
			m.lastError = "could not persist verified cache"
			logLine("WARN", "SMART_HOSTS verified cache write failed")
		}
	} else {
		logLine("WARN", "SMART_HOSTS verified cache exceeds %d bytes; keeping the verified address in memory only", smartHostsMaxCacheBytes)
	}
	m.cache = next
	return true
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
