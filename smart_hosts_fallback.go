package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const smartHostsRuntimeCacheFile = "smart-hosts-runtime-cache.json"
const smartHostsRuntimeCacheVersion = 2

type smartHostsBaseVerifiedEntry struct {
	Hostname   string    `json:"hostname"`
	IPv4       string    `json:"ipv4"`
	SourceHash string    `json:"source_hash"`
	VerifiedAt time.Time `json:"verified_at"`
}

type smartHostsFallbackIdentity struct {
	ServerID            string
	ActiveDoHGeneration uint64
	SelectionGeneration uint64
	IPv4                string
}

type smartHostsFallbackEntry struct {
	Hostname            string    `json:"hostname"`
	IPv4                string    `json:"ipv4"`
	ServerID            string    `json:"server_id"`
	ActiveDoHGeneration uint64    `json:"active_doh_generation"`
	SelectionGeneration uint64    `json:"selection_generation"`
	CreatedAt           time.Time `json:"created_at"`
}

type smartHostsRuntimeCacheDocument struct {
	Version          int                           `json:"version"`
	BaseVerified     []smartHostsBaseVerifiedEntry `json:"base_verified"`
	SmartDNSFallback []smartHostsFallbackEntry     `json:"smartdns_fallback"`
}

func (entry smartHostsFallbackEntry) matches(identity smartHostsFallbackIdentity) bool {
	return entry.ServerID == identity.ServerID &&
		entry.ActiveDoHGeneration == identity.ActiveDoHGeneration &&
		entry.SelectionGeneration == identity.SelectionGeneration &&
		entry.IPv4 == identity.IPv4
}

func parseSmartHostsRuntimeCache(data []byte, source smartHostsSource) (map[string][]string, map[string]smartHostsFallbackEntry, error) {
	if len(data) == 0 || len(data) > smartHostsMaxCacheBytes {
		return nil, nil, fmt.Errorf("typed cache is empty or exceeds %d bytes", smartHostsMaxCacheBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var document smartHostsRuntimeCacheDocument
	if err := decoder.Decode(&document); err != nil {
		return nil, nil, fmt.Errorf("decode typed runtime cache: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, nil, errors.New("typed runtime cache contains multiple JSON values")
		}
		return nil, nil, fmt.Errorf("typed runtime cache trailing data: %w", err)
	}
	if document.Version != smartHostsRuntimeCacheVersion {
		return nil, nil, fmt.Errorf("unsupported typed runtime cache version %d", document.Version)
	}
	base := make(map[string][]string)
	fallbacks := make(map[string]smartHostsFallbackEntry)
	seenBase := make(map[smartHostsProbeKey]struct{})
	for _, entry := range document.BaseVerified {
		host := normalizeDomain(entry.Hostname)
		ip := net.ParseIP(strings.TrimSpace(entry.IPv4))
		if !validDNSHostname(host) || ip == nil || ip.To4() == nil || !isPublicSmartHostsIPv4(ip.To4().String()) ||
			entry.SourceHash == "" || entry.VerifiedAt.IsZero() {
			return nil, nil, errors.New("typed cache contains an invalid base_verified entry")
		}
		address := ip.To4().String()
		// A source replacement invalidates only base entries; fallback has its
		// own independent ActiveDoH/SmartDNS identity.
		if entry.SourceHash != source.hash || !smartHostsContains(source.domains[host], address) {
			continue
		}
		key := smartHostsProbeKey{host: host, ip: address}
		if _, exists := seenBase[key]; exists {
			return nil, nil, errors.New("typed cache contains duplicate base_verified entries")
		}
		seenBase[key] = struct{}{}
		base[host] = smartHostsAppendUnique(base[host], address)
	}
	for _, entry := range document.SmartDNSFallback {
		host := normalizeDomain(entry.Hostname)
		ip := net.ParseIP(strings.TrimSpace(entry.IPv4))
		if !validDNSHostname(host) || ip == nil || ip.To4() == nil || !isPublicSmartHostsIPv4(ip.To4().String()) ||
			strings.TrimSpace(entry.ServerID) == "" || entry.ActiveDoHGeneration == 0 ||
			entry.SelectionGeneration == 0 || entry.CreatedAt.IsZero() {
			return nil, nil, errors.New("typed cache contains an invalid smartdns_fallback entry")
		}
		if _, exists := fallbacks[host]; exists {
			return nil, nil, errors.New("typed cache contains duplicate smartdns_fallback entries")
		}
		entry.Hostname = host
		entry.IPv4 = ip.To4().String()
		fallbacks[host] = entry
	}
	for host := range base {
		sort.Strings(base[host])
	}
	return base, fallbacks, nil
}

func marshalSmartHostsRuntimeCache(source smartHostsSource, base map[string][]string, states map[smartHostsProbeKey]smartHostsProbeState, fallbacks map[string]smartHostsFallbackEntry) ([]byte, error) {
	document := smartHostsRuntimeCacheDocument{
		Version:          smartHostsRuntimeCacheVersion,
		BaseVerified:     make([]smartHostsBaseVerifiedEntry, 0),
		SmartDNSFallback: make([]smartHostsFallbackEntry, 0, len(fallbacks)),
	}
	for host, addresses := range base {
		host = normalizeDomain(host)
		if !validDNSHostname(host) {
			continue
		}
		for _, rawIP := range addresses {
			ip := net.ParseIP(strings.TrimSpace(rawIP))
			if ip == nil || ip.To4() == nil || !isPublicSmartHostsIPv4(ip.To4().String()) {
				continue
			}
			address := ip.To4().String()
			if !smartHostsContains(source.domains[host], address) {
				continue
			}
			state, exists := states[smartHostsProbeKey{host: host, ip: address}]
			if !exists || !state.verified || state.lastChecked.IsZero() || source.hash == "" {
				continue
			}
			document.BaseVerified = append(document.BaseVerified, smartHostsBaseVerifiedEntry{
				Hostname:   host,
				IPv4:       address,
				SourceHash: source.hash,
				VerifiedAt: state.lastChecked.UTC(),
			})
		}
	}
	for host, entry := range fallbacks {
		host = normalizeDomain(host)
		ip := net.ParseIP(strings.TrimSpace(entry.IPv4))
		if !validDNSHostname(host) || ip == nil || ip.To4() == nil || !isPublicSmartHostsIPv4(ip.To4().String()) ||
			strings.TrimSpace(entry.ServerID) == "" || entry.ActiveDoHGeneration == 0 ||
			entry.SelectionGeneration == 0 || entry.CreatedAt.IsZero() {
			continue
		}
		entry.Hostname = host
		entry.IPv4 = ip.To4().String()
		document.SmartDNSFallback = append(document.SmartDNSFallback, entry)
	}
	sort.Slice(document.BaseVerified, func(i, j int) bool {
		if document.BaseVerified[i].Hostname == document.BaseVerified[j].Hostname {
			return document.BaseVerified[i].IPv4 < document.BaseVerified[j].IPv4
		}
		return document.BaseVerified[i].Hostname < document.BaseVerified[j].Hostname
	})
	sort.Slice(document.SmartDNSFallback, func(i, j int) bool {
		return document.SmartDNSFallback[i].Hostname < document.SmartDNSFallback[j].Hostname
	})
	data, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode typed runtime cache: %w", err)
	}
	if len(data) > smartHostsMaxCacheBytes {
		return nil, fmt.Errorf("typed runtime cache exceeds %d bytes", smartHostsMaxCacheBytes)
	}
	return append(data, '\n'), nil
}

func writeSmartHostsRuntimeCacheFile(dataDir string, source smartHostsSource, base map[string][]string, states map[smartHostsProbeKey]smartHostsProbeState, fallbacks map[string]smartHostsFallbackEntry) error {
	data, err := marshalSmartHostsRuntimeCache(source, base, states, fallbacks)
	if err != nil {
		return err
	}
	if err := writeAtomicFile(filepath.Join(dataDir, smartHostsRuntimeCacheFile), data, 0600); err != nil {
		return fmt.Errorf("persist typed Smart Hosts cache: %w", err)
	}
	// Keep the legacy text file as a base-only compatibility mirror. It never
	// contains fallback records and remains safe for older builds to parse.
	legacy := serializeSmartHostsCache(base)
	if len(legacy) <= smartHostsMaxCacheBytes {
		if err := writeAtomicFile(filepath.Join(dataDir, smartHostsCacheFile), legacy, 0600); err != nil {
			logLine("WARN", "SMART_HOSTS legacy cache mirror could not be updated")
		}
	}
	return nil
}

type smartHostsRuntimeCacheSnapshot struct {
	dataDir   string
	source    smartHostsSource
	base      map[string][]string
	states    map[smartHostsProbeKey]smartHostsProbeState
	fallbacks map[string]smartHostsFallbackEntry
}

func (m *smartHostsManager) persistRuntimeCacheLocked(base map[string][]string, states map[smartHostsProbeKey]smartHostsProbeState, fallbacks map[string]smartHostsFallbackEntry) error {
	if m == nil {
		return errors.New("smart hosts manager is unavailable")
	}
	m.runtimeCachePersistRevision++
	snapshot := smartHostsRuntimeCacheSnapshot{
		dataDir: m.dataDir, source: m.source, base: base, states: states, fallbacks: fallbacks,
	}
	return m.writeRuntimeCacheSnapshot(snapshot, m.runtimeCachePersistRevision)
}

// scheduleRuntimeCachePersistLocked queues a debounced write of the latest state.
// The caller holds m.mu; DNS request goroutines do not perform filesystem I/O.
func (m *smartHostsManager) scheduleRuntimeCachePersistLocked() {
	m.runtimeCachePersistRevision++
	m.runtimeCachePersistAsyncMu.Lock()
	if m.runtimeCachePersistDone == nil {
		wake := make(chan struct{}, 1)
		stop := make(chan struct{})
		done := make(chan struct{})
		m.runtimeCachePersistWake = wake
		m.runtimeCachePersistStop = stop
		m.runtimeCachePersistDone = done
		go m.runtimeCachePersistLoop(wake, stop, done)
	}
	select {
	case m.runtimeCachePersistWake <- struct{}{}:
	default:
	}
	m.runtimeCachePersistAsyncMu.Unlock()
}

func (m *smartHostsManager) snapshotRuntimeCacheForPersistence() (smartHostsRuntimeCacheSnapshot, uint64) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	snapshot := smartHostsRuntimeCacheSnapshot{
		dataDir: m.dataDir, source: m.source,
		base:      make(map[string][]string, len(m.cache)),
		states:    make(map[smartHostsProbeKey]smartHostsProbeState, len(m.probeStates)),
		fallbacks: make(map[string]smartHostsFallbackEntry, len(m.fallbacks)),
	}
	for host, addresses := range m.cache {
		snapshot.base[host] = append([]string(nil), addresses...)
	}
	for key, state := range m.probeStates {
		snapshot.states[key] = state
	}
	for host, entry := range m.fallbacks {
		snapshot.fallbacks[host] = entry
	}
	return snapshot, m.runtimeCachePersistRevision
}

func (m *smartHostsManager) writeRuntimeCacheSnapshot(snapshot smartHostsRuntimeCacheSnapshot, revision uint64) error {
	m.runtimeCachePersistDiskMu.Lock()
	defer m.runtimeCachePersistDiskMu.Unlock()
	if revision <= m.runtimeCachePersistAttempted {
		return nil
	}
	// Mark before I/O so an older queued snapshot cannot overwrite a newer
	// synchronous write if the latter itself encounters a disk error.
	m.runtimeCachePersistAttempted = revision
	return writeSmartHostsRuntimeCacheFile(snapshot.dataDir, snapshot.source, snapshot.base, snapshot.states, snapshot.fallbacks)
}

func (m *smartHostsManager) runtimeCachePersistLoop(wake <-chan struct{}, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	for {
		stopping := false
		select {
		case <-wake:
		case <-stop:
			stopping = true
		}
		select {
		case <-stop:
			stopping = true
		default:
		}
		if !stopping {
			timer := time.NewTimer(time.Second)
		debounce:
			for {
				select {
				case <-wake:
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(time.Second)
				case <-stop:
					stopping = true
					timer.Stop()
					break debounce
				case <-timer.C:
					break debounce
				}
			}
		}
		snapshot, revision := m.snapshotRuntimeCacheForPersistence()
		if err := m.writeRuntimeCacheSnapshot(snapshot, revision); err != nil {
			m.mu.Lock()
			if m.enabled {
				m.lastError = "could not persist SmartDNS fallback cache"
			}
			m.mu.Unlock()
			logLine("WARN", "SMART_HOSTS asynchronous runtime cache write failed")
		} else {
			m.mu.Lock()
			if strings.HasPrefix(m.lastError, "could not persist") {
				m.lastError = ""
			}
			m.mu.Unlock()
		}
		if stopping {
			return
		}
	}
}

// flushRuntimeCachePersistence drains the pending debounced write during disable.
func (m *smartHostsManager) flushRuntimeCachePersistence() {
	m.runtimeCachePersistAsyncMu.Lock()
	done := m.runtimeCachePersistDone
	if done == nil {
		m.runtimeCachePersistAsyncMu.Unlock()
		return
	}
	select {
	case <-m.runtimeCachePersistStop:
	default:
		close(m.runtimeCachePersistStop)
	}
	select {
	case m.runtimeCachePersistWake <- struct{}{}:
	default:
	}
	m.runtimeCachePersistAsyncMu.Unlock()
	<-done
	m.runtimeCachePersistAsyncMu.Lock()
	if m.runtimeCachePersistDone == done {
		m.runtimeCachePersistWake = nil
		m.runtimeCachePersistStop = nil
		m.runtimeCachePersistDone = nil
	}
	m.runtimeCachePersistAsyncMu.Unlock()
}

// smartDNSFallbackIdentity returns the exact currently publishable IPv4 identity.
// A fallback is not valid merely because the same numeric address still appears
// somewhere in a bootstrap list.
func (r *Runtime) smartDNSFallbackIdentity(snapshot *Snapshot) (smartHostsFallbackIdentity, bool) {
	if r == nil || snapshot == nil || !snapshot.cfg.SmartDNSEnabled || r.activeDoHSelector == nil ||
		!r.activeDoHConfigMatches(snapshot) {
		return smartHostsFallbackIdentity{}, false
	}
	selection, ok := r.activeDoHSelector.Current(time.Now())
	if !ok || selection.Candidate.ServerID == "" ||
		selection.Candidate.ConfigGeneration != snapshot.activeDoHGeneration {
		return smartHostsFallbackIdentity{}, false
	}
	active, ok := r.smartDNSCurrentAddress(snapshot)
	if !ok || active.Generation != selection.Generation || !isPublicSmartHostsIPv4(active.IPv4) {
		return smartHostsFallbackIdentity{}, false
	}
	return smartHostsFallbackIdentity{
		ServerID:            selection.Candidate.ServerID,
		ActiveDoHGeneration: snapshot.activeDoHGeneration,
		SelectionGeneration: selection.Generation,
		IPv4:                net.ParseIP(active.IPv4).To4().String(),
	}, true
}

func (r *Runtime) smartDNSFallbackIdentityCurrent(snapshot *Snapshot, identity smartHostsFallbackIdentity) bool {
	current, ok := r.smartDNSFallbackIdentity(snapshot)
	return ok && current == identity
}

func (m *smartHostsManager) fallbackFor(host string, identity smartHostsFallbackIdentity, identityValid bool) (smartHostsFallbackEntry, bool) {
	if m == nil {
		return smartHostsFallbackEntry{}, false
	}
	host = normalizeDomain(host)
	if !validDNSHostname(host) {
		return smartHostsFallbackEntry{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled {
		return smartHostsFallbackEntry{}, false
	}
	entry, exists := m.fallbacks[host]
	if !exists {
		return smartHostsFallbackEntry{}, false
	}
	if !identityValid || !entry.matches(identity) {
		delete(m.fallbacks, host)
		m.scheduleRuntimeCachePersistLocked()
		return smartHostsFallbackEntry{}, false
	}
	return entry, true
}

func (m *smartHostsManager) storeFallback(host string, identity smartHostsFallbackIdentity) (smartHostsFallbackEntry, bool) {
	if m == nil {
		return smartHostsFallbackEntry{}, false
	}
	host = normalizeDomain(host)
	ip := net.ParseIP(identity.IPv4)
	if !validDNSHostname(host) || ip == nil || ip.To4() == nil || !isPublicSmartHostsIPv4(ip.To4().String()) ||
		strings.TrimSpace(identity.ServerID) == "" || identity.ActiveDoHGeneration == 0 ||
		identity.SelectionGeneration == 0 {
		return smartHostsFallbackEntry{}, false
	}
	entry := smartHostsFallbackEntry{
		Hostname:            host,
		IPv4:                ip.To4().String(),
		ServerID:            identity.ServerID,
		ActiveDoHGeneration: identity.ActiveDoHGeneration,
		SelectionGeneration: identity.SelectionGeneration,
		CreatedAt:           time.Now().UTC(),
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled || m.ctx == nil {
		return smartHostsFallbackEntry{}, false
	}
	if m.fallbacks == nil {
		m.fallbacks = make(map[string]smartHostsFallbackEntry)
	}
	if _, exists := m.fallbacks[host]; !exists && len(m.fallbacks) >= smartHostsMaxCacheDomains {
		// Current validated SmartDNS may still answer this request, but this
		// QNAME is not admitted when the bounded per-domain fallback cache is full.
		return entry, true
	}
	m.fallbacks[host] = entry
	m.scheduleRuntimeCachePersistLocked()
	return entry, true
}

// readyAddressesLocked returns only base_verified addresses while the caller
// holds m.mu for reading or writing. Fallback records are intentionally absent.
func (m *smartHostsManager) readyAddressesLocked(host string) []string {
	host = normalizeDomain(host)
	if !m.enabled || !validDNSHostname(host) {
		return nil
	}
	candidates, exists := m.source.domains[host]
	if !exists {
		return nil
	}
	now := time.Now().UTC()
	var ready []string
	for _, ip := range candidates {
		state, ok := m.probeStates[smartHostsProbeKey{host: host, ip: ip}]
		if ok && state.verified && now.Before(state.nextProbeAt) && smartHostsContains(m.cache[host], ip) && isPublicSmartHostsIPv4(ip) {
			ready = smartHostsAppendUnique(ready, ip)
		}
	}
	sort.Strings(ready)
	return ready
}
