package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	smartHostsSourceModeMultiSource             = "multi-source"
	smartHostsSourceModeRussiaFancy             = "russiafancylists"
	smartHostsBuilderDefaultPollIntervalMinutes = 60
	smartHostsBuilderHTTPTimeout                = 20 * time.Second
	smartHostsBuilderLookupTimeout              = activeDoHLookupTimeout
	smartHostsBuilderLookupWorkers              = 24
	smartHostsBuilderMaxResolvers               = 8
	smartHostsBuilderMaxCandidates              = 16
	smartHostsBuilderMaxDomains                 = 20000
	smartHostsBuilderStateFile                  = "smart-hosts-builder-state.json"
	smartHostsBuilderSourcesDir                 = "smart-hosts-builder-sources"
	smartHostsBuilderMaxStateBytes              = 2 << 20
	smartHostsBuilderCachePopulationVersion     = 1
	smartHostsBuilderVerificationVersion        = "dns-https-access-v2-domain-catalog"
	smartHostsBuilderMaxSourceFileSize          = smartHostsMaxSourceBytes
)

type smartHostsSourceSpec struct {
	ID         string
	Repository string
	Path       string
	Format     string
}

type smartHostsBuilderSourceState struct {
	SourceID            string    `json:"source_id"`
	Repository          string    `json:"repository"`
	FilePath            string    `json:"file_path"`
	LastCommitSHA       string    `json:"last_commit_sha,omitempty"`
	ContentHash         string    `json:"content_hash,omitempty"`
	LastSuccessfulFetch time.Time `json:"last_successful_fetch,omitempty"`
	LastCheckedAt       time.Time `json:"last_checked_at,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
}

type SmartHostsBuilderSourceStatus struct {
	SourceID            string    `json:"source_id"`
	Repository          string    `json:"repository"`
	FilePath            string    `json:"file_path"`
	LastCommitSHA       string    `json:"last_commit_sha,omitempty"`
	ContentHash         string    `json:"content_hash,omitempty"`
	LastSuccessfulFetch time.Time `json:"last_successful_fetch,omitempty"`
	LastCheckedAt       time.Time `json:"last_checked_at,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
}

type SmartHostsBuilderStatus struct {
	Enabled             bool                            `json:"enabled"`
	Mode                string                          `json:"mode"`
	PollIntervalMinutes int                             `json:"poll_interval_minutes"`
	LastBuildAt         time.Time                       `json:"last_build_at,omitempty"`
	Sources             []SmartHostsBuilderSourceStatus `json:"sources"`
}

type smartHostsBuilderState struct {
	SourceCommits          map[string]string                       `json:"source_commits"`
	SourceFiles            map[string]smartHostsBuilderSourceState `json:"source_files,omitempty"`
	LastBuildFingerprint   string                                  `json:"last_build_fingerprint,omitempty"`
	LastBuildAt            time.Time                               `json:"last_build_at,omitempty"`
	DomainSources          map[string][]string                     `json:"domain_sources,omitempty"`
	CachePopulationVersion int                                     `json:"cache_population_version,omitempty"`
}

type smartHostsBuilder struct {
	dataDir string
	runtime *Runtime
	manager *smartHostsManager
	client  *http.Client

	mu      sync.Mutex
	runMu   sync.Mutex
	mode    string
	enabled bool
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	trigger chan struct{}

	// Optional test seams keep runCycle integration tests deterministic while
	// production uses the real GitHub, ActiveDoH, and Smart Hosts pipelines.
	sourceSpecsOverride    []smartHostsSourceSpec
	warmedResolversFunc    func(*Snapshot) ([]*UpstreamRuntime, error)
	discoverCandidatesFunc func(context.Context, []string, []*UpstreamRuntime) (map[string][]string, int, error)
}

func normalizeSmartHostsSourceMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", smartHostsSourceModeMultiSource:
		return smartHostsSourceModeMultiSource
	case smartHostsSourceModeRussiaFancy:
		return smartHostsSourceModeRussiaFancy
	default:
		return strings.ToLower(strings.TrimSpace(mode))
	}
}

func validSmartHostsSourceMode(mode string) bool {
	switch normalizeSmartHostsSourceMode(mode) {
	case smartHostsSourceModeMultiSource, smartHostsSourceModeRussiaFancy:
		return true
	default:
		return false
	}
}

func newSmartHostsBuilder(dataDir string, runtime *Runtime, manager *smartHostsManager, mode string) *smartHostsBuilder {
	return &smartHostsBuilder{
		dataDir: dataDir,
		runtime: runtime,
		manager: manager,
		client:  &http.Client{Timeout: smartHostsBuilderHTTPTimeout},
		mode:    normalizeSmartHostsSourceMode(mode),
		trigger: make(chan struct{}, 1),
	}
}

func (b *smartHostsBuilder) setMode(mode string) {
	if b == nil {
		return
	}
	mode = normalizeSmartHostsSourceMode(mode)
	b.mu.Lock()
	if b.mode == mode {
		b.mu.Unlock()
		return
	}
	wasEnabled := b.enabled
	cancel, done := b.cancel, b.done
	b.enabled = false
	b.cancel = nil
	b.ctx = nil
	b.done = nil
	b.mode = mode
	b.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	if wasEnabled {
		b.setEnabled(true)
	}
}

func (b *smartHostsBuilder) setEnabled(enabled bool) {
	if b == nil {
		return
	}
	if !enabled {
		b.mu.Lock()
		if !b.enabled {
			b.mu.Unlock()
			return
		}
		b.enabled = false
		cancel, done := b.cancel, b.done
		b.cancel = nil
		b.ctx = nil
		b.done = nil
		b.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if done != nil {
			<-done
		}
		return
	}

	b.mu.Lock()
	if b.enabled {
		b.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	b.ctx, b.cancel, b.enabled, b.done = ctx, cancel, true, done
	mode := b.mode
	b.mu.Unlock()
	go func() {
		defer close(done)
		b.loop(ctx, mode)
	}()
}

func (r *Runtime) syncSmartHostsLifecycle(enabled bool) {
	if r == nil {
		return
	}
	mode := smartHostsSourceModeMultiSource
	if snapshot := r.currentSnapshot(); snapshot != nil {
		mode = normalizeSmartHostsSourceMode(snapshot.cfg.SmartHostsSourceMode)
	}
	if !enabled {
		if r.smartHostsBuilder != nil {
			r.smartHostsBuilder.setEnabled(false)
		}
		if r.smartHosts != nil {
			r.smartHosts.setEnabled(false)
		}
		if r.smartHostsBuilder != nil {
			r.smartHostsBuilder.setMode(mode)
		}
		return
	}
	if r.smartHostsBuilder != nil {
		r.smartHostsBuilder.setMode(mode)
		// Clear any legacy eager cache before re-enabling Smart Hosts. On
		// initial startup this runs before DNS listeners are launched, so no
		// request can observe a full-catalog cache from the previous Builder.
		if err := r.smartHostsBuilder.prepareRuntimeCache(); err != nil {
			logLine("ERROR", "SMART_HOSTS_BUILDER cache migration failed; Smart Hosts remains disabled: %s", smartHostsSafeRefreshError(err))
			if r.smartHosts != nil {
				r.smartHosts.setEnabled(false)
			}
			return
		}
	}
	if r.smartHosts != nil {
		r.smartHosts.setEnabled(true)
	}
	if r.smartHostsBuilder != nil {
		r.smartHostsBuilder.setEnabled(true)
	}
}

func (b *smartHostsBuilder) pollInterval() time.Duration {
	minutes := smartHostsBuilderDefaultPollIntervalMinutes
	if b != nil && b.runtime != nil {
		if snapshot := b.runtime.currentSnapshot(); snapshot != nil {
			if configured := snapshot.cfg.SmartHostsSourcePollIntervalMinutes; configured >= 30 && configured <= 60 {
				minutes = configured
			}
		}
	}
	return time.Duration(minutes) * time.Minute
}

func (b *smartHostsBuilder) status() SmartHostsBuilderStatus {
	status := SmartHostsBuilderStatus{
		Mode:                smartHostsSourceModeMultiSource,
		PollIntervalMinutes: smartHostsBuilderDefaultPollIntervalMinutes,
		Sources:             []SmartHostsBuilderSourceStatus{},
	}
	if b == nil {
		return status
	}
	b.mu.Lock()
	status.Enabled = b.enabled
	status.Mode = normalizeSmartHostsSourceMode(b.mode)
	b.mu.Unlock()
	if b.runtime != nil {
		if snapshot := b.runtime.currentSnapshot(); snapshot != nil {
			if configured := snapshot.cfg.SmartHostsSourcePollIntervalMinutes; configured >= 30 && configured <= 60 {
				status.PollIntervalMinutes = configured
			}
		}
	}
	state := b.loadState()
	status.LastBuildAt = state.LastBuildAt
	for _, spec := range smartHostsBuilderSources(status.Mode) {
		source := state.SourceFiles[spec.ID]
		if source.SourceID == "" {
			source.SourceID, source.Repository, source.FilePath = spec.ID, spec.Repository, spec.Path
		}
		if source.LastCommitSHA == "" {
			source.LastCommitSHA = state.SourceCommits[spec.ID]
		}
		status.Sources = append(status.Sources, SmartHostsBuilderSourceStatus(source))
	}
	return status
}

func (b *smartHostsBuilder) loop(ctx context.Context, mode string) {
	logLine("INFO", "SMART_HOSTS_BUILDER started mode=%s poll_interval=%s", mode, b.pollInterval())
	for {
		cycleCtx, cancel := context.WithTimeout(ctx, 2*time.Hour)
		b.runCycle(cycleCtx, mode)
		cancel()

		timer := time.NewTimer(b.pollInterval())
		select {
		case <-ctx.Done():
			timer.Stop()
			logLine("INFO", "SMART_HOSTS_BUILDER stopped mode=%s", mode)
			return
		case <-b.trigger:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
		}
	}
}

// triggerNow schedules a Builder cycle after ActiveDoH has completed a
// fresh health-selection cycle. Multiple notifications are coalesced.
func (b *smartHostsBuilder) triggerNow() {
	if b == nil {
		return
	}
	// ActiveDoH can complete a selection cycle every few minutes. Use that
	// signal for the initial build and to retry candidate discovery while the
	// published catalog still contains domains without warmed endpoint IPs.
	// Once every catalog domain has at least one candidate, source updates
	// follow the configured 30-60 minute polling cadence.
	runLocked := b.runMu.TryLock()
	if runLocked {
		defer b.runMu.Unlock()
	}
	b.mu.Lock()
	enabled := b.enabled
	mode := normalizeSmartHostsSourceMode(b.mode)
	b.mu.Unlock()
	if !enabled {
		return
	}
	state := b.loadState()
	// The catalog may be published before the first DoH pool is warm. Retry
	// after ActiveDoH exposes a different warmed-resolver fingerprint, without
	// repeatedly rebuilding when the pool has not changed.
	if !state.LastBuildAt.IsZero() {
		if b.manager == nil || b.runtime == nil || !b.manager.hasSourceDomainsWithoutCandidates() {
			return
		}
		snapshot := b.runtime.currentSnapshot()
		resolvers, err := b.warmedDoHResolvers(snapshot)
		if err != nil || len(resolvers) == 0 {
			return
		}
		specs := b.sourceSpecsOverride
		if specs == nil {
			specs = smartHostsBuilderSources(mode)
		}
		fingerprint := smartHostsBuilderFingerprint(specs, state.SourceCommits, smartHostsBuilderResolverIPs(resolvers))
		if fingerprint == state.LastBuildFingerprint {
			return
		}
	}
	select {
	case b.trigger <- struct{}{}:
	default:
	}
}

func smartHostsBuilderSources(mode string) []smartHostsSourceSpec {
	if normalizeSmartHostsSourceMode(mode) == smartHostsSourceModeRussiaFancy {
		return []smartHostsSourceSpec{
			{ID: "russiafancylists-smart-hosts", Repository: "Noktomezo/RussiaFancyLists", Path: "lists/hosts/smart.hosts", Format: "hosts"},
		}
	}
	return []smartHostsSourceSpec{
		{ID: "dartraiden-hosts", Repository: "dartraiden/no-russia-hosts", Path: "hosts.txt", Format: "hosts"},
		{ID: "astracat-base-hosts", Repository: "ASTRACAT2022/host-DNS", Path: "base_hosts.txt", Format: "hosts"},
		{ID: "immalware-hosts", Repository: "ImMALWARE/dns.malw.link", Path: "hosts", Format: "hosts"},
		{ID: "immalware-domain-groups", Repository: "ImMALWARE/dns.malw.link", Path: "hosts-generator/input_domains.json", Format: "json"},
		{ID: "immalware-domains", Repository: "ImMALWARE/dns.malw.link", Path: "lists/domains.txt", Format: "domains"},
		{ID: "immalware-root-domains", Repository: "ImMALWARE/dns.malw.link", Path: "lists/domains_with_subdomains.txt", Format: "domains"},
		{ID: "geohidedns-hosts", Repository: "Internet-Helper/GeoHideDNS", Path: "hosts/hosts", Format: "hosts"},
		{ID: "geohidedns-domains", Repository: "Internet-Helper/GeoHideDNS", Path: "lists/domains.txt", Format: "domains"},
	}
}

func (b *smartHostsBuilder) statePath() string {
	return filepath.Join(b.dataDir, smartHostsBuilderStateFile)
}

func (b *smartHostsBuilder) sourceSnapshotPath(id string) string {
	return filepath.Join(b.dataDir, smartHostsBuilderSourcesDir, id+".txt")
}

func (b *smartHostsBuilder) loadState() smartHostsBuilderState {
	state := smartHostsBuilderState{SourceCommits: map[string]string{}, SourceFiles: map[string]smartHostsBuilderSourceState{}, DomainSources: map[string][]string{}}
	data, err := readRegularPluginFileNoFollow(b.statePath(), smartHostsBuilderMaxStateBytes)
	if err != nil {
		return state
	}
	if err := json.Unmarshal(data, &state); err != nil {
		logLine("WARN", "SMART_HOSTS_BUILDER state rejected; source checks will be initialized again")
		return smartHostsBuilderState{SourceCommits: map[string]string{}, DomainSources: map[string][]string{}}
	}
	if state.SourceCommits == nil {
		state.SourceCommits = map[string]string{}
	}
	if state.DomainSources == nil {
		state.DomainSources = map[string][]string{}
	}
	if state.SourceFiles == nil {
		state.SourceFiles = map[string]smartHostsBuilderSourceState{}
	}
	return state
}

func (b *smartHostsBuilder) saveState(state smartHostsBuilderState) error {
	if state.SourceCommits == nil {
		state.SourceCommits = map[string]string{}
	}
	if state.SourceFiles == nil {
		state.SourceFiles = map[string]smartHostsBuilderSourceState{}
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode builder state: %w", err)
	}
	if len(data) > smartHostsBuilderMaxStateBytes {
		return fmt.Errorf("builder state exceeds %d bytes", smartHostsBuilderMaxStateBytes)
	}
	if err := writeAtomicFile(b.statePath(), append(data, '\n'), 0600); err != nil {
		return fmt.Errorf("persist builder state: %w", err)
	}
	return nil
}

func (b *smartHostsBuilder) warmedDoHResolvers(snapshot *Snapshot) ([]*UpstreamRuntime, error) {
	if b != nil && b.warmedResolversFunc != nil {
		return b.warmedResolversFunc(snapshot)
	}
	if b == nil || b.runtime == nil {
		return nil, errors.New("runtime is unavailable")
	}
	return b.runtime.smartHostsWarmedDoHResolvers(snapshot)
}

func (b *smartHostsBuilder) discoverDomainCandidates(ctx context.Context, domains []string, resolvers []*UpstreamRuntime) (map[string][]string, int, error) {
	if b != nil && b.discoverCandidatesFunc != nil {
		return b.discoverCandidatesFunc(ctx, domains, resolvers)
	}
	return b.discoverCandidates(ctx, domains, resolvers)
}

// prepareRuntimeCache applies the one-time cache migration synchronously
// before DNS listeners are started or Smart Hosts is re-enabled.
func (b *smartHostsBuilder) prepareRuntimeCache() error {
	if b == nil {
		return errors.New("smart hosts Builder migration is unavailable")
	}
	state := b.loadState()
	return b.migrateLegacyRuntimeCache(&state)
}

// migrateLegacyRuntimeCache recognizes Builder state created before
// source/cache separation. Older builds eagerly copied every verified pair to
// smart-hosts-cache.txt; clear that generated cache once while keeping source.
func (b *smartHostsBuilder) migrateLegacyRuntimeCache(state *smartHostsBuilderState) error {
	if b == nil || b.manager == nil || state == nil {
		return errors.New("smart hosts Builder migration is unavailable")
	}
	if state.CachePopulationVersion >= smartHostsBuilderCachePopulationVersion {
		return nil
	}
	if state.LastBuildFingerprint == "" && state.LastBuildAt.IsZero() &&
		len(state.SourceCommits) == 0 && len(state.SourceFiles) == 0 {
		// There is no sign that Builder has ever imported sources. Preserve a
		// legacy on-demand cache from v3.1.x and mark the new semantics.
		state.CachePopulationVersion = smartHostsBuilderCachePopulationVersion
		return b.saveState(*state)
	}
	if err := b.manager.clearLegacyBuilderCache(); err != nil {
		return err
	}
	state.CachePopulationVersion = smartHostsBuilderCachePopulationVersion
	return b.saveState(*state)
}

// smartHostsBuilderSnapshotMatches ignores harmless runtime snapshot replacements
// while rejecting changes that can invalidate the verified Builder result.
func smartHostsBuilderSnapshotMatches(start, current *Snapshot, mode string) bool {
	if start == nil || current == nil {
		return false
	}
	if !start.cfg.SmartHostsEnabled || !current.cfg.SmartHostsEnabled {
		return false
	}
	normalizedMode := normalizeSmartHostsSourceMode(mode)
	if normalizeSmartHostsSourceMode(start.cfg.SmartHostsSourceMode) != normalizedMode ||
		normalizeSmartHostsSourceMode(current.cfg.SmartHostsSourceMode) != normalizedMode {
		return false
	}
	startGroups, startErr := json.Marshal(start.cfg.Groups)
	currentGroups, currentErr := json.Marshal(current.cfg.Groups)
	if startErr != nil || currentErr != nil || !bytes.Equal(startGroups, currentGroups) {
		return false
	}
	return start.activeDoHGeneration == current.activeDoHGeneration &&
		start.cfg.DoHTimeoutSeconds == current.cfg.DoHTimeoutSeconds
}

func (b *smartHostsBuilder) runCycle(ctx context.Context, mode string) {
	if b == nil {
		return
	}
	b.runMu.Lock()
	defer b.runMu.Unlock()
	if b.runtime == nil || b.manager == nil {
		return
	}
	snapshot := b.runtime.currentSnapshot()
	if snapshot == nil || !snapshot.cfg.SmartHostsEnabled {
		return
	}
	if normalizeSmartHostsSourceMode(snapshot.cfg.SmartHostsSourceMode) != normalizeSmartHostsSourceMode(mode) {
		return
	}

	// Do not start a Builder cycle until ActiveDoH has published a current,
	// completed health/selection cycle and at least one admitted DoH endpoint
	// has a verified public IPv4. In particular, do not checkpoint or publish
	// a sentinel-only Source just because the plugin was enabled before the
	// DoH pool finished warming.
	resolvers, resolverErr := b.warmedDoHResolvers(snapshot)
	if resolverErr != nil || len(resolvers) == 0 {
		logLine("INFO", "SMART_HOSTS_BUILDER waiting for ready ActiveDoH DoH pool; Source and Runtime cache remain unchanged")
		return
	}
	resolverIPs := smartHostsBuilderResolverIPs(resolvers)
	if len(resolverIPs) == 0 {
		logLine("INFO", "SMART_HOSTS_BUILDER waiting for a verified public IPv4 in the ActiveDoH DoH pool")
		return
	}

	state := b.loadState()
	if err := b.migrateLegacyRuntimeCache(&state); err != nil {
		logLine("WARN", "SMART_HOSTS_BUILDER cache migration failed: %s", smartHostsSafeRefreshError(err))
		return
	}
	specs := b.sourceSpecsOverride
	if specs == nil {
		specs = smartHostsBuilderSources(mode)
	}
	if len(specs) == 0 {
		return
	}
	if err := os.MkdirAll(filepath.Join(b.dataDir, smartHostsBuilderSourcesDir), 0700); err != nil {
		logLine("WARN", "SMART_HOSTS_BUILDER source directory unavailable")
		return
	}

	rawByID := make(map[string][]byte, len(specs))
	for _, spec := range specs {
		if ctx.Err() != nil {
			return
		}
		previous := state.SourceFiles[spec.ID]
		previous.SourceID, previous.Repository, previous.FilePath = spec.ID, spec.Repository, spec.Path
		if previous.LastCommitSHA == "" {
			previous.LastCommitSHA = state.SourceCommits[spec.ID]
		}
		raw, commit, fetched, err := b.refreshSource(ctx, spec, previous.LastCommitSHA, previous.ContentHash)
		checkedAt := time.Now().UTC()
		previous.LastCheckedAt = checkedAt
		if err != nil {
			previous.LastError = smartHostsSafeRefreshError(err)
			state.SourceFiles[spec.ID] = previous
			logLine("WARN", "SMART_HOSTS_BUILDER source skipped id=%s error=%s", spec.ID, previous.LastError)
			if cached, readErr := readRegularPluginFileNoFollow(b.sourceSnapshotPath(spec.ID), smartHostsBuilderMaxSourceFileSize); readErr == nil {
				if smartHostsSnapshotMatchesContentHash(cached, previous.ContentHash, spec.Format) {
					rawByID[spec.ID] = cached
				} else {
					previous.LastError = "source snapshot integrity check failed"
					state.SourceFiles[spec.ID] = previous
				}
			}
			continue
		}
		previous.LastCommitSHA = commit
		previous.ContentHash = smartHostsContentHash(raw)
		if fetched {
			previous.LastSuccessfulFetch = checkedAt
		}
		previous.LastError = ""
		state.SourceFiles[spec.ID] = previous
		state.SourceCommits[spec.ID] = commit
		rawByID[spec.ID] = raw
	}

	domainSources := make(map[string]map[string]struct{})
	parsedSourceIDs := make(map[string]bool, len(specs))
	for _, spec := range specs {
		raw := rawByID[spec.ID]
		if len(raw) == 0 {
			continue
		}
		domains, err := parseSmartHostsImportedDomains(raw, spec.Format)
		if err != nil {
			entry := state.SourceFiles[spec.ID]
			entry.LastError = "source format validation failed"
			state.SourceFiles[spec.ID] = entry
			logLine("WARN", "SMART_HOSTS_BUILDER cached source parse failed id=%s", spec.ID)
			continue
		}
		parsedSourceIDs[spec.ID] = true
		for _, domain := range domains {
			if domainSources[domain] == nil {
				domainSources[domain] = map[string]struct{}{}
			}
			domainSources[domain][spec.ID] = struct{}{}
		}
	}
	for sourceID, count := range smartHostsBuilderRestoreUnavailableDomains(domainSources, state.DomainSources, specs, parsedSourceIDs) {
		logLine("INFO", "SMART_HOSTS_BUILDER retained last-known domains for unavailable source id=%s domains=%d", sourceID, count)
	}
	if err := b.saveState(state); err != nil {
		logLine("WARN", "SMART_HOSTS_BUILDER source checkpoint update failed: %s", smartHostsSafeRefreshError(err))
		return
	}
	if len(rawByID) == 0 {
		logLine("WARN", "SMART_HOSTS_BUILDER no source files are currently available; previous database retained")
		return
	}
	if len(domainSources) == 0 {
		logLine("WARN", "SMART_HOSTS_BUILDER source catalog contains no valid domains; previous database retained")
		return
	}
	if len(domainSources) > smartHostsBuilderMaxDomains {
		logLine("WARN", "SMART_HOSTS_BUILDER domain limit exceeded domains=%d limit=%d", len(domainSources), smartHostsBuilderMaxDomains)
		return
	}

	domains := make([]string, 0, len(domainSources))
	provenance := make(map[string][]string, len(domainSources))
	for domain, sources := range domainSources {
		domains = append(domains, domain)
		for source := range sources {
			provenance[domain] = append(provenance[domain], source)
		}
		sort.Strings(provenance[domain])
	}
	sort.Strings(domains)
	// Source fetching can take time. Revalidate readiness immediately before
	// starting domain prewarm so a pool that went stale during import cannot
	// turn a temporary outage into a newly published all-sentinel catalog.
	prewarmSnapshot := b.runtime.currentSnapshot()
	if !smartHostsBuilderSnapshotMatches(snapshot, prewarmSnapshot, mode) {
		logLine("INFO", "SMART_HOSTS_BUILDER build deferred because Runtime configuration changed before prewarm")
		return
	}
	resolvers, resolverErr = b.warmedDoHResolvers(prewarmSnapshot)
	if resolverErr != nil || len(resolvers) == 0 {
		logLine("INFO", "SMART_HOSTS_BUILDER build deferred because the ActiveDoH DoH pool is no longer ready; previous Source remains active")
		return
	}
	resolverIPs = smartHostsBuilderResolverIPs(resolvers)
	if len(resolverIPs) == 0 {
		logLine("INFO", "SMART_HOSTS_BUILDER build deferred because the ready DoH pool has no verified public IPv4; previous Source remains active")
		return
	}
	fingerprint := smartHostsBuilderFingerprint(specs, state.SourceCommits, resolverIPs)
	managerStatus := b.manager.status()
	if fingerprint == state.LastBuildFingerprint && managerStatus.SourceDomains == len(domains) {
		logLine("INFO", "SMART_HOSTS_BUILDER sources and warmed DoH endpoints unchanged; full DNS verification skipped domains=%d", len(domains))
		return
	}

	verified := make(map[string][]string)
	checkedPairs := 0
	if len(resolvers) > 0 {
		var discoveryErr error
		verified, checkedPairs, discoveryErr = b.discoverDomainCandidates(ctx, domains, resolvers)
		if discoveryErr != nil {
			logLine("WARN", "SMART_HOSTS_BUILDER DNS verification through warmed DoH failed: %s", smartHostsSafeRefreshError(discoveryErr))
			return
		}
	} else {
		logLine("INFO", "SMART_HOSTS_BUILDER skipping DoH prewarm; all catalog domains will be published without candidates")
	}
	latestSnapshot := b.runtime.currentSnapshot()
	if !smartHostsBuilderSnapshotMatches(snapshot, latestSnapshot, mode) || ctx.Err() != nil {
		logLine("INFO", "SMART_HOSTS_BUILDER build discarded because runtime configuration changed")
		return
	}
	// A selection can be withdrawn or replaced while the parallel domain
	// probes are running. Publish only if the DoH pool is still ready and the
	// endpoint fingerprint is the same pool that performed this prewarm.
	latestResolvers, latestResolverErr := b.warmedDoHResolvers(latestSnapshot)
	if latestResolverErr != nil || len(latestResolvers) == 0 {
		logLine("INFO", "SMART_HOSTS_BUILDER build discarded because the ActiveDoH DoH pool became unavailable during prewarm")
		return
	}
	latestResolverIPs := smartHostsBuilderResolverIPs(latestResolvers)
	if len(latestResolverIPs) == 0 ||
		smartHostsBuilderFingerprint(specs, state.SourceCommits, latestResolverIPs) != fingerprint {
		logLine("INFO", "SMART_HOSTS_BUILDER build discarded because the ready DoH pool changed during prewarm")
		return
	}

	// The catalog is authoritative for domain membership. Successful prewarm
	// results enrich its entries; domains with no usable endpoint remain present
	// with an empty candidate set and are serialized using the 0.0.0.0 sentinel.
	catalogCandidates := smartHostsBuilderCatalogCandidates(domains, verified)
	raw := serializeSmartHostsBuilderSource(catalogCandidates)
	if len(raw) == 0 || len(raw) > smartHostsMaxSourceBytes {
		logLine("WARN", "SMART_HOSTS_BUILDER generated source size invalid bytes=%d", len(raw))
		return
	}
	parsed, err := parseSmartHostsSource(raw)
	if err != nil {
		logLine("WARN", "SMART_HOSTS_BUILDER generated source rejected: %s", smartHostsSafeRefreshError(err))
		return
	}
	if err := b.manager.publishVerifiedSource(ctx, parsed, raw, catalogCandidates); err != nil {
		logLine("WARN", "SMART_HOSTS_BUILDER publication failed: %s", smartHostsSafeRefreshError(err))
		return
	}

	state.LastBuildFingerprint = fingerprint
	state.LastBuildAt = time.Now().UTC()
	state.CachePopulationVersion = smartHostsBuilderCachePopulationVersion
	state.DomainSources = provenance
	if err := b.saveState(state); err != nil {
		logLine("WARN", "SMART_HOSTS_BUILDER could not persist successful-build metadata: %s", smartHostsSafeRefreshError(err))
		return
	}
	verifiedDomains := 0
	for _, addresses := range catalogCandidates {
		if len(addresses) > 0 {
			verifiedDomains++
		}
	}
	logLine("INFO", "SMART_HOSTS_BUILDER published domains=%d warmed_domains=%d verified_pairs=%d checked_pairs=%d resolvers=%d mode=%s",
		len(domains), verifiedDomains, smartHostsCacheAddressCount(catalogCandidates), checkedPairs, len(resolvers), mode)
}

// smartHostsBuilderRestoreUnavailableDomains retains the last successful
// provenance for sources that could not be fetched or parsed during this cycle.
// A temporary outage or damaged local snapshot must not look like an intentional
// deletion of all domains supplied by that source.
func smartHostsBuilderRestoreUnavailableDomains(
	current map[string]map[string]struct{},
	previous map[string][]string,
	specs []smartHostsSourceSpec,
	parsed map[string]bool,
) map[string]int {
	restored := make(map[string]int)
	for _, spec := range specs {
		if parsed[spec.ID] {
			continue
		}
		for domain, sourceIDs := range previous {
			for _, sourceID := range sourceIDs {
				if sourceID != spec.ID {
					continue
				}
				if current[domain] == nil {
					current[domain] = make(map[string]struct{})
				}
				current[domain][spec.ID] = struct{}{}
				restored[spec.ID]++
				break
			}
		}
	}
	return restored
}

func smartHostsContentHash(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// smartHostsSnapshotMatchesContentHash accepts a persisted source snapshot only
// when its bytes match the checkpoint hash and its declared format still parses.
// Missing hashes are treated as untrusted legacy state and force a re-fetch.
func smartHostsSnapshotMatchesContentHash(data []byte, expectedHash, format string) bool {
	expectedHash = strings.ToLower(strings.TrimSpace(expectedHash))
	if len(data) == 0 || expectedHash == "" || smartHostsContentHash(data) != expectedHash {
		return false
	}
	_, err := parseSmartHostsImportedDomains(data, format)
	return err == nil
}

func (b *smartHostsBuilder) refreshSource(ctx context.Context, spec smartHostsSourceSpec, previousCommit, previousContentHash string) ([]byte, string, bool, error) {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/commits?path=%s&per_page=1", spec.Repository, url.QueryEscape(spec.Path))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, "", false, err
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("User-Agent", activeDoHUserAgent)
	response, err := b.client.Do(request)
	if err != nil {
		return nil, "", false, err
	}
	commitBody, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	_ = response.Body.Close()
	if readErr != nil {
		return nil, "", false, readErr
	}
	if response.StatusCode != http.StatusOK {
		return nil, "", false, fmt.Errorf("GitHub commit lookup returned HTTP %d", response.StatusCode)
	}
	var commits []struct {
		SHA string `json:"sha"`
	}
	if err := json.Unmarshal(commitBody, &commits); err != nil || len(commits) == 0 || strings.TrimSpace(commits[0].SHA) == "" {
		return nil, "", false, errors.New("GitHub commit lookup returned no usable commit")
	}
	commit := commits[0].SHA
	snapshotPath := b.sourceSnapshotPath(spec.ID)
	cached, cacheErr := readRegularPluginFileNoFollow(snapshotPath, smartHostsBuilderMaxSourceFileSize)
	if commit == previousCommit && cacheErr == nil &&
		smartHostsSnapshotMatchesContentHash(cached, previousContentHash, spec.Format) {
		return cached, commit, false, nil
	}

	rawURL := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s/%s", spec.Repository, commit, spec.Path)
	rawRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", false, err
	}
	rawRequest.Header.Set("User-Agent", activeDoHUserAgent)
	rawResponse, err := b.client.Do(rawRequest)
	if err != nil {
		return nil, "", false, err
	}
	data, readErr := io.ReadAll(io.LimitReader(rawResponse.Body, smartHostsBuilderMaxSourceFileSize+1))
	_ = rawResponse.Body.Close()
	if readErr != nil {
		return nil, "", false, readErr
	}
	if rawResponse.StatusCode != http.StatusOK {
		return nil, "", false, fmt.Errorf("GitHub source download returned HTTP %d", rawResponse.StatusCode)
	}
	if len(data) == 0 || len(data) > smartHostsBuilderMaxSourceFileSize {
		return nil, "", false, fmt.Errorf("source size must be between 1 and %d bytes", smartHostsBuilderMaxSourceFileSize)
	}
	if _, err := parseSmartHostsImportedDomains(data, spec.Format); err != nil {
		return nil, "", false, fmt.Errorf("source format validation failed")
	}
	if err := writeAtomicFile(snapshotPath, data, 0600); err != nil {
		return nil, "", false, fmt.Errorf("persist source snapshot: %w", err)
	}
	return data, commit, true, nil
}

func smartHostsBuilderFingerprint(specs []smartHostsSourceSpec, commits map[string]string, resolverIPs ...map[string]string) string {
	ids := make([]string, 0, len(specs))
	for _, spec := range specs {
		ids = append(ids, spec.ID)
	}
	sort.Strings(ids)
	var canonical strings.Builder
	canonical.WriteString("verification-version=")
	canonical.WriteString(smartHostsBuilderVerificationVersion)
	canonical.WriteByte('\n')
	for _, id := range ids {
		canonical.WriteString(id)
		canonical.WriteByte('=')
		canonical.WriteString(commits[id])
		canonical.WriteByte('\n')
	}
	if len(resolverIPs) > 0 {
		resolverIDs := make([]string, 0, len(resolverIPs[0]))
		for id := range resolverIPs[0] {
			resolverIDs = append(resolverIDs, id)
		}
		sort.Strings(resolverIDs)
		for _, id := range resolverIDs {
			canonical.WriteString("resolver:")
			canonical.WriteString(id)
			canonical.WriteByte('=')
			canonical.WriteString(resolverIPs[0][id])
			canonical.WriteByte('\n')
		}
	}
	sum := sha256.Sum256([]byte(canonical.String()))
	return hex.EncodeToString(sum[:])
}

func smartHostsBuilderResolverIPs(resolvers []*UpstreamRuntime) map[string]string {
	ips := make(map[string]string, len(resolvers))
	for _, upstream := range resolvers {
		if upstream == nil || upstream.cfg.ID == "" {
			continue
		}
		if ip := smartHostsDoHSelectedIPv4(upstream); ip != "" {
			ips[upstream.cfg.ID] = ip
		}
	}
	return ips
}

// smartHostsDoHSelectedIPv4 returns the selected public IPv4 of the DoH endpoint
// only when the exact address has a successful endpoint-specific probe.
func smartHostsDoHSelectedIPv4(upstream *UpstreamRuntime) string {
	if upstream == nil || upstream.bootstrap == nil {
		return ""
	}
	status := upstream.bootstrap.status()
	ip := net.ParseIP(strings.TrimSpace(status.SelectedIP)).To4()
	if ip == nil || !isPublicSmartHostsIPv4(ip.String()) || len(status.LastProbe) == 0 {
		return ""
	}
	for _, probe := range status.LastProbe {
		probeIP := net.ParseIP(strings.TrimSpace(probe.IP)).To4()
		if probeIP != nil && probeIP.Equal(ip) && probe.Result == "ok" {
			return ip.String()
		}
	}
	return ""
}

func parseSmartHostsImportedDomains(data []byte, format string) ([]string, error) {
	if len(data) == 0 || len(data) > smartHostsBuilderMaxSourceFileSize {
		return nil, errors.New("invalid source size")
	}
	set := make(map[string]struct{})
	add := func(raw string) {
		value := strings.TrimSpace(raw)
		value = strings.TrimSuffix(value, ".")
		value = strings.TrimPrefix(value, "+.")
		value = strings.TrimPrefix(value, "*.")
		value = strings.TrimPrefix(value, ".")
		domain := normalizeDomain(value)
		if !validDNSHostname(domain) || net.ParseIP(domain) != nil {
			return
		}
		if domain == "localhost" || strings.HasSuffix(domain, ".localhost") || domain == "broadcasthost" {
			return
		}
		set[domain] = struct{}{}
	}
	switch format {
	case "json":
		var groups []struct {
			Domains json.RawMessage `json:"domains"`
		}
		if err := json.Unmarshal(data, &groups); err != nil {
			return nil, fmt.Errorf("decode domain-group JSON: %w", err)
		}
		for _, group := range groups {
			var domains []string
			if err := json.Unmarshal(group.Domains, &domains); err == nil {
				for _, domain := range domains {
					add(domain)
				}
				continue
			}
			var domain string
			if err := json.Unmarshal(group.Domains, &domain); err == nil {
				add(domain)
			}
		}
	case "domains", "hosts":
		scanner := newSmartHostsSourceScanner(data)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
				continue
			}
			if comment := strings.IndexByte(line, '#'); comment >= 0 {
				line = strings.TrimSpace(line[:comment])
			}
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if format == "domains" {
				for _, field := range fields {
					add(field)
				}
				continue
			}
			first := strings.Trim(fields[0], "[]")
			if net.ParseIP(first) != nil {
				// Hosts-file IPs are source-format fields only. Builder imports
				// the hostnames regardless of whether the source maps them to a
				// public, private, loopback, sinkhole, or IPv6 address.
				for _, field := range fields[1:] {
					add(field)
				}
			} else {
				for _, field := range fields {
					add(field)
				}
			}
		}
		if err := scanner.Err(); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported source format %q", format)
	}
	if len(set) == 0 {
		return nil, errors.New("source contains no valid domains")
	}
	if len(set) > smartHostsMaxDomains {
		return nil, fmt.Errorf("source exceeds %d domains", smartHostsMaxDomains)
	}
	out := make([]string, 0, len(set))
	for domain := range set {
		out = append(out, domain)
	}
	sort.Strings(out)
	return out, nil
}

// newSmartHostsSourceScanner keeps the importer line parser independent of the
// stricter IP+hostname parser used for the final Smart Hosts source.
func newSmartHostsSourceScanner(data []byte) *bufio.Scanner {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 64<<10)
	return scanner
}

func (r *Runtime) smartHostsWarmedDoHResolvers(snapshot *Snapshot) ([]*UpstreamRuntime, error) {
	if r == nil || snapshot == nil || r.activeDoHSelector == nil {
		return nil, errors.New("ActiveDoH is not initialized")
	}
	selection, ok := r.activeDoHSelector.Current(time.Now())
	if !ok {
		return nil, errors.New("no fresh ActiveDoH selection")
	}
	if selection.Candidate.ConfigGeneration != snapshot.activeDoHGeneration {
		return nil, errors.New("ActiveDoH selection belongs to an older configuration")
	}
	results, selectedID, generation := r.smartDNSCycle.load()
	if len(results) == 0 || generation != selection.Generation || selectedID != selection.Candidate.ServerID {
		return nil, errors.New("no matching completed ActiveDoH probe cycle")
	}

	health := make(map[string]smartHostsBuilderResolverHealth)
	for _, result := range results {
		entry := health[result.ServerID]
		if result.Required {
			entry.required++
			if result.Success {
				entry.requiredPassed++
			}
		}
		health[result.ServerID] = entry
	}
	ids := smartHostsBuilderResolverIDs(health, selectedID)
	sort.Strings(ids)
	sort.SliceStable(ids, func(i, j int) bool {
		if ids[i] == selectedID && ids[j] != selectedID {
			return true
		}
		if ids[j] == selectedID && ids[i] != selectedID {
			return false
		}
		return ids[i] < ids[j]
	})
	if len(ids) > smartHostsBuilderMaxResolvers {
		ids = ids[:smartHostsBuilderMaxResolvers]
	}
	resolvers := make([]*UpstreamRuntime, 0, len(ids))
	for _, id := range ids {
		upstream := snapshot.upstreams[id]
		if upstream == nil || upstream.bootstrap == nil || upstream.client == nil {
			continue
		}
		status := upstream.bootstrap.status()
		// ResolvedAt describes when bootstrap DNS last refreshed the endpoint
		// address list; it is not the freshness of the DoH health proof. The
		// matching ActiveDoH selection + completed SmartDNS probe cycle above
		// is the current health proof. Requiring a recent DNS refresh here
		// incorrectly drops a still-healthy selected endpoint after the
		// bootstrap cache's normal refresh interval, leaving Builder with
		// zero resolvers indefinitely.
		if status.ResolvedAt.IsZero() || smartHostsDoHSelectedIPv4(upstream) == "" {
			continue
		}
		resolvers = append(resolvers, upstream)
	}
	if len(resolvers) == 0 {
		return nil, errors.New("no healthy DoH resolvers available")
	}
	return resolvers, nil
}

type smartHostsBuilderResolverHealth struct {
	required       int
	requiredPassed int
}

// smartHostsBuilderResolverIDs keeps the currently selected ActiveDoH endpoint
// eligible during the selector's intentional transient-failure hold. The
// Builder still verifies every domain independently through DoH and pinned
// HTTPS/SNI before publishing an address. Non-selected resolvers must pass all
// required checks before they can be used for prewarming.
func smartHostsBuilderResolverIDs(health map[string]smartHostsBuilderResolverHealth, selectedID string) []string {
	ids := make([]string, 0, len(health))
	for id, entry := range health {
		if id == selectedID || (entry.required > 0 && entry.required == entry.requiredPassed) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	sort.SliceStable(ids, func(i, j int) bool {
		if ids[i] == selectedID && ids[j] != selectedID {
			return true
		}
		if ids[j] == selectedID && ids[i] != selectedID {
			return false
		}
		return ids[i] < ids[j]
	})
	if len(ids) > smartHostsBuilderMaxResolvers {
		ids = ids[:smartHostsBuilderMaxResolvers]
	}
	return ids
}

type smartHostsBuilderLookupJob struct {
	domain   string
	upstream *UpstreamRuntime
}

func (b *smartHostsBuilder) discoverCandidates(ctx context.Context, domains []string, resolvers []*UpstreamRuntime) (map[string][]string, int, error) {
	jobs := make(chan smartHostsBuilderLookupJob)
	var wg sync.WaitGroup
	var mu sync.Mutex
	found := make(map[string]map[string]time.Duration, len(domains))
	checkedPairs := 0
	workerCount := smartHostsBuilderLookupWorkers
	if total := len(domains) * len(resolvers); workerCount > total {
		workerCount = total
	}
	if workerCount == 0 {
		return nil, 0, errors.New("no warmed DoH lookup jobs")
	}
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				serverIP, latency, ok := lookupSmartHostsDomainViaDoH(ctx, b.runtime, job.upstream, job.domain)
				mu.Lock()
				checkedPairs++
				if ok {
					if found[job.domain] == nil {
						found[job.domain] = map[string]time.Duration{}
					}
					previous, exists := found[job.domain][serverIP]
					if !exists || latency < previous {
						found[job.domain][serverIP] = latency
					}
				}
				mu.Unlock()
			}
		}()
	}
send:
	for _, domain := range domains {
		for _, upstream := range resolvers {
			select {
			case jobs <- smartHostsBuilderLookupJob{domain: domain, upstream: upstream}:
			case <-ctx.Done():
				break send
			}
		}
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() != nil {
		return nil, checkedPairs, ctx.Err()
	}

	verified := make(map[string][]string, len(found))
	for domain, servers := range found {
		type serverResult struct {
			ip      string
			latency time.Duration
		}
		entries := make([]serverResult, 0, len(servers))
		for ip, latency := range servers {
			entries = append(entries, serverResult{ip: ip, latency: latency})
		}
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].latency == entries[j].latency {
				return entries[i].ip < entries[j].ip
			}
			return entries[i].latency < entries[j].latency
		})
		if len(entries) > smartHostsBuilderMaxCandidates {
			entries = entries[:smartHostsBuilderMaxCandidates]
		}
		for _, entry := range entries {
			verified[domain] = append(verified[domain], entry.ip)
		}
	}
	return verified, checkedPairs, nil
}

// lookupSmartHostsDomainEndpointViaDoH verifies the DNS response and returns
// the actual remote IPv4 endpoint used by the DoH HTTP connection, plus the
// target domain's A records for the independent HTTPS/SNI access check.
func lookupSmartHostsDomainEndpointViaDoH(ctx context.Context, runtime *Runtime, upstream *UpstreamRuntime, domain string) (string, []string, time.Duration, bool) {
	if runtime == nil || upstream == nil || upstream.client == nil {
		return "", nil, 0, false
	}
	query := makeDNSQuery(domain, 1)
	queryCtx, cancel := context.WithTimeout(ctx, smartHostsBuilderLookupTimeout)
	defer cancel()

	var remoteMu sync.Mutex
	remoteAddress := ""
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn == nil || info.Conn.RemoteAddr() == nil {
				return
			}
			remoteMu.Lock()
			remoteAddress = info.Conn.RemoteAddr().String()
			remoteMu.Unlock()
		},
	}
	queryCtx = httptrace.WithClientTrace(queryCtx, trace)
	started := time.Now()
	response, source, err := runtime.queryVia(queryCtx, upstream, query)
	latency := time.Since(started)
	if err != nil || validateDNSResponse(query, response, source) != nil ||
		dnsRCode(response) != 0 || dnsTruncated(response) {
		return "", nil, latency, false
	}
	records, err := parseActiveDoHAddressRecords(response, 1)
	if err != nil || len(records) == 0 {
		return "", nil, latency, false
	}

	remoteMu.Lock()
	rawRemote := remoteAddress
	remoteMu.Unlock()
	host, _, splitErr := net.SplitHostPort(rawRemote)
	if splitErr != nil {
		host = strings.TrimSpace(rawRemote)
	}
	serverIP := net.ParseIP(strings.Trim(host, "[]")).To4()
	if serverIP == nil || !isPublicSmartHostsIPv4(serverIP.String()) {
		return "", nil, latency, false
	}
	return serverIP.String(), records, latency, true
}

// probeSmartHostsTargetAccessRecords checks the target site's A records using
// pinned HTTPS with the original Host/SNI. It is intentionally called only
// after the DoH endpoint IP has been matched to the candidate being rechecked.
func probeSmartHostsTargetAccessRecords(
	ctx context.Context,
	domain string,
	records []string,
	probe func(context.Context, string, string) error,
) error {
	if probe == nil {
		return errors.New("target HTTPS probe is unavailable")
	}
	for index, rawTargetIP := range records {
		if index >= activeDoHMaxWebsiteIPs {
			break
		}
		targetIP := net.ParseIP(rawTargetIP).To4()
		if targetIP == nil || !isPublicSmartHostsIPv4(targetIP.String()) {
			continue
		}
		if err := probe(ctx, targetIP.String(), domain); err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return errors.New("target domain has no reachable public HTTPS A endpoint")
}

// lookupSmartHostsDomainViaDoH is the Builder's full candidate discovery
// check: the actual DoH endpoint IP is identified first, then the domain's
// public A records are used only for the pinned HTTPS/SNI access check.
func lookupSmartHostsDomainViaDoH(ctx context.Context, runtime *Runtime, upstream *UpstreamRuntime, domain string) (string, time.Duration, bool) {
	started := time.Now()
	serverIP, records, _, ok := lookupSmartHostsDomainEndpointViaDoH(ctx, runtime, upstream, domain)
	if !ok {
		return "", time.Since(started), false
	}
	if err := probeSmartHostsTargetAccessRecords(ctx, domain, records, runtime.probeSmartHostsTargetAccess); err != nil {
		return "", time.Since(started), false
	}
	return serverIP, time.Since(started), true
}

// probeSmartHostsDoH revalidates a stored domain/server-IP pair against all
// recently warmed resolvers concurrently. Non-matching endpoints are discarded
// immediately, without spending the HTTPS budget on the target website.
func (r *Runtime) probeSmartHostsDoH(ctx context.Context, serverIP, domain string) error {
	if r == nil {
		return errors.New("runtime is unavailable")
	}
	snapshot := r.currentSnapshot()
	if snapshot == nil || !snapshot.cfg.SmartHostsEnabled {
		return errors.New("smart hosts is disabled")
	}
	resolvers, err := r.smartHostsWarmedDoHResolvers(snapshot)
	if err != nil {
		return err
	}
	return probeSmartHostsDoHWithResolvers(ctx, r, serverIP, domain, resolvers, r.probeSmartHostsTargetAccess)
}

// lookupSmartHostsDomainEndpointViaPinnedDoH revalidates the exact endpoint
// IP recorded by Builder. The configured DoH URL supplies the TLS hostname/SNI;
// dialing is pinned to serverIP so a changed bootstrap selection or a different
// address in a multi-A endpoint cannot make a still-valid Source candidate
// permanently unverifiable. The actual RemoteAddr is still captured and checked.
func lookupSmartHostsDomainEndpointViaPinnedDoH(
	ctx context.Context,
	runtime *Runtime,
	upstream *UpstreamRuntime,
	serverIP string,
	domain string,
) (string, []string, time.Duration, bool) {
	if runtime == nil || upstream == nil {
		return "", nil, 0, false
	}
	endpointIP := net.ParseIP(strings.TrimSpace(serverIP)).To4()
	if endpointIP == nil || !isPublicSmartHostsIPv4(endpointIP.String()) {
		return "", nil, 0, false
	}
	endpoint, err := url.Parse(strings.TrimSpace(upstream.cfg.URL))
	if err != nil || !strings.EqualFold(endpoint.Scheme, "https") || endpoint.Hostname() == "" || endpoint.User != nil {
		return "", nil, 0, false
	}
	client := runtime.smartHostsDoHProbeClient(endpointIP.String(), endpoint.Hostname(), smartHostsBuilderLookupTimeout)
	if client == nil {
		return "", nil, 0, false
	}
	defer client.CloseIdleConnections()

	// Do not attach the bootstrap resolver to this one-off client: retries must
	// never silently redirect the probe to a different endpoint IP.
	pinnedUpstream := &UpstreamRuntime{cfg: upstream.cfg, client: client}
	resolvedIP, records, latency, ok := lookupSmartHostsDomainEndpointViaDoH(ctx, runtime, pinnedUpstream, domain)
	if !ok || resolvedIP != endpointIP.String() {
		return "", nil, latency, false
	}
	return resolvedIP, records, latency, true
}

func (r *Runtime) smartHostsDoHProbeClient(ip, host string, timeout time.Duration) *http.Client {
	if r != nil && r.smartHostsDoHProbeClientFactory != nil {
		return r.smartHostsDoHProbeClientFactory(ip, host, timeout)
	}
	return newPinnedHTTPClient(ip, host, timeout)
}

// probeSmartHostsDoHWithResolvers avoids a serial resolver scan within the
// short Runtime probe deadline. Every warmed resolver reports the actual
// connected endpoint; only a resolver whose remote IP matches the stored pair
// performs the target HTTPS/SNI check.
func probeSmartHostsDoHWithResolvers(
	ctx context.Context,
	runtime *Runtime,
	serverIP string,
	domain string,
	resolvers []*UpstreamRuntime,
	targetProbe func(context.Context, string, string) error,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	targetIP := net.ParseIP(serverIP).To4()
	if targetIP == nil || !isPublicSmartHostsIPv4(targetIP.String()) {
		return errors.New("stored DoH endpoint is not a public IPv4 address")
	}
	if len(resolvers) == 0 {
		return errors.New("no warmed DoH resolvers available")
	}

	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan error, len(resolvers))
	for _, upstream := range resolvers {
		upstream := upstream
		go func() {
			resolvedIP, records, _, ok := lookupSmartHostsDomainEndpointViaPinnedDoH(probeCtx, runtime, upstream, targetIP.String(), domain)
			if !ok {
				results <- errors.New("warmed DoH resolver lookup failed")
				return
			}
			if resolvedIP != targetIP.String() {
				results <- errors.New("warmed DoH resolver used a different endpoint IP")
				return
			}
			results <- probeSmartHostsTargetAccessRecords(probeCtx, domain, records, targetProbe)
		}()
	}

	var lastErr error
	for range resolvers {
		select {
		case resultErr := <-results:
			if resultErr == nil {
				cancel()
				return nil
			}
			lastErr = resultErr
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return errors.New("domain did not resolve through the stored warmed DoH endpoint IP")
}

func smartHostsBuilderCatalogCandidates(domains []string, candidates map[string][]string) map[string][]string {
	catalog := make(map[string][]string, len(domains))
	for _, domain := range domains {
		if addresses := candidates[domain]; len(addresses) > 0 {
			catalog[domain] = append([]string(nil), addresses...)
		} else {
			catalog[domain] = []string{}
		}
	}
	return catalog
}

// serializeSmartHostsBuilderSource writes every catalog domain. A domain with
// no successful prewarm candidate is represented by 0.0.0.0, which the Source
// parser treats as domain membership with no usable endpoint candidate.
func serializeSmartHostsBuilderSource(catalog map[string][]string) []byte {
	domains := make([]string, 0, len(catalog))
	for domain := range catalog {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	var output strings.Builder
	for _, domain := range domains {
		addresses := catalog[domain]
		if len(addresses) == 0 {
			fmt.Fprintf(&output, "0.0.0.0 %s\n", domain)
			continue
		}
		for _, ip := range addresses {
			fmt.Fprintf(&output, "%s %s\n", ip, domain)
		}
	}
	return []byte(output.String())
}
