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
	smartHostsBuilderProbeTimeout               = smartHostsProbeTimeout
	smartHostsBuilderLookupWorkers              = 24
	smartHostsBuilderVerifyWorkers              = smartHostsMaxProbeWorkers
	smartHostsBuilderMaxResolvers               = 8
	smartHostsBuilderMaxCandidates              = 16
	smartHostsBuilderMaxDomains                 = 20000
	smartHostsBuilderMaxPairs                   = 500000
	smartHostsBuilderStateFile                  = "smart-hosts-builder-state.json"
	smartHostsBuilderSourcesDir                 = "smart-hosts-builder-sources"
	smartHostsBuilderMaxStateBytes              = 2 << 20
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
	SourceCommits        map[string]string                       `json:"source_commits"`
	SourceFiles          map[string]smartHostsBuilderSourceState `json:"source_files,omitempty"`
	LastBuildFingerprint string                                  `json:"last_build_fingerprint,omitempty"`
	LastBuildAt          time.Time                               `json:"last_build_at,omitempty"`
	DomainSources        map[string][]string                     `json:"domain_sources,omitempty"`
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
	discoverCandidatesFunc func(context.Context, []string, []*UpstreamRuntime) (map[string][]string, error)
	verifyCandidatesFunc   func(context.Context, map[string][]string) (map[string][]string, int, error)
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
	// signal only to retry the initial build after resolvers become warm; once
	// a verified database has been published, GitHub polling follows the
	// configured 30-60 minute cadence exclusively.
	runLocked := b.runMu.TryLock()
	if runLocked {
		defer b.runMu.Unlock()
	}
	b.mu.Lock()
	enabled := b.enabled
	b.mu.Unlock()
	if !enabled || !b.loadState().LastBuildAt.IsZero() {
		return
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

func (b *smartHostsBuilder) discoverDomainCandidates(ctx context.Context, domains []string, resolvers []*UpstreamRuntime) (map[string][]string, error) {
	if b != nil && b.discoverCandidatesFunc != nil {
		return b.discoverCandidatesFunc(ctx, domains, resolvers)
	}
	return b.discoverCandidates(ctx, domains, resolvers)
}

func (b *smartHostsBuilder) verifyDomainCandidates(ctx context.Context, candidates map[string][]string) (map[string][]string, int, error) {
	if b != nil && b.verifyCandidatesFunc != nil {
		return b.verifyCandidatesFunc(ctx, candidates)
	}
	return b.verifyCandidates(ctx, candidates)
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

	state := b.loadState()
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
		raw, commit, fetched, err := b.refreshSource(ctx, spec, previous.LastCommitSHA)
		checkedAt := time.Now().UTC()
		previous.LastCheckedAt = checkedAt
		if err != nil {
			previous.LastError = smartHostsSafeRefreshError(err)
			state.SourceFiles[spec.ID] = previous
			logLine("WARN", "SMART_HOSTS_BUILDER source skipped id=%s error=%s", spec.ID, previous.LastError)
			if cached, readErr := readRegularPluginFileNoFollow(b.sourceSnapshotPath(spec.ID), smartHostsBuilderMaxSourceFileSize); readErr == nil {
				if _, parseErr := parseSmartHostsImportedDomains(cached, spec.Format); parseErr == nil {
					rawByID[spec.ID] = cached
				} else {
					previous.LastError = "source snapshot validation failed"
					state.SourceFiles[spec.ID] = previous
				}
			}
			continue
		}
		previous.LastCommitSHA = commit
		digest := sha256.Sum256(raw)
		previous.ContentHash = hex.EncodeToString(digest[:])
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
	fingerprint := smartHostsBuilderFingerprint(specs, state.SourceCommits)
	managerStatus := b.manager.status()
	if fingerprint == state.LastBuildFingerprint && managerStatus.SourceDomains > 0 && managerStatus.CacheIPv4 > 0 {
		logLine("INFO", "SMART_HOSTS_BUILDER sources unchanged; full pair verification skipped domains=%d", len(domains))
		return
	}

	resolvers, err := b.warmedDoHResolvers(snapshot)
	if err != nil || len(resolvers) == 0 {
		logLine("WARN", "SMART_HOSTS_BUILDER cannot build without warmed DoH resolvers: %s", smartHostsSafeRefreshError(err))
		return
	}
	candidates, err := b.discoverDomainCandidates(ctx, domains, resolvers)
	if err != nil {
		logLine("WARN", "SMART_HOSTS_BUILDER DNS discovery failed: %s", smartHostsSafeRefreshError(err))
		return
	}
	verified, checkedPairs, err := b.verifyDomainCandidates(ctx, candidates)
	if err != nil {
		logLine("WARN", "SMART_HOSTS_BUILDER pair verification failed: %s", smartHostsSafeRefreshError(err))
		return
	}
	if len(verified) == 0 {
		logLine("WARN", "SMART_HOSTS_BUILDER no verified domain/IP pairs; previous database retained")
		return
	}
	if b.runtime.currentSnapshot() != snapshot || ctx.Err() != nil {
		logLine("INFO", "SMART_HOSTS_BUILDER build discarded because runtime configuration changed")
		return
	}

	raw := serializeSmartHostsBuilderSource(verified)
	if len(raw) == 0 || len(raw) > smartHostsMaxSourceBytes {
		logLine("WARN", "SMART_HOSTS_BUILDER generated source size invalid bytes=%d", len(raw))
		return
	}
	parsed, err := parseSmartHostsSource(raw)
	if err != nil {
		logLine("WARN", "SMART_HOSTS_BUILDER generated source rejected: %s", smartHostsSafeRefreshError(err))
		return
	}
	if err := b.manager.publishVerifiedSource(ctx, parsed, raw, verified); err != nil {
		logLine("WARN", "SMART_HOSTS_BUILDER publication failed: %s", smartHostsSafeRefreshError(err))
		return
	}

	state.LastBuildFingerprint = fingerprint
	state.LastBuildAt = time.Now().UTC()
	state.DomainSources = provenance
	if err := b.saveState(state); err != nil {
		logLine("WARN", "SMART_HOSTS_BUILDER could not persist successful-build metadata: %s", smartHostsSafeRefreshError(err))
		return
	}
	logLine("INFO", "SMART_HOSTS_BUILDER published domains=%d verified_domains=%d verified_pairs=%d candidate_pairs=%d resolvers=%d mode=%s",
		len(domains), len(verified), smartHostsCacheAddressCount(verified), checkedPairs, len(resolvers), mode)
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

func (b *smartHostsBuilder) refreshSource(ctx context.Context, spec smartHostsSourceSpec, previousCommit string) ([]byte, string, bool, error) {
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
	if commit == previousCommit && cacheErr == nil {
		if _, parseErr := parseSmartHostsImportedDomains(cached, spec.Format); parseErr == nil {
			return cached, commit, false, nil
		}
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

func smartHostsBuilderFingerprint(specs []smartHostsSourceSpec, commits map[string]string) string {
	ids := make([]string, 0, len(specs))
	for _, spec := range specs {
		ids = append(ids, spec.ID)
	}
	sort.Strings(ids)
	var canonical strings.Builder
	for _, id := range ids {
		canonical.WriteString(id)
		canonical.WriteByte('=')
		canonical.WriteString(commits[id])
		canonical.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(canonical.String()))
	return hex.EncodeToString(sum[:])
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
			if ip := net.ParseIP(first); ip != nil {
				// Ignore sinkhole/loopback/private mappings. Those rows mean
				// "block this hostname", not "send it through a proxy".
				ipv4 := ip.To4()
				if ipv4 == nil || !isPublicSmartHostsIPv4(ipv4.String()) {
					continue
				}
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

	type resolverHealth struct {
		required       int
		requiredPassed int
	}
	health := make(map[string]*resolverHealth)
	for _, result := range results {
		entry := health[result.ServerID]
		if entry == nil {
			entry = &resolverHealth{}
			health[result.ServerID] = entry
		}
		if result.Required {
			entry.required++
			if result.Success {
				entry.requiredPassed++
			}
		}
	}
	ids := make([]string, 0, len(health))
	for id, entry := range health {
		if entry.required > 0 && entry.required == entry.requiredPassed {
			ids = append(ids, id)
		} else if entry.required == 0 && id == selectedID {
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
	resolvers := make([]*UpstreamRuntime, 0, len(ids))
	now := time.Now()
	for _, id := range ids {
		upstream := snapshot.upstreams[id]
		if upstream == nil || upstream.bootstrap == nil || upstream.client == nil {
			continue
		}
		status := upstream.bootstrap.status()
		if status.ResolvedAt.IsZero() || now.Sub(status.ResolvedAt) > 2*activeDoHProbeInterval {
			continue
		}
		resolvers = append(resolvers, upstream)
	}
	if len(resolvers) == 0 {
		return nil, errors.New("no recently warmed and healthy DoH resolvers")
	}
	return resolvers, nil
}

type smartHostsBuilderLookupJob struct {
	domain   string
	upstream *UpstreamRuntime
}

type smartHostsBuilderPair struct {
	domain string
	ip     string
}

type smartHostsBuilderVerifiedPair struct {
	ip      string
	latency time.Duration
}

func (b *smartHostsBuilder) discoverCandidates(ctx context.Context, domains []string, resolvers []*UpstreamRuntime) (map[string][]string, error) {
	jobs := make(chan smartHostsBuilderLookupJob)
	var wg sync.WaitGroup
	var mu sync.Mutex
	found := make(map[string]map[string]struct{}, len(domains))
	workerCount := smartHostsBuilderLookupWorkers
	if total := len(domains) * len(resolvers); workerCount > total {
		workerCount = total
	}
	if workerCount == 0 {
		return nil, errors.New("no DoH lookup jobs")
	}
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				ips := b.lookupSmartHostsDomain(ctx, job.upstream, job.domain)
				if len(ips) == 0 {
					continue
				}
				mu.Lock()
				if found[job.domain] == nil {
					found[job.domain] = map[string]struct{}{}
				}
				for _, ip := range ips {
					found[job.domain][ip] = struct{}{}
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
		return nil, ctx.Err()
	}

	candidates := make(map[string][]string, len(found))
	for domain, values := range found {
		ips := make([]string, 0, len(values))
		for ip := range values {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		if len(ips) > smartHostsBuilderMaxCandidates {
			ips = ips[:smartHostsBuilderMaxCandidates]
		}
		candidates[domain] = ips
	}
	return candidates, nil
}

func (b *smartHostsBuilder) lookupSmartHostsDomain(ctx context.Context, upstream *UpstreamRuntime, domain string) []string {
	query := makeDNSQuery(domain, 1)
	queryCtx, cancel := context.WithTimeout(ctx, smartHostsBuilderLookupTimeout)
	defer cancel()
	response, source, err := b.runtime.queryVia(queryCtx, upstream, query)
	if err != nil {
		return nil
	}
	if err := validateDNSResponse(query, response, source); err != nil || dnsRCode(response) != 0 || dnsTruncated(response) {
		return nil
	}
	records, err := parseActiveDoHAddressRecords(response, 1)
	if err != nil {
		return nil
	}
	ips := make([]string, 0, len(records))
	seen := make(map[string]struct{}, len(records))
	for _, raw := range records {
		ip := net.ParseIP(raw)
		if ip == nil || ip.To4() == nil {
			continue
		}
		canonical := ip.To4().String()
		if !isPublicSmartHostsIPv4(canonical) {
			continue
		}
		if _, exists := seen[canonical]; exists {
			continue
		}
		seen[canonical] = struct{}{}
		ips = append(ips, canonical)
	}
	return ips
}

func (b *smartHostsBuilder) verifyCandidates(ctx context.Context, candidates map[string][]string) (map[string][]string, int, error) {
	var pairs []smartHostsBuilderPair
	domains := make([]string, 0, len(candidates))
	for domain := range candidates {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	for _, domain := range domains {
		for _, ip := range candidates[domain] {
			if len(pairs) >= smartHostsBuilderMaxPairs {
				return nil, len(pairs), fmt.Errorf("candidate pairs exceed safety limit %d", smartHostsBuilderMaxPairs)
			}
			pairs = append(pairs, smartHostsBuilderPair{domain: domain, ip: ip})
		}
	}
	if len(pairs) == 0 {
		return nil, 0, errors.New("DoH resolvers returned no public IPv4 candidates")
	}

	jobs := make(chan smartHostsBuilderPair)
	var wg sync.WaitGroup
	var mu sync.Mutex
	verified := make(map[string][]smartHostsBuilderVerifiedPair)
	workerCount := smartHostsBuilderVerifyWorkers
	if workerCount > len(pairs) {
		workerCount = len(pairs)
	}
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pair := range jobs {
				if ctx.Err() != nil {
					continue
				}
				select {
				case b.manager.probeSem <- struct{}{}:
				case <-ctx.Done():
					continue
				}
				probeCtx, cancel := context.WithTimeout(ctx, smartHostsBuilderProbeTimeout)
				started := time.Now()
				err := b.manager.probe(probeCtx, pair.ip, pair.domain)
				latency := time.Since(started)
				cancel()
				<-b.manager.probeSem
				if err != nil {
					continue
				}
				mu.Lock()
				verified[pair.domain] = append(verified[pair.domain], smartHostsBuilderVerifiedPair{ip: pair.ip, latency: latency})
				mu.Unlock()
			}
		}()
	}
send:
	for _, pair := range pairs {
		select {
		case jobs <- pair:
		case <-ctx.Done():
			break send
		}
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() != nil {
		return nil, len(pairs), ctx.Err()
	}

	out := make(map[string][]string, len(verified))
	for domain, entries := range verified {
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].latency == entries[j].latency {
				return entries[i].ip < entries[j].ip
			}
			return entries[i].latency < entries[j].latency
		})
		if len(entries) > smartHostsMaxIPsPerDomain {
			entries = entries[:smartHostsMaxIPsPerDomain]
		}
		for _, entry := range entries {
			out[domain] = append(out[domain], entry.ip)
		}
	}
	return out, len(pairs), nil
}

func serializeSmartHostsBuilderSource(verified map[string][]string) []byte {
	domains := make([]string, 0, len(verified))
	for domain, ips := range verified {
		if len(ips) > 0 {
			domains = append(domains, domain)
		}
	}
	sort.Strings(domains)
	var output strings.Builder
	for _, domain := range domains {
		for _, ip := range verified[domain] {
			fmt.Fprintf(&output, "%s %s\n", ip, domain)
		}
	}
	return []byte(output.String())
}
