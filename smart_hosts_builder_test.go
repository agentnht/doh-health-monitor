package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNormalizeSmartHostsSourceMode(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"", smartHostsSourceModeMultiSource},
		{" MULTI-SOURCE ", smartHostsSourceModeMultiSource},
		{"RussiaFancyLists", smartHostsSourceModeRussiaFancy},
	}
	for _, tc := range cases {
		if got := normalizeSmartHostsSourceMode(tc.input); got != tc.want {
			t.Errorf("normalizeSmartHostsSourceMode(%q)=%q want %q", tc.input, got, tc.want)
		}
	}
	if validSmartHostsSourceMode("unknown") {
		t.Fatal("unknown source mode must be rejected")
	}
}

func TestSmartHostsBuilderSourceModes(t *testing.T) {
	multi := smartHostsBuilderSources(smartHostsSourceModeMultiSource)
	if len(multi) != 8 {
		t.Fatalf("multi-source mode has %d inputs, want 8", len(multi))
	}
	russia := smartHostsBuilderSources(smartHostsSourceModeRussiaFancy)
	if len(russia) != 1 || russia[0].Repository != "Noktomezo/RussiaFancyLists" || russia[0].Path != "lists/hosts/smart.hosts" {
		t.Fatalf("unexpected RussiaFancyLists source: %+v", russia)
	}
}

func TestParseSmartHostsImportedDomainsFromHostsAndDomainLists(t *testing.T) {
	hosts := []byte("\ufeff# comment\n127.0.0.1 localhost\n217.60.179.6 Example.COM www.example.com\n# inline\n*.wild.example +.apex.example\n0.0.0.0 tracking.example\n")
	got, err := parseSmartHostsImportedDomains(hosts, "hosts")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"apex.example", "example.com", "wild.example", "www.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("domains=%v want %v", got, want)
	}

	list, err := parseSmartHostsImportedDomains([]byte("# domains\nOne.Example\n two.example.\n*.three.example\n"), "domains")
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"one.example", "three.example", "two.example"}
	if !reflect.DeepEqual(list, want) {
		t.Fatalf("domain list=%v want %v", list, want)
	}
}

func TestParseSmartHostsImportedDomainsFromImmalwareJSON(t *testing.T) {
	data := []byte(`[
		{"section":"OpenAI","domains":["chatgpt.com","auth.openai.com"]},
		{"section":"Google","domains":"aistudio.google.com"},
		{"section":"Ignored","domains":[]}
	]`)
	got, err := parseSmartHostsImportedDomains(data, "json")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"aistudio.google.com", "auth.openai.com", "chatgpt.com"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("domains=%v want %v", got, want)
	}
}

func TestSmartHostsBuilderFingerprintTracksSourceCommits(t *testing.T) {
	specs := smartHostsBuilderSources(smartHostsSourceModeMultiSource)
	first := map[string]string{"dartraiden-hosts": "abc", "astracat-base-hosts": "def"}
	second := map[string]string{"dartraiden-hosts": "abc", "astracat-base-hosts": "ghi"}
	if smartHostsBuilderFingerprint(specs, first) == smartHostsBuilderFingerprint(specs, second) {
		t.Fatal("changing a source commit must change the build fingerprint")
	}
	same := map[string]string{"astracat-base-hosts": "def", "dartraiden-hosts": "abc"}
	if smartHostsBuilderFingerprint(specs, first) != smartHostsBuilderFingerprint(specs, same) {
		t.Fatal("the same source commits must produce a stable fingerprint")
	}
}

func TestSmartHostsBuilderSourceStatePersistsPerFile(t *testing.T) {
	builder := &smartHostsBuilder{dataDir: t.TempDir()}
	checkedAt := time.Date(2026, 12, 4, 8, 0, 0, 0, time.UTC)
	fetchedAt := checkedAt.Add(-time.Hour)
	state := smartHostsBuilderState{
		SourceCommits: map[string]string{"dartraiden-hosts": "legacy-sha"},
		SourceFiles: map[string]smartHostsBuilderSourceState{
			"dartraiden-hosts": {
				SourceID: "dartraiden-hosts", Repository: "dartraiden/no-russia-hosts",
				FilePath: "hosts.txt", LastCommitSHA: "current-sha", ContentHash: "content-hash",
				LastSuccessfulFetch: fetchedAt, LastCheckedAt: checkedAt,
			},
			"astracat-base-hosts": {
				SourceID: "astracat-base-hosts", Repository: "ASTRACAT2022/host-DNS",
				FilePath: "base_hosts.txt", LastError: "source request timed out", LastCheckedAt: checkedAt,
			},
		},
		DomainSources: map[string][]string{"example.com": {"dartraiden-hosts", "astracat-base-hosts"}},
	}
	if err := builder.saveState(state); err != nil {
		t.Fatal(err)
	}
	got := builder.loadState()
	if got.SourceFiles["dartraiden-hosts"].LastCommitSHA != "current-sha" ||
		got.SourceFiles["dartraiden-hosts"].ContentHash != "content-hash" ||
		!got.SourceFiles["dartraiden-hosts"].LastSuccessfulFetch.Equal(fetchedAt) {
		t.Fatalf("successful source metadata did not survive persistence: %+v", got.SourceFiles["dartraiden-hosts"])
	}
	if got.SourceFiles["astracat-base-hosts"].LastError != "source request timed out" {
		t.Fatalf("per-source error state did not survive persistence: %+v", got.SourceFiles["astracat-base-hosts"])
	}
	if got.SourceCommits["dartraiden-hosts"] != "legacy-sha" {
		t.Fatal("legacy source_commits map must remain readable for migration compatibility")
	}
}

func TestSmartHostsBuilderSourceStatusIncludesLegacyCommitAndRepositoryPath(t *testing.T) {
	builder := &smartHostsBuilder{dataDir: t.TempDir(), mode: smartHostsSourceModeRussiaFancy}
	if err := builder.saveState(smartHostsBuilderState{
		SourceCommits: map[string]string{"russiafancylists-smart-hosts": "legacy-commit"},
	}); err != nil {
		t.Fatal(err)
	}
	status := builder.status()
	if len(status.Sources) != 1 {
		t.Fatalf("source status count=%d, want 1", len(status.Sources))
	}
	source := status.Sources[0]
	if source.SourceID != "russiafancylists-smart-hosts" ||
		source.Repository != "Noktomezo/RussiaFancyLists" ||
		source.FilePath != "lists/hosts/smart.hosts" ||
		source.LastCommitSHA != "legacy-commit" {
		t.Fatalf("unexpected source status: %+v", source)
	}
}

func TestSmartHostsBuilderPollIntervalConfigValidation(t *testing.T) {
	config := defaultConfig()
	if config.SmartHostsSourcePollIntervalMinutes != 60 {
		t.Fatalf("default source poll interval=%d, want 60", config.SmartHostsSourcePollIntervalMinutes)
	}
	for _, minutes := range []int{30, 45, 60} {
		config.SmartHostsSourcePollIntervalMinutes = minutes
		if err := validateConfig(config); err != nil {
			t.Errorf("valid interval %d rejected: %v", minutes, err)
		}
	}
	for _, minutes := range []int{29, 61} {
		config.SmartHostsSourcePollIntervalMinutes = minutes
		if err := validateConfig(config); err == nil {
			t.Errorf("invalid interval %d accepted", minutes)
		}
	}
}

func TestSmartHostsBuilderRestoresLastKnownDomainsForUnavailableSource(t *testing.T) {
	specs := []smartHostsSourceSpec{
		{ID: "source-a", Repository: "example/a", Path: "hosts", Format: "hosts"},
		{ID: "source-b", Repository: "example/b", Path: "hosts", Format: "hosts"},
	}
	previous := map[string][]string{
		"exclusive-a.example":    {"source-a"},
		"shared.example":         {"source-a", "source-b"},
		"removed-from-b.example": {"source-b"},
	}
	current := map[string]map[string]struct{}{
		"shared.example":     {"source-b": {}},
		"new-from-b.example": {"source-b": {}},
	}
	parsed := map[string]bool{"source-b": true}
	restored := smartHostsBuilderRestoreUnavailableDomains(current, previous, specs, parsed)
	if restored["source-a"] != 2 {
		t.Fatalf("restored source-a domains=%d, want 2: %+v", restored["source-a"], current)
	}
	for _, domain := range []string{"exclusive-a.example", "shared.example"} {
		if _, ok := current[domain]["source-a"]; !ok {
			t.Errorf("last-known source-a provenance missing for %s", domain)
		}
	}
	if _, ok := current["removed-from-b.example"]; ok {
		t.Fatal("processed source-b must be allowed to remove a domain intentionally")
	}
	if _, ok := current["new-from-b.example"]["source-b"]; !ok {
		t.Fatal("new source-b domain was lost while restoring source-a")
	}
}

type smartHostsBuilderRoundTripFunc func(*http.Request) (*http.Response, error)

func (fn smartHostsBuilderRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestSmartHostsBuilderRefreshSourceUsesFileCommitSHAAndReusesUnchangedSnapshot(t *testing.T) {
	dataDir := t.TempDir()
	var apiCalls, rawCalls int
	commitSHA := "commit-one"
	rawContent := "8.8.8.8 example.com\n"
	client := &http.Client{Transport: smartHostsBuilderRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		response := &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    request,
		}
		switch {
		case strings.Contains(request.URL.Host, "api.github.com"):
			apiCalls++
			response.Body = io.NopCloser(strings.NewReader(`[{"sha":"` + commitSHA + `"}]`))
		case strings.Contains(request.URL.Host, "raw.githubusercontent.com"):
			rawCalls++
			response.Body = io.NopCloser(strings.NewReader(rawContent))
		default:
			return nil, errors.New("unexpected source request host")
		}
		return response, nil
	})}
	builder := &smartHostsBuilder{dataDir: dataDir, client: client}
	spec := smartHostsSourceSpec{ID: "test-source", Repository: "example/catalog", Path: "hosts.txt", Format: "hosts"}
	if err := os.MkdirAll(filepath.Dir(builder.sourceSnapshotPath(spec.ID)), 0700); err != nil {
		t.Fatal(err)
	}

	first, firstSHA, firstFetched, err := builder.refreshSource(context.Background(), spec, "")
	if err != nil {
		t.Fatal(err)
	}
	if firstSHA != commitSHA || !firstFetched || string(first) != rawContent {
		t.Fatalf("initial source refresh returned sha=%q fetched=%t content=%q", firstSHA, firstFetched, first)
	}
	if apiCalls != 1 || rawCalls != 1 {
		t.Fatalf("initial refresh requests: API=%d raw=%d, want 1 each", apiCalls, rawCalls)
	}

	second, secondSHA, secondFetched, err := builder.refreshSource(context.Background(), spec, firstSHA)
	if err != nil {
		t.Fatal(err)
	}
	if secondSHA != firstSHA || secondFetched || string(second) != rawContent {
		t.Fatalf("unchanged refresh returned sha=%q fetched=%t content=%q", secondSHA, secondFetched, second)
	}
	if apiCalls != 2 || rawCalls != 1 {
		t.Fatalf("unchanged SHA should only query the file commit: API=%d raw=%d", apiCalls, rawCalls)
	}

	commitSHA = "commit-two"
	rawContent = "1.1.1.1 example.com\n"
	third, thirdSHA, thirdFetched, err := builder.refreshSource(context.Background(), spec, secondSHA)
	if err != nil {
		t.Fatal(err)
	}
	if thirdSHA != commitSHA || !thirdFetched || string(third) != rawContent {
		t.Fatalf("changed refresh returned sha=%q fetched=%t content=%q", thirdSHA, thirdFetched, third)
	}
	if apiCalls != 3 || rawCalls != 2 {
		t.Fatalf("changed SHA should download one new snapshot: API=%d raw=%d", apiCalls, rawCalls)
	}
	snapshot, err := os.ReadFile(builder.sourceSnapshotPath(spec.ID))
	if err != nil {
		t.Fatal(err)
	}
	if string(snapshot) != rawContent {
		t.Fatalf("stored snapshot=%q, want %q", snapshot, rawContent)
	}
}

func TestSmartHostsBuilderTriggerCoalescesConcurrentRefreshNotifications(t *testing.T) {
	builder := &smartHostsBuilder{trigger: make(chan struct{}, 1)}
	builder.mu.Lock()
	builder.enabled = true
	builder.mu.Unlock()

	const notifications = 128
	var workers sync.WaitGroup
	workers.Add(notifications)
	for i := 0; i < notifications; i++ {
		go func() {
			defer workers.Done()
			builder.triggerNow()
		}()
	}
	workers.Wait()
	if got := len(builder.trigger); got != 1 {
		t.Fatalf("coalesced refresh notifications=%d, want exactly 1", got)
	}

	<-builder.trigger
	builder.mu.Lock()
	builder.enabled = false
	builder.mu.Unlock()
	builder.triggerNow()
	if got := len(builder.trigger); got != 0 {
		t.Fatalf("disabled Builder accepted %d refresh notifications", got)
	}
}

func TestSmartHostsBuilderActiveDoHTriggerOnlyRetriesInitialBuild(t *testing.T) {
	builder := &smartHostsBuilder{
		dataDir: t.TempDir(),
		trigger: make(chan struct{}, 1),
	}
	builder.mu.Lock()
	builder.enabled = true
	builder.mu.Unlock()

	builder.runMu.Lock()
	triggerReturned := make(chan struct{})
	go func() {
		builder.triggerNow()
		close(triggerReturned)
	}()
	select {
	case <-triggerReturned:
	case <-time.After(time.Second):
		builder.runMu.Unlock()
		t.Fatal("ActiveDoH trigger blocked behind an active Builder cycle")
	}
	builder.runMu.Unlock()
	if got := len(builder.trigger); got != 1 {
		t.Fatalf("initial ActiveDoH readiness trigger count=%d, want 1", got)
	}
	<-builder.trigger

	if err := builder.saveState(smartHostsBuilderState{LastBuildAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	builder.triggerNow()
	if got := len(builder.trigger); got != 0 {
		t.Fatalf("ActiveDoH trigger bypassed configured source polling after initial build: %d queued", got)
	}
}

func TestSmartHostsBuilderVerifiesEachDomainIPPairIndependently(t *testing.T) {
	var mu sync.Mutex
	seen := make(map[string]bool)
	manager := &smartHostsManager{
		probeSem: make(chan struct{}, 2),
		probe: func(_ context.Context, ip, host string) error {
			key := host + "|" + ip
			mu.Lock()
			seen[key] = true
			mu.Unlock()
			if (host == "alpha.example" && ip == "1.1.1.1") ||
				(host == "beta.example" && ip == "8.8.8.8") {
				return errors.New("pair-specific HTTPS probe failure")
			}
			return nil
		},
	}
	builder := &smartHostsBuilder{manager: manager}
	candidates := map[string][]string{
		"alpha.example": {"8.8.8.8", "1.1.1.1", "9.9.9.9"},
		"beta.example":  {"8.8.8.8", "8.8.4.4"},
	}

	verified, checked, err := builder.verifyCandidates(context.Background(), candidates)
	if err != nil {
		t.Fatal(err)
	}
	if checked != 5 {
		t.Fatalf("checked pairs=%d, want 5", checked)
	}
	want := map[string]map[string]bool{
		"alpha.example": {"8.8.8.8": true, "9.9.9.9": true},
		"beta.example":  {"8.8.4.4": true},
	}
	if len(verified) != len(want) {
		t.Fatalf("verified domains=%v, want %v", verified, want)
	}
	for host, addresses := range want {
		got := make(map[string]bool, len(verified[host]))
		for _, ip := range verified[host] {
			got[ip] = true
		}
		if !reflect.DeepEqual(got, addresses) {
			t.Errorf("verified pairs for %s=%v, want %v", host, got, addresses)
		}
	}
	if len(seen) != 5 {
		t.Fatalf("independent probe calls=%d, want 5: %v", len(seen), seen)
	}
	for _, pair := range []string{
		"alpha.example|8.8.8.8", "alpha.example|1.1.1.1", "alpha.example|9.9.9.9",
		"beta.example|8.8.8.8", "beta.example|8.8.4.4",
	} {
		if !seen[pair] {
			t.Errorf("pair %s was not independently probed", pair)
		}
	}
}

func TestSmartHostsBuilderDiscoversCandidatesThroughMultipleDoHResolvers(t *testing.T) {
	resolverAnswers := []struct {
		id    string
		ip    string
		bytes []byte
	}{
		{id: "resolver-a", ip: "8.8.8.8", bytes: []byte{8, 8, 8, 8}},
		{id: "resolver-b", ip: "1.1.1.1", bytes: []byte{1, 1, 1, 1}},
	}
	resolvers := make([]*UpstreamRuntime, 0, len(resolverAnswers))
	for _, answer := range resolverAnswers {
		answer := answer
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/dns-message" {
				http.Error(w, "invalid DoH request", http.StatusBadRequest)
				return
			}
			query, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "could not read DNS query", http.StatusBadRequest)
				return
			}
			response := testAResponse(query, 60)
			copy(response[len(response)-4:], answer.bytes)
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(response)
		}))
		t.Cleanup(server.Close)
		resolvers = append(resolvers, &UpstreamRuntime{
			cfg:    Upstream{ID: answer.id, URL: server.URL},
			client: server.Client(),
		})
	}

	builder := &smartHostsBuilder{runtime: &Runtime{}}
	candidates, err := builder.discoverCandidates(context.Background(), []string{"example.com"}, resolvers)
	if err != nil {
		t.Fatal(err)
	}
	got := make(map[string]bool, len(candidates["example.com"]))
	for _, ip := range candidates["example.com"] {
		got[ip] = true
	}
	want := map[string]bool{"8.8.8.8": true, "1.1.1.1": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DoH-discovered candidates=%v, want %v", got, want)
	}

	// Feed all addresses discovered through the two independent DoH resolvers
	// into the pair verifier. One pair deliberately fails: it must not poison
	// the other address returned for the same hostname.
	var probeMu sync.Mutex
	probed := make(map[string]int)
	builder.manager = &smartHostsManager{
		probeSem: make(chan struct{}, 2),
		probe: func(_ context.Context, ip, host string) error {
			probeMu.Lock()
			probed[host+"|"+ip]++
			probeMu.Unlock()
			if ip == "1.1.1.1" {
				return errors.New("pair-specific TLS verification failure")
			}
			return nil
		},
	}
	verified, checked, err := builder.verifyCandidates(context.Background(), candidates)
	if err != nil {
		t.Fatal(err)
	}
	if checked != 2 || !reflect.DeepEqual(verified["example.com"], []string{"8.8.8.8"}) {
		t.Fatalf("DoH discovery + independent verification: checked=%d verified=%v", checked, verified)
	}
	probeMu.Lock()
	defer probeMu.Unlock()
	if len(probed) != 2 || probed["example.com|8.8.8.8"] != 1 || probed["example.com|1.1.1.1"] != 1 {
		t.Fatalf("candidate pairs were not independently probed: %v", probed)
	}
}

func TestSmartHostsBuilderRunCycleCombinesChangedSourcesAndSerializesConcurrentCycles(t *testing.T) {
	const mode = smartHostsSourceModeMultiSource
	dataDir := t.TempDir()
	specs := []smartHostsSourceSpec{
		{ID: "source-a", Repository: "example/catalog-a", Path: "hosts-a.txt", Format: "hosts"},
		{ID: "source-b", Repository: "example/catalog-b", Path: "hosts-b.txt", Format: "hosts"},
	}
	sourceContent := map[string]string{
		"hosts-a.txt": "8.8.8.8 alpha.example\n",
		"hosts-b.txt": "1.1.1.1 beta.example\n",
	}
	commitForPath := map[string]string{
		"hosts-a.txt": "commit-a",
		"hosts-b.txt": "commit-b",
	}
	client := &http.Client{Transport: smartHostsBuilderRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		var body string
		switch request.URL.Host {
		case "api.github.com":
			path := request.URL.Query().Get("path")
			commit := commitForPath[path]
			if commit == "" {
				return nil, errors.New("unexpected GitHub source path " + path)
			}
			body = "[{\"sha\":\"" + commit + "\"}]"
		case "raw.githubusercontent.com":
			for path, content := range sourceContent {
				if strings.HasSuffix(request.URL.Path, "/"+path) {
					body = content
					break
				}
			}
			if body == "" {
				return nil, errors.New("unexpected raw source path " + request.URL.Path)
			}
		default:
			return nil, errors.New("unexpected source request host " + request.URL.Host)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    request,
		}, nil
	})}

	initialSource, err := parseSmartHostsSource([]byte("8.8.8.8 initial.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, initialSource, func(context.Context, string, string) error {
		return nil
	})
	manager.dataDir = dataDir

	runtime := &Runtime{}
	runtime.snapshot.Store(&Snapshot{cfg: Config{
		SmartHostsEnabled:    true,
		SmartHostsSourceMode: mode,
	}})
	verifyStarted := make(chan struct{})
	releaseVerify := make(chan struct{})
	var verifyOnce sync.Once
	var callsMu sync.Mutex
	var discoveryCalls, verificationCalls int
	builder := &smartHostsBuilder{
		dataDir:             dataDir,
		runtime:             runtime,
		manager:             manager,
		client:              client,
		sourceSpecsOverride: specs,
		warmedResolversFunc: func(snapshot *Snapshot) ([]*UpstreamRuntime, error) {
			if snapshot != runtime.currentSnapshot() {
				return nil, errors.New("unexpected Runtime snapshot")
			}
			return []*UpstreamRuntime{{cfg: Upstream{ID: "warmed-test-resolver"}}}, nil
		},
		discoverCandidatesFunc: func(_ context.Context, domains []string, resolvers []*UpstreamRuntime) (map[string][]string, error) {
			callsMu.Lock()
			discoveryCalls++
			callsMu.Unlock()
			if !reflect.DeepEqual(domains, []string{"alpha.example", "beta.example"}) {
				return nil, errors.New("unexpected combined domain catalog")
			}
			if len(resolvers) != 1 || resolvers[0].cfg.ID != "warmed-test-resolver" {
				return nil, errors.New("Builder did not use the warmed resolver fixture")
			}
			return map[string][]string{
				"alpha.example": {"8.8.8.8", "8.8.4.4"},
				"beta.example":  {"1.1.1.1"},
			}, nil
		},
		verifyCandidatesFunc: func(ctx context.Context, candidates map[string][]string) (map[string][]string, int, error) {
			callsMu.Lock()
			verificationCalls++
			callsMu.Unlock()
			verifyOnce.Do(func() { close(verifyStarted) })
			select {
			case <-releaseVerify:
			case <-ctx.Done():
				return nil, 0, ctx.Err()
			}
			if len(candidates["alpha.example"]) != 2 || len(candidates["beta.example"]) != 1 {
				return nil, 0, errors.New("expected all candidates from both changed sources")
			}
			return map[string][]string{
				"alpha.example": {"8.8.8.8", "8.8.4.4"},
				"beta.example":  {"1.1.1.1"},
			}, 3, nil
		},
	}

	firstDone := make(chan struct{})
	go func() {
		builder.runCycle(context.Background(), mode)
		close(firstDone)
	}()
	select {
	case <-verifyStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first Builder cycle did not reach pair verification")
	}

	secondStarted := make(chan struct{})
	secondDone := make(chan struct{})
	go func() {
		close(secondStarted)
		builder.runCycle(context.Background(), mode)
		close(secondDone)
	}()
	<-secondStarted
	time.Sleep(20 * time.Millisecond)
	close(releaseVerify)

	for name, done := range map[string]chan struct{}{"first": firstDone, "second": secondDone} {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s Builder cycle did not complete", name)
		}
	}

	callsMu.Lock()
	gotDiscoveryCalls, gotVerificationCalls := discoveryCalls, verificationCalls
	callsMu.Unlock()
	if gotDiscoveryCalls != 1 || gotVerificationCalls != 1 {
		t.Fatalf("concurrent runCycle calls performed duplicate builds: discovery=%d verification=%d",
			gotDiscoveryCalls, gotVerificationCalls)
	}
	status := manager.status()
	if status.SourceDomains != 2 || status.CacheDomains != 2 || status.CacheIPv4 != 3 {
		t.Fatalf("combined verified catalog was not atomically published: %+v", status)
	}
	state := builder.loadState()
	if state.SourceCommits["source-a"] != "commit-a" || state.SourceCommits["source-b"] != "commit-b" {
		t.Fatalf("the two changed source commits were not checkpointed together: %+v", state.SourceCommits)
	}
	if !reflect.DeepEqual(state.DomainSources["alpha.example"], []string{"source-a"}) ||
		!reflect.DeepEqual(state.DomainSources["beta.example"], []string{"source-b"}) {
		t.Fatalf("combined source provenance was not retained: %+v", state.DomainSources)
	}
	for _, spec := range specs {
		if _, err := os.Stat(builder.sourceSnapshotPath(spec.ID)); err != nil {
			t.Errorf("snapshot for %s was not stored: %v", spec.ID, err)
		}
	}
}
