package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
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
	hosts := []byte("\ufeff# comment\n127.0.0.1 localhost\n217.60.179.6 Example.COM www.example.com\n10.0.0.1 private.example\n2001:db8::1 ipv6-only.example\n# inline\n*.wild.example +.apex.example\n0.0.0.0 tracking.example\n")
	got, err := parseSmartHostsImportedDomains(hosts, "hosts")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"apex.example", "example.com", "ipv6-only.example", "private.example", "tracking.example", "wild.example", "www.example.com"}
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

	first, firstSHA, firstFetched, err := builder.refreshSource(context.Background(), spec, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if firstSHA != commitSHA || !firstFetched || string(first) != rawContent {
		t.Fatalf("initial source refresh returned sha=%q fetched=%t content=%q", firstSHA, firstFetched, first)
	}
	if apiCalls != 1 || rawCalls != 1 {
		t.Fatalf("initial refresh requests: API=%d raw=%d, want 1 each", apiCalls, rawCalls)
	}

	second, secondSHA, secondFetched, err := builder.refreshSource(context.Background(), spec, firstSHA, smartHostsContentHash(first))
	if err != nil {
		t.Fatal(err)
	}
	if secondSHA != firstSHA || secondFetched || string(second) != rawContent {
		t.Fatalf("unchanged refresh returned sha=%q fetched=%t content=%q", secondSHA, secondFetched, second)
	}
	if apiCalls != 2 || rawCalls != 1 {
		t.Fatalf("unchanged SHA should only query the file commit: API=%d raw=%d", apiCalls, rawCalls)
	}

	// A syntactically valid but locally modified snapshot must not be trusted
	// merely because the remote commit SHA has not changed.
	tampered := []byte("1.1.1.1 injected.example\n")
	if err := os.WriteFile(builder.sourceSnapshotPath(spec.ID), tampered, 0600); err != nil {
		t.Fatal(err)
	}
	recovered, recoveredSHA, recoveredFetched, err := builder.refreshSource(
		context.Background(), spec, secondSHA, smartHostsContentHash(second),
	)
	if err != nil {
		t.Fatal(err)
	}
	if recoveredSHA != secondSHA || !recoveredFetched || string(recovered) != rawContent {
		t.Fatalf("tampered snapshot was not replaced: sha=%q fetched=%t content=%q", recoveredSHA, recoveredFetched, recovered)
	}
	if apiCalls != 3 || rawCalls != 2 {
		t.Fatalf("tampered snapshot must trigger a source re-fetch: API=%d raw=%d", apiCalls, rawCalls)
	}

	commitSHA = "commit-two"
	rawContent = "1.1.1.1 example.com\n"
	third, thirdSHA, thirdFetched, err := builder.refreshSource(context.Background(), spec, secondSHA, smartHostsContentHash(second))
	if err != nil {
		t.Fatal(err)
	}
	if thirdSHA != commitSHA || !thirdFetched || string(third) != rawContent {
		t.Fatalf("changed refresh returned sha=%q fetched=%t content=%q", thirdSHA, thirdFetched, third)
	}
	if apiCalls != 4 || rawCalls != 3 {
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

func TestSmartHostsBuilderActiveDoHTriggerRetriesCatalogWithUnwarmedDomains(t *testing.T) {
	source, err := parseSmartHostsSource([]byte("8.8.8.8 warm.example\n0.0.0.0 cold.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error {
		return errors.New("no candidate should be probed")
	})
	runtime := &Runtime{}
	runtime.snapshot.Store(&Snapshot{cfg: Config{
		SmartHostsEnabled:    true,
		SmartHostsSourceMode: smartHostsSourceModeMultiSource,
	}})
	specs := smartHostsBuilderSources(smartHostsSourceModeMultiSource)
	emptyFingerprint := smartHostsBuilderFingerprint(specs, map[string]string{}, map[string]string{})
	warmed := &UpstreamRuntime{
		cfg: Upstream{ID: "warmed-resolver"},
		bootstrap: &bootstrapResolver{
			selectedIP: "8.8.8.8",
			lastProbe:  []DoHIPProbeStatus{{IP: "8.8.8.8", Result: "ok"}},
			refreshed:  time.Now(),
		},
	}
	builder := &smartHostsBuilder{
		dataDir: t.TempDir(),
		runtime: runtime,
		manager: manager,
		trigger: make(chan struct{}, 1),
		mode:    smartHostsSourceModeMultiSource,
		warmedResolversFunc: func(*Snapshot) ([]*UpstreamRuntime, error) {
			return []*UpstreamRuntime{warmed}, nil
		},
	}
	if err := builder.saveState(smartHostsBuilderState{
		SourceCommits:        map[string]string{},
		LastBuildFingerprint: emptyFingerprint,
		LastBuildAt:          time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	builder.mu.Lock()
	builder.enabled = true
	builder.mu.Unlock()

	builder.triggerNow()
	if got := len(builder.trigger); got != 1 {
		t.Fatalf("ActiveDoH readiness event did not retry the catalog while an unwarmed domain remained: queued=%d", got)
	}
}

type smartHostsRemoteAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c smartHostsRemoteAddrConn) RemoteAddr() net.Addr { return c.remote }

type smartHostsBuilderEndpointRoundTripper struct {
	serverIP string
	answerIP string
}

func (t smartHostsBuilderEndpointRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	if trace := httptrace.ContextClientTrace(request.Context()); trace != nil && trace.GotConn != nil {
		client, peer := net.Pipe()
		trace.GotConn(httptrace.GotConnInfo{Conn: smartHostsRemoteAddrConn{
			Conn:   client,
			remote: &net.TCPAddr{IP: net.ParseIP(t.serverIP), Port: 443},
		}})
		_ = client.Close()
		_ = peer.Close()
	}
	query, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	response := testAResponse(query, 120)
	answer := net.ParseIP(t.answerIP).To4()
	if answer == nil {
		return nil, errors.New("invalid test A answer")
	}
	copy(response[len(response)-4:], answer)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/dns-message"}},
		Body:       io.NopCloser(strings.NewReader(string(response))),
		Request:    request,
	}, nil
}

func TestSmartHostsBuilderStoresDoHEndpointIPNotDomainARecord(t *testing.T) {
	resolverFixtures := []struct {
		id       string
		serverIP string
		answerIP string
	}{
		{id: "resolver-a", serverIP: "8.8.8.8", answerIP: "93.184.216.34"},
		{id: "resolver-b", serverIP: "1.1.1.1", answerIP: "142.250.72.14"},
	}
	resolvers := make([]*UpstreamRuntime, 0, len(resolverFixtures))
	for _, fixture := range resolverFixtures {
		fixture := fixture
		resolvers = append(resolvers, &UpstreamRuntime{
			cfg: Upstream{ID: fixture.id, URL: "https://doh-" + fixture.id + ".example/dns-query"},
			client: &http.Client{Transport: smartHostsBuilderEndpointRoundTripper{
				serverIP: fixture.serverIP, answerIP: fixture.answerIP,
			}},
		})
	}

	var accessMu sync.Mutex
	accessed := make(map[string]bool)
	runtime := &Runtime{smartHostsHTTPSProbe: func(_ context.Context, targetIP, domain string) error {
		if domain != "2407.pl" {
			return errors.New("HTTPS access check used the wrong target domain")
		}
		accessMu.Lock()
		accessed[targetIP] = true
		accessMu.Unlock()
		return nil
	}}
	builder := &smartHostsBuilder{runtime: runtime}
	verified, checked, err := builder.discoverCandidates(context.Background(), []string{"2407.pl"}, resolvers)
	if err != nil {
		t.Fatal(err)
	}
	if checked != 2 {
		t.Fatalf("DNS checks=%d, want one check per warmed upstream", checked)
	}
	got := make(map[string]bool, len(verified["2407.pl"]))
	for _, ip := range verified["2407.pl"] {
		got[ip] = true
	}
	want := map[string]bool{"8.8.8.8": true, "1.1.1.1": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Smart Hosts addresses=%v, want DoH endpoint IPs %v", got, want)
	}
	if got["93.184.216.34"] || got["142.250.72.14"] {
		t.Fatalf("target domain A records leaked into Smart Hosts: %v", verified)
	}
	accessMu.Lock()
	if !reflect.DeepEqual(accessed, map[string]bool{"93.184.216.34": true, "142.250.72.14": true}) {
		t.Fatalf("PR #44 target HTTPS access checks=%v, want both DNS A targets", accessed)
	}
	accessMu.Unlock()
	source := string(serializeSmartHostsBuilderSource(verified))
	for _, expected := range []string{"8.8.8.8 2407.pl", "1.1.1.1 2407.pl"} {
		if !strings.Contains(source, expected) {
			t.Errorf("generated source missing %q: %s", expected, source)
		}
	}
}

func TestSmartHostsBuilderSourceRetainsDomainsWithoutWarmCandidates(t *testing.T) {
	catalog := smartHostsBuilderCatalogCandidates(
		[]string{"ready.example", "cold.example"},
		map[string][]string{"ready.example": {"8.8.8.8"}},
	)
	raw := serializeSmartHostsBuilderSource(catalog)
	text := string(raw)
	if !strings.Contains(text, "8.8.8.8 ready.example") {
		t.Fatalf("warmed candidate missing from source: %s", text)
	}
	if !strings.Contains(text, "0.0.0.0 cold.example") {
		t.Fatalf("unwarmed catalog domain missing sentinel entry: %s", text)
	}

	parsed, err := parseSmartHostsSource(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got, exists := parsed.domains["cold.example"]; !exists || len(got) != 0 {
		t.Fatalf("unwarmed domain must remain in catalog without usable candidates: %v (exists=%t)", got, exists)
	}
	if got := parsed.domains["ready.example"]; !reflect.DeepEqual(got, []string{"8.8.8.8"}) {
		t.Fatalf("warmed candidates changed during source round-trip: %v", got)
	}
}

func TestSmartHostsBuilderWaitsForWarmedResolversBeforeInitialPublication(t *testing.T) {
	dataDir := t.TempDir()
	specs := []smartHostsSourceSpec{
		{ID: "source-a", Repository: "example/catalog", Path: "hosts.txt", Format: "hosts"},
	}
	var sourceRequests int
	client := &http.Client{Transport: smartHostsBuilderRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		sourceRequests++
		body := ""
		switch request.URL.Host {
		case "api.github.com":
			body = "[{\"sha\":\"catalog-commit\"}]"
		case "raw.githubusercontent.com":
			body = "8.8.8.8 alpha.example\n1.1.1.1 beta.example\n"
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

	initialSource, err := parseSmartHostsSource([]byte("8.8.8.8 previous.example\n"))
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
		SmartHostsSourceMode: smartHostsSourceModeMultiSource,
	}})
	warmed := &UpstreamRuntime{
		cfg: Upstream{ID: "warmed-resolver"},
		bootstrap: &bootstrapResolver{
			selectedIP: "8.8.8.8",
			lastProbe:  []DoHIPProbeStatus{{IP: "8.8.8.8", Result: "ok"}},
			refreshed:  time.Now(),
		},
	}
	poolReady := false
	discoveryCalls := 0
	builder := &smartHostsBuilder{
		dataDir:             dataDir,
		runtime:             runtime,
		manager:             manager,
		client:              client,
		sourceSpecsOverride: specs,
		trigger:             make(chan struct{}, 1),
		mode:                smartHostsSourceModeMultiSource,
		warmedResolversFunc: func(*Snapshot) ([]*UpstreamRuntime, error) {
			if !poolReady {
				return nil, errors.New("no fresh ActiveDoH selection")
			}
			return []*UpstreamRuntime{warmed}, nil
		},
		discoverCandidatesFunc: func(_ context.Context, domains []string, resolvers []*UpstreamRuntime) (map[string][]string, int, error) {
			discoveryCalls++
			if !reflect.DeepEqual(domains, []string{"alpha.example", "beta.example"}) || len(resolvers) != 1 {
				return nil, 0, errors.New("unexpected prewarm inputs")
			}
			return map[string][]string{"alpha.example": {"9.9.9.9"}}, 1, nil
		},
	}
	builder.mu.Lock()
	builder.enabled = true
	builder.mu.Unlock()

	// A cold start before ActiveDoH readiness must not fetch source files,
	// checkpoint a completed build or replace the previous working Source.
	builder.runCycle(context.Background(), smartHostsSourceModeMultiSource)
	if sourceRequests != 0 {
		t.Fatalf("Builder fetched source files before the DoH pool was ready: requests=%d", sourceRequests)
	}
	if state := builder.loadState(); !state.LastBuildAt.IsZero() {
		t.Fatalf("Builder marked an unready startup as a completed build: %+v", state)
	}
	if status := manager.status(); status.SourceDomains != 1 || status.SourceIPv4Candidates != 1 {
		t.Fatalf("previous Source was changed before DoH readiness: %+v", status)
	}
	if _, err := os.Stat(filepath.Join(dataDir, smartHostsSourceFile)); !os.IsNotExist(err) {
		t.Fatalf("Builder unexpectedly published Source before DoH readiness: err=%v", err)
	}

	// ActiveDoH's successful selection event reaches triggerNow. The same
	// source/endpoint inputs are enough because no failed build fingerprint
	// was persisted while the pool was cold.
	poolReady = true
	builder.triggerNow()
	if got := len(builder.trigger); got != 1 {
		t.Fatalf("initial ActiveDoH readiness event did not schedule Builder: queued=%d", got)
	}
	<-builder.trigger
	builder.runCycle(context.Background(), smartHostsSourceModeMultiSource)

	if sourceRequests != 2 || discoveryCalls != 1 {
		t.Fatalf("ready Builder cycle did not fetch and prewarm exactly once: source_requests=%d discovery_calls=%d", sourceRequests, discoveryCalls)
	}
	if state := builder.loadState(); state.LastBuildAt.IsZero() {
		t.Fatal("Builder did not persist successful build metadata after readiness")
	}
	status := manager.status()
	if status.SourceDomains != 2 || status.SourceIPv4Candidates != 1 || status.CacheDomains != 0 {
		t.Fatalf("ready Builder publication has unexpected Source/Runtime cache state: %+v", status)
	}
	sourceBytes, err := os.ReadFile(filepath.Join(dataDir, smartHostsSourceFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sourceBytes), "9.9.9.9 alpha.example") ||
		!strings.Contains(string(sourceBytes), "0.0.0.0 beta.example") {
		t.Fatalf("ready prewarm did not publish the verified pair plus the genuinely unverified domain: %s", sourceBytes)
	}
}

func TestSmartHostsBuilderDefersIfDoHPoolBecomesUnreadyDuringImport(t *testing.T) {
	dataDir := t.TempDir()
	specs := []smartHostsSourceSpec{
		{ID: "source-a", Repository: "example/catalog", Path: "hosts.txt", Format: "hosts"},
	}
	client := &http.Client{Transport: smartHostsBuilderRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := ""
		switch request.URL.Host {
		case "api.github.com":
			body = "[{\"sha\":\"catalog-commit\"}]"
		case "raw.githubusercontent.com":
			body = "8.8.8.8 replacement.example\n"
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
	initialSource, err := parseSmartHostsSource([]byte("8.8.8.8 previous.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, initialSource, func(context.Context, string, string) error { return nil })
	manager.dataDir = dataDir
	runtime := &Runtime{}
	runtime.snapshot.Store(&Snapshot{cfg: Config{
		SmartHostsEnabled:    true,
		SmartHostsSourceMode: smartHostsSourceModeMultiSource,
	}})
	warmed := &UpstreamRuntime{
		cfg: Upstream{ID: "warmed-resolver"},
		bootstrap: &bootstrapResolver{
			selectedIP: "8.8.8.8",
			lastProbe:  []DoHIPProbeStatus{{IP: "8.8.8.8", Result: "ok"}},
			refreshed:  time.Now(),
		},
	}
	readinessChecks := 0
	discoveryCalls := 0
	builder := &smartHostsBuilder{
		dataDir:             dataDir,
		runtime:             runtime,
		manager:             manager,
		client:              client,
		sourceSpecsOverride: specs,
		warmedResolversFunc: func(*Snapshot) ([]*UpstreamRuntime, error) {
			readinessChecks++
			if readinessChecks == 1 {
				return []*UpstreamRuntime{warmed}, nil
			}
			return nil, errors.New("ActiveDoH selection expired during import")
		},
		discoverCandidatesFunc: func(context.Context, []string, []*UpstreamRuntime) (map[string][]string, int, error) {
			discoveryCalls++
			return map[string][]string{"replacement.example": {"9.9.9.9"}}, 1, nil
		},
	}
	builder.runCycle(context.Background(), smartHostsSourceModeMultiSource)

	if readinessChecks != 2 || discoveryCalls != 0 {
		t.Fatalf("Builder did not recheck readiness before prewarm: readiness_checks=%d discovery_calls=%d", readinessChecks, discoveryCalls)
	}
	if status := manager.status(); status.SourceDomains != 1 || status.SourceIPv4Candidates != 1 {
		t.Fatalf("previous Source was replaced after DoH pool became unready: %+v", status)
	}
	if state := builder.loadState(); !state.LastBuildAt.IsZero() {
		t.Fatalf("deferred build was recorded as completed: %+v", state)
	}
	if _, err := os.Stat(filepath.Join(dataDir, smartHostsSourceFile)); !os.IsNotExist(err) {
		t.Fatalf("Builder published a Source after losing DoH readiness: err=%v", err)
	}
}
func TestSmartHostsBuilderDiscardsPrewarmIfDoHPoolBecomesUnreadyBeforePublication(t *testing.T) {
	dataDir := t.TempDir()
	specs := []smartHostsSourceSpec{
		{ID: "source-a", Repository: "example/catalog", Path: "hosts.txt", Format: "hosts"},
	}
	client := &http.Client{Transport: smartHostsBuilderRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		body := ""
		switch request.URL.Host {
		case "api.github.com":
			body = "[{\"sha\":\"catalog-commit\"}]"
		case "raw.githubusercontent.com":
			body = "8.8.8.8 replacement.example\n"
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
	initialSource, err := parseSmartHostsSource([]byte("8.8.8.8 previous.example\n"))
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, initialSource, func(context.Context, string, string) error { return nil })
	manager.dataDir = dataDir
	runtime := &Runtime{}
	runtime.snapshot.Store(&Snapshot{cfg: Config{
		SmartHostsEnabled:    true,
		SmartHostsSourceMode: smartHostsSourceModeMultiSource,
	}})
	warmed := &UpstreamRuntime{
		cfg: Upstream{ID: "warmed-resolver"},
		bootstrap: &bootstrapResolver{
			selectedIP: "8.8.8.8",
			lastProbe:  []DoHIPProbeStatus{{IP: "8.8.8.8", Result: "ok"}},
			refreshed:  time.Now(),
		},
	}
	readinessChecks := 0
	discoveryCalls := 0
	builder := &smartHostsBuilder{
		dataDir:             dataDir,
		runtime:             runtime,
		manager:             manager,
		client:              client,
		sourceSpecsOverride: specs,
		warmedResolversFunc: func(*Snapshot) ([]*UpstreamRuntime, error) {
			readinessChecks++
			if readinessChecks <= 2 {
				return []*UpstreamRuntime{warmed}, nil
			}
			return nil, errors.New("ActiveDoH selection withdrawn during prewarm")
		},
		discoverCandidatesFunc: func(context.Context, []string, []*UpstreamRuntime) (map[string][]string, int, error) {
			discoveryCalls++
			return map[string][]string{"replacement.example": {"9.9.9.9"}}, 1, nil
		},
	}
	builder.runCycle(context.Background(), smartHostsSourceModeMultiSource)

	if readinessChecks != 3 || discoveryCalls != 1 {
		t.Fatalf("Builder did not recheck readiness immediately before publication: readiness_checks=%d discovery_calls=%d", readinessChecks, discoveryCalls)
	}
	if status := manager.status(); status.SourceDomains != 1 || status.SourceIPv4Candidates != 1 {
		t.Fatalf("previous Source was replaced after DoH pool became unready during prewarm: %+v", status)
	}
	if state := builder.loadState(); !state.LastBuildAt.IsZero() {
		t.Fatalf("discarded prewarm was recorded as completed: %+v", state)
	}
	if _, err := os.Stat(filepath.Join(dataDir, smartHostsSourceFile)); !os.IsNotExist(err) {
		t.Fatalf("Builder published a Source after losing DoH readiness during prewarm: err=%v", err)
	}
}

func TestSmartHostsRuntimeProbePinsCandidateAndOnlyChecksMatchingResolverHost(t *testing.T) {
	resolvers := []*UpstreamRuntime{
		{cfg: Upstream{ID: "resolver-a", URL: "https://doh-resolver-a.example/dns-query"}, client: &http.Client{}},
		{cfg: Upstream{ID: "resolver-b", URL: "https://doh-resolver-b.example/dns-query"}, client: &http.Client{}},
	}

	var factoryMu sync.Mutex
	factoryCalls := make(map[string]string)
	factoryReady := make(chan struct{})
	runtime := &Runtime{
		smartHostsDoHProbeClientFactory: func(ip, host string, timeout time.Duration) *http.Client {
			factoryMu.Lock()
			factoryCalls[host] = ip
			if len(factoryCalls) == len(resolvers) {
				close(factoryReady)
			}
			factoryMu.Unlock()
			// Both resolver goroutines must enter their pinned client factory
			// before either transport can win and cancel the other probe. This
			// makes the assertion independent of goroutine scheduling.
			select {
			case <-factoryReady:
			case <-time.After(time.Second):
				t.Errorf("not all resolver probes reached the pinned client factory: %+v", factoryCalls)
				return nil
			}
			if ip != "1.1.1.1" {
				t.Errorf("runtime probe dial IP=%s, want the stored candidate 1.1.1.1", ip)
			}
			switch host {
			case "doh-resolver-a.example":
				// This TLS hostname does not identify the stored endpoint IP.
				return &http.Client{Transport: smartHostsBuilderRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, errors.New("TLS certificate does not match endpoint")
				})}
			case "doh-resolver-b.example":
				return &http.Client{Transport: smartHostsBuilderEndpointRoundTripper{
					serverIP: ip, answerIP: "142.250.72.14",
				}}
			default:
				t.Errorf("unexpected DoH TLS hostname %q", host)
				return nil
			}
		},
	}

	var accessMu sync.Mutex
	var accessed []string
	err := probeSmartHostsDoHWithResolvers(
		context.Background(),
		runtime,
		"1.1.1.1",
		"2407.pl",
		resolvers,
		func(_ context.Context, targetIP, domain string) error {
			if domain != "2407.pl" {
				return errors.New("target HTTPS probe used the wrong domain")
			}
			accessMu.Lock()
			accessed = append(accessed, targetIP)
			accessMu.Unlock()
			return nil
		},
	)
	if err != nil {
		t.Fatalf("runtime Smart Hosts probe failed: %v", err)
	}

	factoryMu.Lock()
	if len(factoryCalls) != 2 || factoryCalls["doh-resolver-a.example"] != "1.1.1.1" ||
		factoryCalls["doh-resolver-b.example"] != "1.1.1.1" {
		t.Fatalf("candidate IP was not pinned for every eligible resolver: %+v", factoryCalls)
	}
	factoryMu.Unlock()

	accessMu.Lock()
	defer accessMu.Unlock()
	if !reflect.DeepEqual(accessed, []string{"142.250.72.14"}) {
		t.Fatalf("target HTTPS checks=%v, want only the TLS-matching resolver's target A IP", accessed)
	}
}

func TestSmartHostsRuntimeProbePinsBezmezhauSourceCandidate(t *testing.T) {
	const candidateIP = "143.20.64.55"
	upstream := &UpstreamRuntime{
		cfg:    Upstream{ID: "bezmezhau", URL: "https://dns.bezmezhau.com/dns-query"},
		client: &http.Client{},
	}
	var factoryCalled bool
	runtime := &Runtime{
		smartHostsDoHProbeClientFactory: func(ip, host string, timeout time.Duration) *http.Client {
			factoryCalled = true
			if ip != candidateIP || host != "dns.bezmezhau.com" {
				t.Fatalf("pinned DoH target=%s host=%s, want %s / dns.bezmezhau.com", ip, host, candidateIP)
			}
			return &http.Client{Transport: smartHostsBuilderEndpointRoundTripper{
				serverIP: ip, answerIP: "172.66.159.63",
			}}
		},
	}
	var target string
	err := probeSmartHostsDoHWithResolvers(
		context.Background(),
		runtime,
		candidateIP,
		"4pda.to",
		[]*UpstreamRuntime{upstream},
		func(_ context.Context, targetIP, domain string) error {
			if domain != "4pda.to" {
				return errors.New("target HTTPS probe used the wrong domain")
			}
			target = targetIP
			return nil
		},
	)
	if err != nil {
		t.Fatalf("pinned runtime probe for 4pda.to failed: %v", err)
	}
	if !factoryCalled || target != "172.66.159.63" {
		t.Fatalf("pinned probe factory called=%t target A=%s, want Cloudflare A 172.66.159.63", factoryCalled, target)
	}
}

func TestSmartHostsBuilderRejectsDomainWhenHTTPSAccessCheckFails(t *testing.T) {
	resolver := &UpstreamRuntime{
		cfg: Upstream{ID: "resolver-a", URL: "https://doh.example/dns-query"},
		client: &http.Client{Transport: smartHostsBuilderEndpointRoundTripper{
			serverIP: "8.8.8.8", answerIP: "93.184.216.34",
		}},
	}
	runtime := &Runtime{smartHostsHTTPSProbe: func(context.Context, string, string) error {
		return errors.New("target site HTTPS access failed")
	}}
	builder := &smartHostsBuilder{runtime: runtime}

	verified, checked, err := builder.discoverCandidates(context.Background(), []string{"2407.pl"}, []*UpstreamRuntime{resolver})
	if err != nil {
		t.Fatal(err)
	}
	if checked != 1 {
		t.Fatalf("DNS/access checks=%d, want one check", checked)
	}
	if len(verified) != 0 {
		t.Fatalf("DoH endpoint was published even though PR #44 HTTPS access validation failed: %v", verified)
	}
}

func TestSmartHostsDoHSelectedIPv4RequiresVerifiedSelectedEndpoint(t *testing.T) {
	upstream := &UpstreamRuntime{bootstrap: &bootstrapResolver{
		selectedIP: "8.8.8.8",
		lastProbe: []DoHIPProbeStatus{
			{IP: "8.8.8.8", Result: "ok"},
			{IP: "1.1.1.1", Result: "ok"},
		},
	}}
	if got := smartHostsDoHSelectedIPv4(upstream); got != "8.8.8.8" {
		t.Fatalf("selected DoH endpoint IP=%q, want 8.8.8.8", got)
	}
	upstream.bootstrap.mu.Lock()
	upstream.bootstrap.lastProbe[0].Result = "error"
	upstream.bootstrap.mu.Unlock()
	if got := smartHostsDoHSelectedIPv4(upstream); got != "" {
		t.Fatalf("unhealthy selected DoH endpoint must be rejected, got %q", got)
	}
	upstream.bootstrap.mu.Lock()
	upstream.bootstrap.lastProbe = nil
	upstream.bootstrap.mu.Unlock()
	if got := smartHostsDoHSelectedIPv4(upstream); got != "" {
		t.Fatalf("selected DoH endpoint without probe history must be rejected, got %q", got)
	}
}

func TestSmartHostsBuilderPreparesLegacyCacheBeforeManagerStartup(t *testing.T) {
	dataDir := t.TempDir()
	rawSource := []byte("8.8.8.8 alpha.example\n1.1.1.1 beta.example\n")
	source, err := parseSmartHostsSource(rawSource)
	if err != nil {
		t.Fatal(err)
	}
	legacyCache := map[string][]string{
		"alpha.example": {"8.8.8.8"},
		"beta.example":  {"1.1.1.1"},
	}
	if err := writeAtomicFile(filepath.Join(dataDir, smartHostsSourceFile), rawSource, 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(filepath.Join(dataDir, smartHostsCacheFile), serializeSmartHostsCache(legacyCache), 0600); err != nil {
		t.Fatal(err)
	}

	manager := newSmartHostsManager(dataDir)
	manager.setExternalRefresh(false)
	builder := &smartHostsBuilder{dataDir: dataDir, manager: manager}
	state := smartHostsBuilderState{
		SourceCommits:        map[string]string{"legacy-source": "old-commit"},
		LastBuildFingerprint: "legacy-eager-builder",
		LastBuildAt:          time.Now().UTC(),
	}
	if err := builder.saveState(state); err != nil {
		t.Fatal(err)
	}

	// The migration runs while the manager is still disabled; only after it
	// succeeds is the persisted source/cache pair restored into Runtime.
	if err := builder.prepareRuntimeCache(); err != nil {
		t.Fatal(err)
	}
	if manager.status().Enabled {
		t.Fatal("cache migration unexpectedly enabled Smart Hosts")
	}
	cacheBytes, err := os.ReadFile(filepath.Join(dataDir, smartHostsCacheFile))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(cacheBytes), string(serializeSmartHostsCache(map[string][]string{})); got != want {
		t.Fatalf("startup migration left a legacy eager cache: got %q want %q", got, want)
	}
	sourceBytes, err := os.ReadFile(filepath.Join(dataDir, smartHostsSourceFile))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sourceBytes, rawSource) {
		t.Fatalf("startup migration changed Builder source: %q", sourceBytes)
	}

	manager.start()
	t.Cleanup(manager.stop)
	status := manager.status()
	if !status.Enabled || status.SourceDomains != len(source.domains) || status.CacheDomains != 0 || status.CacheIPv4 != 0 {
		t.Fatalf("manager startup restored unexpected cache state: %+v", status)
	}
}

func TestSmartHostsBuilderMigratesLegacyEagerCacheOnceAndKeepsSource(t *testing.T) {
	dataDir := t.TempDir()
	rawSource := []byte("8.8.8.8 alpha.example\n1.1.1.1 beta.example\n")
	source, err := parseSmartHostsSource(rawSource)
	if err != nil {
		t.Fatal(err)
	}
	manager := newEnabledSmartHostsForTest(t, source, func(context.Context, string, string) error { return nil })
	manager.dataDir = dataDir
	manager.cache = map[string][]string{
		"alpha.example": {"8.8.8.8"},
		"beta.example":  {"1.1.1.1"},
	}
	if err := writeAtomicFile(filepath.Join(dataDir, smartHostsSourceFile), rawSource, 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(filepath.Join(dataDir, smartHostsCacheFile), serializeSmartHostsCache(manager.cache), 0600); err != nil {
		t.Fatal(err)
	}

	builder := &smartHostsBuilder{dataDir: dataDir, manager: manager}
	state := smartHostsBuilderState{LastBuildFingerprint: "legacy-builder-fingerprint"}
	if err := builder.migrateLegacyRuntimeCache(&state); err != nil {
		t.Fatal(err)
	}
	if state.CachePopulationVersion != smartHostsBuilderCachePopulationVersion {
		t.Fatalf("cache population version=%d, want %d", state.CachePopulationVersion, smartHostsBuilderCachePopulationVersion)
	}
	if status := manager.status(); status.CacheDomains != 0 || status.CacheIPv4 != 0 {
		t.Fatalf("legacy eager cache was not cleared: %+v", status)
	}
	sourceAfter, err := os.ReadFile(filepath.Join(dataDir, smartHostsSourceFile))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sourceAfter, rawSource) {
		t.Fatalf("migration changed verified Builder source: %q", sourceAfter)
	}
	cacheAfter, err := os.ReadFile(filepath.Join(dataDir, smartHostsCacheFile))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(cacheAfter), string(serializeSmartHostsCache(map[string][]string{})); got != want {
		t.Fatalf("migrated Runtime cache=%q, want empty %q", got, want)
	}

	// Once migrated, subsequent Builder cycles must not clear entries added
	// through the normal client-driven on-demand path.
	manager.mu.Lock()
	manager.cache["alpha.example"] = []string{"8.8.8.8"}
	manager.mu.Unlock()
	if err := writeAtomicFile(filepath.Join(dataDir, smartHostsCacheFile), serializeSmartHostsCache(map[string][]string{
		"alpha.example": {"8.8.8.8"},
	}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := builder.migrateLegacyRuntimeCache(&state); err != nil {
		t.Fatal(err)
	}
	if got := smartHostsCacheSnapshot(manager, "alpha.example"); !reflect.DeepEqual(got, []string{"8.8.8.8"}) {
		t.Fatalf("already-migrated client cache was cleared: %v", got)
	}
}

func TestSmartHostsBuilderSnapshotMatchesHarmlessRuntimeReload(t *testing.T) {
	start := &Snapshot{
		cfg: Config{
			SmartDNSEnabled:      true,
			SmartHostsEnabled:    true,
			SmartHostsSourceMode: smartHostsSourceModeMultiSource,
			DoHTimeoutSeconds:    5,
			Groups:               []Group{{ID: "default", Upstreams: []string{"resolver-a"}}},
		},
		activeDoHGeneration: 7,
	}
	// A config reload creates a new Snapshot object and loadedAt timestamp,
	// but must not discard the build when its relevant inputs are unchanged.
	reloaded := &Snapshot{
		cfg: Config{
			SmartDNSEnabled:      true,
			SmartHostsEnabled:    true,
			SmartHostsSourceMode: smartHostsSourceModeMultiSource,
			DoHTimeoutSeconds:    5,
			Groups:               []Group{{ID: "default", Upstreams: []string{"resolver-a"}}},
		},
		activeDoHGeneration: 7,
		loadedAt:            time.Now().UTC(),
	}
	if !smartHostsBuilderSnapshotMatches(start, reloaded, smartHostsSourceModeMultiSource) {
		t.Fatal("harmless runtime snapshot replacement must not invalidate the Builder result")
	}

	changedGeneration := *reloaded
	changedGeneration.activeDoHGeneration++
	if smartHostsBuilderSnapshotMatches(start, &changedGeneration, smartHostsSourceModeMultiSource) {
		t.Fatal("changed ActiveDoH configuration must invalidate the Builder result")
	}

	changedTimeout := *reloaded
	changedTimeout.cfg.DoHTimeoutSeconds++
	if smartHostsBuilderSnapshotMatches(start, &changedTimeout, smartHostsSourceModeMultiSource) {
		t.Fatal("changed DoH timeout must invalidate the Builder result")
	}

	disabled := *reloaded
	disabled.cfg.SmartHostsEnabled = false
	if smartHostsBuilderSnapshotMatches(start, &disabled, smartHostsSourceModeMultiSource) {
		t.Fatal("disabled Smart Hosts must invalidate the Builder result")
	}

	changedMode := *reloaded
	changedMode.cfg.SmartHostsSourceMode = smartHostsSourceModeRussiaFancy
	if smartHostsBuilderSnapshotMatches(start, &changedMode, smartHostsSourceModeMultiSource) {
		t.Fatal("changed source mode must invalidate the Builder result")
	}

	changedSmartDNS := *reloaded
	changedSmartDNS.cfg.SmartDNSEnabled = false
	if !smartHostsBuilderSnapshotMatches(start, &changedSmartDNS, smartHostsSourceModeMultiSource) {
		t.Fatal("toggling SmartDNS must not invalidate Smart Hosts domain verification")
	}

	changedGroups := *reloaded
	changedGroups.cfg.Groups = []Group{{ID: "other", Upstreams: []string{"resolver-a"}}}
	if smartHostsBuilderSnapshotMatches(start, &changedGroups, smartHostsSourceModeMultiSource) {
		t.Fatal("changed DNS groups must invalidate the Builder result")
	}
}

func TestSmartHostsBuilderRunCycleUsesWarmedDoHEndpointIPsAndSerializesConcurrentCycles(t *testing.T) {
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
	discoveryStarted := make(chan struct{})
	releaseDiscovery := make(chan struct{})
	var discoveryOnce sync.Once
	var callsMu sync.Mutex
	var discoveryCalls int
	warmed := &UpstreamRuntime{
		cfg: Upstream{ID: "warmed-test-resolver"},
		bootstrap: &bootstrapResolver{
			selectedIP: "8.8.8.8",
			lastProbe:  []DoHIPProbeStatus{{IP: "8.8.8.8", Result: "ok"}},
			refreshed:  time.Now(),
		},
	}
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
			return []*UpstreamRuntime{warmed}, nil
		},
		discoverCandidatesFunc: func(ctx context.Context, domains []string, resolvers []*UpstreamRuntime) (map[string][]string, int, error) {
			callsMu.Lock()
			discoveryCalls++
			callsMu.Unlock()
			if !reflect.DeepEqual(domains, []string{"alpha.example", "beta.example"}) {
				return nil, 0, errors.New("unexpected combined domain catalog")
			}
			if len(resolvers) != 1 || resolvers[0].cfg.ID != "warmed-test-resolver" {
				return nil, 0, errors.New("Builder did not use the warmed resolver fixture")
			}
			discoveryOnce.Do(func() { close(discoveryStarted) })
			select {
			case <-releaseDiscovery:
			case <-ctx.Done():
				return nil, 0, ctx.Err()
			}
			return map[string][]string{
				"alpha.example": {"8.8.8.8", "8.8.4.4"},
				"beta.example":  {"8.8.8.8"},
			}, 3, nil
		},
	}

	firstDone := make(chan struct{})
	go func() {
		builder.runCycle(context.Background(), mode)
		close(firstDone)
	}()
	select {
	case <-discoveryStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first Builder cycle did not reach warmed DoH domain verification")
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
	close(releaseDiscovery)

	for name, done := range map[string]chan struct{}{"first": firstDone, "second": secondDone} {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s Builder cycle did not complete", name)
		}
	}

	callsMu.Lock()
	gotDiscoveryCalls := discoveryCalls
	callsMu.Unlock()
	if gotDiscoveryCalls != 1 {
		t.Fatalf("concurrent runCycle calls performed duplicate discovery: calls=%d", gotDiscoveryCalls)
	}
	status := manager.status()
	if status.SourceDomains != 2 || status.SourceIPv4Candidates != 3 || status.CacheDomains != 0 || status.CacheIPv4 != 0 {
		t.Fatalf("Builder must publish all verified DoH pairs to source without eagerly filling Runtime cache: %+v", status)
	}
	sourceBytes, err := os.ReadFile(filepath.Join(dataDir, smartHostsSourceFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"8.8.8.8 alpha.example",
		"8.8.4.4 alpha.example",
		"8.8.8.8 beta.example",
	} {
		if !strings.Contains(string(sourceBytes), expected) {
			t.Errorf("source file missing verified pair %q: %s", expected, sourceBytes)
		}
	}
	if strings.Contains(string(sourceBytes), "alpha.example 8.8.8.8") {
		t.Fatalf("source file must use DoH endpoint IP first: %s", sourceBytes)
	}
	cacheBytes, err := os.ReadFile(filepath.Join(dataDir, smartHostsCacheFile))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(cacheBytes), "# hostname;ipv4[,ipv4...]\n"; got != want {
		t.Fatalf("Builder eagerly wrote the Runtime cache: got %q, want empty cache %q", got, want)
	}

	// A real DNS request goes through handleDNS -> resolveA -> probe and is
	// the only event that should lazily populate the Runtime cache.
	runtime.smartHosts = manager
	runtime.dnsSem = make(chan struct{}, 1)
	runtime.snapshot.Store(&Snapshot{cfg: Config{SmartHostsEnabled: true}})
	response := runtime.handleDNS(makeDNSQuery("alpha.example", 1))
	addresses, err := parseARecords(response)
	if err != nil || len(addresses) == 0 {
		t.Fatalf("client DNS request did not receive its verified DoH endpoint IPs: addresses=%v err=%v", addresses, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for manager.status().CacheIPv4 != 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := smartHostsCacheSnapshot(manager, "alpha.example"); !reflect.DeepEqual(got, []string{"8.8.4.4", "8.8.8.8"}) {
		t.Fatalf("client lookup did not lazily populate alpha's verified candidates: %v", got)
	}
	if got := smartHostsCacheSnapshot(manager, "beta.example"); len(got) != 0 {
		t.Fatalf("unrequested beta domain was eagerly cached: %v", got)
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
func TestSmartHostsBuilderKeepsSelectedResolverDuringTransientRequiredFailure(t *testing.T) {
	health := map[string]smartHostsBuilderResolverHealth{
		"selected": {required: 2, requiredPassed: 1},
		"healthy":  {required: 2, requiredPassed: 2},
		"degraded": {required: 2, requiredPassed: 1},
		"optional": {required: 0, requiredPassed: 0},
	}

	got := smartHostsBuilderResolverIDs(health, "selected")
	want := []string{"selected", "healthy"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("eligible resolvers=%v want %v", got, want)
	}
}
