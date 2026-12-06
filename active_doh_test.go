package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

var activeDoHTestDomains = []string{"gemini.google.com", "notebook.google.com", "accounts.google.com"}

func activeDoHTestFixture() (*Runtime, *Snapshot) {
	now := time.Now()
	bootstrap := &bootstrapResolver{
		host:       "resolver.example.test",
		ips:        []string{"10.0.0.1", "1.1.1.1", "2001:4860:4860::8888"},
		refreshed:  now,
		refreshFor: time.Hour,
	}
	upstream := &UpstreamRuntime{
		cfg:       Upstream{ID: "primary", URL: "https://resolver.example.test/dns-query"},
		bootstrap: bootstrap,
	}
	checks := make([]Check, 0, len(activeDoHTestDomains))
	for _, domain := range activeDoHTestDomains {
		checks = append(checks, Check{Domain: domain})
	}
	snapshot := &Snapshot{
		activeDoHGeneration: 7,
		upstreams:           map[string]*UpstreamRuntime{"primary": upstream},
		groups:              map[string]Group{"default": {Checks: checks}},
	}
	runtime := &Runtime{
		activeDoHSelector: activedoh.NewSelector(activedoh.DefaultPolicy()),
		cache:             make(map[string]cacheItem),
		health:            make(map[string]map[string]HealthEntry),
		active:            make(map[string]string),
	}
	runtime.snapshot.Store(snapshot)
	return runtime, snapshot
}

func TestActiveDoHLoopBackoffAndRecoveryCadence(t *testing.T) {
	// Simulate six consecutive failed selection cycles, recovery, and one
	// subsequent failure. The last failure must restart at the 15s base delay.
	outcomes := []bool{false, false, false, false, false, false, true, false}
	var cycle int
	var waits []time.Duration
	var logs bytes.Buffer

	selectCycle := func(context.Context) bool {
		if cycle >= len(outcomes) {
			t.Fatal("selection loop ran more cycles than the controlled outage")
		}
		result := outcomes[cycle]
		cycle++
		return result
	}
	wait := func(_ context.Context, delay time.Duration, _ <-chan struct{}) bool {
		waits = append(waits, delay)
		return len(waits) < len(outcomes)
	}
	logf := func(level, format string, args ...any) {
		_, _ = fmt.Fprintf(&logs, "%s ", level)
		_, _ = fmt.Fprintf(&logs, format, args...)
		_ = logs.WriteByte('\n')
	}

	runActiveDoHLoop(context.Background(), nil, selectCycle, wait, logf)

	want := []time.Duration{
		15 * time.Second,
		30 * time.Second,
		60 * time.Second,
		120 * time.Second,
		240 * time.Second,
		activeDoHProbeInterval, // the sixth failure is capped at the normal interval
		activeDoHProbeInterval, // healthy selection restores the normal cadence
		15 * time.Second,       // a later failure starts a fresh backoff sequence
	}
	if cycle != len(outcomes) || len(waits) != len(want) {
		t.Fatalf("cycles=%d waits=%v, want %d cycles and %d waits", cycle, waits, len(outcomes), len(want))
	}
	for i := range want {
		if waits[i] != want[i] {
			t.Errorf("wait[%d]=%s, want %s", i, waits[i], want[i])
		}
	}

	logOutput := logs.String()
	retryFailures := []int{1, 2, 3, 4, 5, 6, 0, 1}
	for i, failures := range retryFailures {
		if failures == 0 {
			continue // the recovery message records the regular cadence instead
		}
		entry := fmt.Sprintf("retry scheduled failures=%d delay=%s", failures, want[i])
		if !strings.Contains(logOutput, entry) {
			t.Errorf("retry log does not contain %q: %s", entry, logOutput)
		}
	}
	if !strings.Contains(logOutput, "selection recovered; regular probe cadence restored interval=5m0s") {
		t.Fatalf("recovery log did not announce normal cadence: %s", logOutput)
	}
}

func TestWaitForActiveDoHHandlesTimerTriggerAndCancellation(t *testing.T) {
	if !waitForActiveDoH(context.Background(), time.Millisecond, nil) {
		t.Fatal("timer expiry should schedule the next selection cycle")
	}

	trigger := make(chan struct{}, 1)
	trigger <- struct{}{}
	if !waitForActiveDoH(context.Background(), time.Hour, trigger) {
		t.Fatal("an explicit trigger should schedule the next selection cycle")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitForActiveDoH(ctx, time.Hour, nil) {
		t.Fatal("context cancellation should stop the ActiveDoH loop")
	}
}

func TestActiveDoHLoopStopsWhenContextIsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	(&Runtime{}).activeDoHLoop(ctx)
}

func TestActiveDoHCandidatesFilterAndSortConfiguredUpstreams(t *testing.T) {
	now := time.Now()
	makeBootstrap := func(host string, ips []string) *bootstrapResolver {
		return &bootstrapResolver{
			host: host, ips: ips, refreshed: now, refreshFor: time.Hour,
		}
	}
	snapshot := &Snapshot{cfg: Config{SmartDNSEnabled: true}, upstreams: map[string]*UpstreamRuntime{
		"z-good": {
			cfg:       Upstream{ID: "z-good", URL: "https://z.example.test/dns-query"},
			bootstrap: makeBootstrap("z.example.test", []string{"10.0.0.1", "1.1.1.1", "2001:4860:4860::8888"}),
		},
		"a-private": {
			cfg:       Upstream{ID: "a-private", URL: "https://private.example.test/dns-query"},
			bootstrap: makeBootstrap("private.example.test", []string{"10.0.0.2"}),
		},
		"no-bootstrap": {
			cfg: Upstream{ID: "no-bootstrap", URL: "https://missing.example.test/dns-query"},
		},
		"blank-url": {
			cfg:       Upstream{ID: "blank-url"},
			bootstrap: makeBootstrap("blank.example.test", []string{"1.1.1.1"}),
		},
		"nil-runtime": nil,
	}}

	candidates := (&Runtime{}).activeDoHCandidates(context.Background(), snapshot)
	if len(candidates) != 1 {
		t.Fatalf("got %d candidates, want only z-good: %+v", len(candidates), candidates)
	}
	got := candidates[0]
	if got.ServerID != "z-good" || got.Hostname != "z.example.test" {
		t.Fatalf("unexpected candidate identity: %+v", got)
	}
	if len(got.IPv4) != 1 || got.IPv4[0] != "1.1.1.1" {
		t.Fatalf("IPv4 candidates=%v, want only public 1.1.1.1", got.IPv4)
	}
	if len(got.IPv6) != 1 || got.IPv6[0] != "2001:4860:4860::8888" {
		t.Fatalf("IPv6 candidates=%v, want public Google IPv6 address", got.IPv6)
	}
}

func TestActiveDoHChecksUseAllConfiguredDomains(t *testing.T) {
	control := activeDoHTestDomains[0]
	snapshot := &Snapshot{cfg: Config{SmartDNSEnabled: true}, groups: map[string]Group{
		"z-later": {Checks: []Check{
			{Domain: control, HTTPURL: "https://later.example.test/"},
		}},
		"a-first": {Checks: []Check{
			{Domain: "  "},
			{Domain: "unrelated.example.test", HTTPURL: "https://unrelated.example.test/"},
			{Domain: " " + strings.ToUpper(control) + ". ", HTTPURL: "https://first.example.test/", Required: true},
		}},
	}}
	checks := activeDoHChecks(snapshot)
	if len(checks) != 2 {
		t.Fatalf("got %d checks, want both configured domains: %+v", len(checks), checks)
	}
	if got := checks[control]; got.HTTPURL != "https://first.example.test/" || !got.Required {
		t.Fatalf("the first normalized duplicate-domain check was not retained: %+v", got)
	}
	if got := checks["unrelated.example.test"]; got.HTTPURL != "https://unrelated.example.test/" {
		t.Fatalf("editable custom check was not retained: %+v", got)
	}
}

func TestRunActiveDoHSelectionUnavailableAndCanceledStates(t *testing.T) {
	if !(&Runtime{}).runActiveDoHSelectionWithProbe(context.Background(), nil) {
		t.Fatal("a disabled selector should be treated as a skipped cycle")
	}

	runtime := &Runtime{activeDoHSelector: activedoh.NewSelector(activedoh.DefaultPolicy())}
	if !runtime.runActiveDoHSelectionWithProbe(context.Background(), nil) {
		t.Fatal("a missing snapshot should be treated as a skipped cycle")
	}

	snapshot := &Snapshot{activeDoHGeneration: 1, upstreams: map[string]*UpstreamRuntime{}}
	runtime.snapshot.Store(snapshot)
	if runtime.runActiveDoHSelectionWithProbe(context.Background(), nil) {
		t.Fatal("an empty candidate set must withdraw the selection and request a retry")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runtime.snapshot.Store(&Snapshot{activeDoHGeneration: 2, upstreams: map[string]*UpstreamRuntime{}})
	if !runtime.runActiveDoHSelectionWithProbe(ctx, nil) {
		t.Fatal("a cancelled selection cycle should be discarded, not counted as an outage")
	}
}

func TestRunActiveDoHSelectionWithProbeSelectsHealthyCandidate(t *testing.T) {
	runtime, _ := activeDoHTestFixture()
	var probeCalls atomic.Int32
	probe := func(_ context.Context, job activeDoHProbeJob, now time.Time) activedoh.ProbeResult {
		probeCalls.Add(1)
		return activedoh.ProbeResult{
			ServerID: job.serverID, Domain: job.domain, Success: true, CheckedAt: now,
		}
	}
	if !runtime.runActiveDoHSelectionWithProbe(context.Background(), probe) {
		t.Fatal("all successful control probes should produce a healthy selection")
	}
	if want := int32(len(activeDoHTestDomains)); probeCalls.Load() != want {
		t.Fatalf("probe calls=%d, want one for each of %d control domains", probeCalls.Load(), want)
	}
	selection, ok := runtime.activeDoHSelector.Current(time.Now())
	if !ok || selection.Candidate.ServerID != "primary" || selection.Score != len(activeDoHTestDomains) {
		t.Fatalf("unexpected active selection: %+v, present=%t", selection, ok)
	}
}

func TestRunActiveDoHSelectionWithProbeWithdrawsDuringOutage(t *testing.T) {
	runtime, _ := activeDoHTestFixture()
	probe := func(_ context.Context, job activeDoHProbeJob, now time.Time) activedoh.ProbeResult {
		return activedoh.ProbeResult{
			ServerID: job.serverID, Domain: job.domain, CheckedAt: now, Error: "simulated outage",
		}
	}
	if runtime.runActiveDoHSelectionWithProbe(context.Background(), probe) {
		t.Fatal("a candidate that failed every control probe must not be selected")
	}
	if _, ok := runtime.activeDoHSelector.Current(time.Now()); ok {
		t.Fatal("outage simulation left an active endpoint selected")
	}
}

func TestRunActiveDoHSelectionDiscardsChangedConfiguration(t *testing.T) {
	runtime, snapshot := activeDoHTestFixture()
	probe := func(_ context.Context, job activeDoHProbeJob, now time.Time) activedoh.ProbeResult {
		changed := *snapshot
		changed.activeDoHGeneration++
		runtime.snapshot.Store(&changed)
		return activedoh.ProbeResult{
			ServerID: job.serverID, Domain: job.domain, Success: true, CheckedAt: now,
		}
	}
	if !runtime.runActiveDoHSelectionWithProbe(context.Background(), probe) {
		t.Fatal("a selection cycle invalidated by reload should be discarded")
	}
	if _, ok := runtime.activeDoHSelector.Current(time.Now()); ok {
		t.Fatal("a selection from a stale configuration generation must not be published")
	}
}

func TestActiveDoHCandidatesRejectMalformedAndNonPublicAddresses(t *testing.T) {
	now := time.Now()
	snapshot := &Snapshot{upstreams: map[string]*UpstreamRuntime{
		"private": {
			cfg:       Upstream{ID: "private", URL: "https://private.example.test/dns-query"},
			bootstrap: &bootstrapResolver{host: "private.example.test", ips: []string{"10.0.0.1"}, refreshed: now, refreshFor: time.Hour},
		},
		"invalid-ip": {
			cfg:       Upstream{ID: "invalid-ip", URL: "https://invalid.example.test/dns-query"},
			bootstrap: &bootstrapResolver{host: "invalid.example.test", ips: []string{"not-an-ip"}, refreshed: now, refreshFor: time.Hour},
		},
	}}
	if got := (&Runtime{}).activeDoHCandidates(context.Background(), snapshot); len(got) != 0 {
		t.Fatalf("private or malformed bootstrap addresses must not become candidates: %+v", got)
	}
}

func TestActiveDoHCheckQTypesAreHonoredByTheDNSExecutor(t *testing.T) {
	tests := []struct {
		name  string
		qtype []uint16
		want  []uint16
	}{
		{name: "A only", qtype: []uint16{1}, want: []uint16{1}},
		{name: "AAAA only", qtype: []uint16{28}, want: []uint16{28}},
		{name: "multiple and deduplicated", qtype: []uint16{28, 1, 28}, want: []uint16{28, 1}},
		{name: "empty defaults to A and AAAA", qtype: nil, want: []uint16{1, 28}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			oldQuery := queryActiveDoHDNSFunc
			defer func() { queryActiveDoHDNSFunc = oldQuery }()
			var got []uint16
			queryActiveDoHDNSFunc = func(_ context.Context, _ *UpstreamRuntime, query []byte) ([]byte, string, error) {
				_, qtype, _, err := parseQuestion(query)
				if err != nil {
					return nil, "", err
				}
				got = append(got, qtype)
				return activeDoHTestDNSAnswer(query, qtype), "primary", nil
			}

			job := activeDoHProbeJob{
				serverID: "primary",
				upstream: &UpstreamRuntime{cfg: Upstream{ID: "primary"}},
				domain:   "example.test",
				check:    Check{Domain: "example.test", QTypes: test.qtype},
				plan:     activeDoHProbePlanFor(Config{SmartDNSEnabled: false, IPv6Enabled: false}),
			}
			addresses, dnsOK, err := (&Runtime{}).lookupActiveDoHWebsiteIPs(context.Background(), job)
			if err != nil || !dnsOK || len(addresses) == 0 {
				t.Fatalf("lookup addresses=%v dnsOK=%t err=%v", addresses, dnsOK, err)
			}
			if len(got) != len(test.want) {
				t.Fatalf("queried QTypes=%v, want %v", got, test.want)
			}
			for i := range test.want {
				if got[i] != test.want[i] {
					t.Fatalf("queried QTypes=%v, want %v", got, test.want)
				}
			}
		})
	}
}

func activeDoHTestDNSAnswer(query []byte, qtype uint16) []byte {
	_, _, questionEnd, err := parseQuestion(query)
	if err != nil {
		return nil
	}
	response := append([]byte(nil), query...)
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	binary.BigEndian.PutUint16(response[6:8], 1)
	var address []byte
	switch qtype {
	case 1:
		address = net.ParseIP("8.8.8.8").To4()
	case 28:
		address = net.ParseIP("2001:4860:4860::8888").To16()
	default:
		return nil
	}
	record := []byte{0xc0, 0x0c, byte(qtype >> 8), byte(qtype), 0, 1, 0, 0, 0, 60, 0, 0}
	binary.BigEndian.PutUint16(record[10:12], uint16(len(address)))
	response = append(response[:questionEnd], record...)
	response = append(response, address...)
	return response
}

func TestActiveDoHDuplicateChecksMergeRequiredAndQTypes(t *testing.T) {
	snapshot := &Snapshot{groups: map[string]Group{
		"first":  {Checks: []Check{{Domain: "Example.Test.", QTypes: []uint16{1}}}},
		"second": {Checks: []Check{{Domain: "example.test", QTypes: []uint16{28}, Required: true}}},
	}}
	checks := activeDoHChecks(snapshot)
	got, exists := checks["example.test"]
	if !exists || !got.Required || len(got.QTypes) != 2 || got.QTypes[0] != 1 || got.QTypes[1] != 28 {
		t.Fatalf("duplicate check did not preserve required/qtype union: %+v", got)
	}
}

func TestSharedCheckExecutorFeedsHealthAndSelectorFromTheSameResults(t *testing.T) {
	runtime, snapshot := activeDoHTestFixture()
	group := snapshot.groups["default"]
	group.Upstreams = []string{"primary"}
	snapshot.groups["default"] = group
	snapshot.cfg.Health = HealthConfig{IntervalSeconds: 30, TimeoutSeconds: 5, FailureThreshold: 1, SuccessThreshold: 1}
	defaultGroup := snapshot.groups["default"]
	defaultGroup.Upstreams = []string{"primary"}
	snapshot.groups["default"] = defaultGroup

	var calls atomic.Int32
	probe := func(_ context.Context, job activeDoHProbeJob, now time.Time) activedoh.ProbeResult {
		calls.Add(1)
		return activedoh.ProbeResult{
			ServerID: job.serverID, Domain: job.domain, Required: job.check.Required,
			Success: true, DNSOK: true, HTTPChecked: true, HTTPOK: true, HTTPStatus: 200,
			CheckedAt: now, Duration: 12 * time.Millisecond,
		}
	}
	if !runtime.runActiveDoHSelectionWithProbe(context.Background(), probe) {
		t.Fatal("shared successful CheckExecutor cycle should select the healthy candidate")
	}
	if want := int32(len(activeDoHTestDomains)); calls.Load() != want {
		t.Fatalf("network observations=%d, want %d (one per candidate/check)", calls.Load(), want)
	}
	entry := runtime.health["default"]["primary"]
	if entry.State != "up" || len(entry.Checks) != len(activeDoHTestDomains) {
		t.Fatalf("same observations were not published to Health Monitor: %+v", entry)
	}
	for _, check := range entry.Checks {
		if !check.DNSOK || !check.HTTPChecked || !check.HTTPOK || check.HTTPStatus != 200 {
			t.Fatalf("Health Monitor lost shared DNS/HTTPS observations: %+v", check)
		}
	}
	if selected, ok := runtime.activeDoHSelector.Current(time.Now()); !ok || selected.Candidate.ServerID != "primary" {
		t.Fatalf("ActiveDoH did not consume the shared observations: %+v (present=%t)", selected, ok)
	}
}

func TestExplicitCheckAAAAIsQueriedButNotPublishedByIPv4OnlySmartDNS(t *testing.T) {
	oldQuery := queryActiveDoHDNSFunc
	defer func() { queryActiveDoHDNSFunc = oldQuery }()
	var got []uint16
	queryActiveDoHDNSFunc = func(_ context.Context, _ *UpstreamRuntime, query []byte) ([]byte, string, error) {
		_, qtype, _, err := parseQuestion(query)
		if err != nil {
			return nil, "", err
		}
		got = append(got, qtype)
		return activeDoHTestDNSAnswer(query, qtype), "primary", nil
	}

	job := activeDoHProbeJob{
		serverID: "primary",
		upstream: &UpstreamRuntime{cfg: Upstream{ID: "primary"}},
		domain:   "example.test",
		check:    Check{Domain: "example.test", QTypes: []uint16{28}},
		plan:     activeDoHProbePlanFor(Config{SmartDNSEnabled: true, IPv6Enabled: false}),
	}
	addresses, dnsOK, err := (&Runtime{}).lookupActiveDoHWebsiteIPs(context.Background(), job)
	if err != nil || !dnsOK {
		t.Fatalf("explicit AAAA check failed: addresses=%v DNSOK=%t err=%v", addresses, dnsOK, err)
	}
	if len(got) != 2 || got[0] != 28 || got[1] != 1 {
		t.Fatalf("explicit AAAA check plus IPv4 HTTPS pin lookup queried %v, want [28 1]", got)
	}
	if !reflect.DeepEqual(addresses, []string{"8.8.8.8"}) {
		t.Fatalf("IPv4-only SmartDNS must not admit IPv6 pin addresses: %v", addresses)
	}
}

func TestSharedCheckCycleIntervalUsesHealthIntervalWithFiveMinuteUpperBound(t *testing.T) {
	tests := []struct {
		name   string
		health HealthConfig
		want   time.Duration
	}{
		{name: "fast health interval", health: HealthConfig{IntervalSeconds: 30}, want: 30 * time.Second},
		{name: "default slow health interval preserves ActiveDoH cadence", health: HealthConfig{IntervalSeconds: 25 * 60}, want: activeDoHProbeInterval},
		{name: "missing health interval uses ActiveDoH cadence", health: HealthConfig{}, want: activeDoHProbeInterval},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := sharedCheckCycleInterval(test.health); got != test.want {
				t.Fatalf("shared cycle interval=%s, want %s", got, test.want)
			}
		})
	}
}


func TestSmartHostsWarmedResolverDoesNotExpireWithBootstrapDNSCache(t *testing.T) {
	runtime, snapshot := activeDoHTestFixture()
	now := time.Now().UTC()
	upstream := snapshot.upstreams["primary"]
	upstream.client = &http.Client{}
	upstream.bootstrap.mu.Lock()
	upstream.bootstrap.refreshed = now.Add(-(2*activeDoHProbeInterval + time.Minute))
	upstream.bootstrap.refreshFor = time.Hour
	upstream.bootstrap.selectedIP = "1.1.1.1"
	upstream.bootstrap.selectedTil = now.Add(time.Hour)
	upstream.bootstrap.lastProbeAt = now
	upstream.bootstrap.lastProbe = []DoHIPProbeStatus{{
		IP: "1.1.1.1", Source: "dns", Result: "ok",
	}}
	upstream.bootstrap.mu.Unlock()
	snapshot.cfg.SmartHostsEnabled = true
	snapshot.cfg.SmartHostsSourceMode = smartHostsSourceModeMultiSource
	runtime.snapshot.Store(snapshot)

	probe := func(_ context.Context, job activeDoHProbeJob, checkedAt time.Time) activedoh.ProbeResult {
		return activedoh.ProbeResult{
			ServerID: job.serverID, Domain: job.domain, Success: true, CheckedAt: checkedAt,
		}
	}
	if !runtime.runActiveDoHSelectionWithProbe(context.Background(), probe) {
		t.Fatal("healthy ActiveDoH probe cycle did not establish a current selection")
	}
	if age := time.Since(upstream.bootstrap.status().ResolvedAt); age <= 2*activeDoHProbeInterval {
		t.Fatalf("fixture bootstrap DNS age=%s must exceed the old Builder cutoff", age)
	}

	resolvers, err := runtime.smartHostsWarmedDoHResolvers(snapshot)
	if err != nil {
		t.Fatalf("freshly selected and probed DoH endpoint was rejected because its bootstrap DNS cache was old: %v", err)
	}
	if len(resolvers) != 1 || resolvers[0] != upstream {
		t.Fatalf("warmed resolvers=%v, want the currently selected primary endpoint", resolvers)
	}
}
