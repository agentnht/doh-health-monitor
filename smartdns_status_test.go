package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

// /status must describe exactly what the DNS handler serves.
func TestSmartDNSStatusMatchesWhatDNSServes(t *testing.T) {
	runtime, snapshot := sdFixture("primary")
	if status := runtime.smartDNSStatus(snapshot); !status.Enabled || status.Active || status.IPv4 != "" || status.AnswerTTL != smartDNSActiveAnswerTTL {
		t.Fatalf("before the first cycle: %+v", status)
	}

	var mu sync.Mutex
	plans := map[string]sdPlan{"primary": sdGreen("142.250.1.1")}
	probe := sdProbe(plans, &mu)
	runtime.runActiveDoHSelectionWithProbe(context.Background(), probe)
	status := runtime.smartDNSStatus(snapshot)
	selection, _ := runtime.activeDoHSelector.Current(time.Now())
	if !status.Active || status.IPv4 != sdEndpointIPv4 || status.Generation != selection.Generation ||
		status.Since == nil || status.UpdatedAt == nil || status.LastKnownGood || status.AgeSeconds < 0 {
		t.Fatalf("after a healthy cycle: %+v", status)
	}
	if _, ip := sdAnswer(runtime, snapshot); ip != status.IPv4 {
		t.Fatalf("status says %s but DNS serves %s", status.IPv4, ip)
	}

	// The bootstrap endpoint probe fails: serve the previous verified endpoint IP.
	bootstrap := snapshot.upstreams["primary"].bootstrap
	bootstrap.mu.Lock()
	bootstrap.lastProbe = []DoHIPProbeStatus{{IP: sdEndpointIPv4, Result: "error"}}
	bootstrap.mu.Unlock()
	mu.Lock()
	plans["primary"] = sdGreen(sdEndpointIPv4)
	mu.Unlock()
	runtime.runActiveDoHSelectionWithProbe(context.Background(), probe)
	status = runtime.smartDNSStatus(snapshot)
	if !status.Active || !status.LastKnownGood {
		t.Fatalf("last known good must be reported: %+v", status)
	}
	if _, ip := sdAnswer(runtime, snapshot); ip != status.IPv4 {
		t.Fatalf("status says %s but DNS serves %s", status.IPv4, ip)
	}

	// Every probe fails: the selection is withdrawn, status and DNS agree on "nothing".
	mu.Lock()
	plans["primary"] = sdPlan{dur: time.Millisecond, perDomain: map[string][]string{}}
	mu.Unlock()
	runtime.runActiveDoHSelectionWithProbe(context.Background(), probe)
	if status = runtime.smartDNSStatus(snapshot); status.Active || status.IPv4 != "" {
		t.Fatalf("withdrawn selection must not be reported active: %+v", status)
	}
	if rcode, _ := sdAnswer(runtime, snapshot); rcode != 2 {
		t.Fatalf("DNS must SERVFAIL, rcode=%d", rcode)
	}

	// Disabled in configuration: never active, whatever the state holds.
	disabled := *snapshot
	disabled.cfg.SmartDNSEnabled = false
	if status = runtime.smartDNSStatus(&disabled); status.Enabled || status.Active {
		t.Fatalf("disabled: %+v", status)
	}
	if status = (&Runtime{}).smartDNSStatus(nil); status.Enabled || status.Active || status.AnswerTTL != smartDNSActiveAnswerTTL {
		t.Fatalf("nil snapshot: %+v", status)
	}
}

func TestStatusEndpointExposesSmartDNSSection(t *testing.T) {
	runtime, snapshot := sdFixture("primary")
	runtime.statusToken = strings.Repeat("a", 64)
	var mu sync.Mutex
	plans := map[string]sdPlan{"primary": sdGreen("142.250.1.1")}
	runtime.runActiveDoHSelectionWithProbe(context.Background(), sdProbe(plans, &mu))

	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18765/status", nil)
	request.Header.Set("Authorization", "Bearer "+runtime.statusToken)
	recorder := httptest.NewRecorder()
	runtime.handleStatus(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d %s", recorder.Code, recorder.Body.String())
	}
	var decoded struct {
		DNSMode  string         `json:"dns_mode"`
		SmartDNS SmartDNSStatus `json:"smartdns"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.SmartDNS.Enabled || !decoded.SmartDNS.Active || decoded.SmartDNS.IPv4 != sdEndpointIPv4 {
		t.Fatalf("smartdns section: %+v", decoded.SmartDNS)
	}
	if decoded.DNSMode != "endpoint_ip" {
		t.Fatalf("dns_mode is consumed by scripts/check-dns-integration.sh and must stay unchanged, got %q", decoded.DNSMode)
	}
	_ = snapshot
}

func TestWebUIStatusPassesSmartDNSSectionThrough(t *testing.T) {
	statusToken := strings.Repeat("b", 64)
	dir := newTestWebUIData(t)
	if err := os.WriteFile(filepath.Join(dir, statusAPITokenFile), []byte(statusToken), 0o600); err != nil {
		t.Fatal(err)
	}
	statusServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","version":"v","smartdns":{"enabled":true,"ipv6_enabled":false,"active":true,"ipv4":"45.8.146.108","generation":4,"last_known_good":true,"age_seconds":42,"answer_ttl_seconds":60}}`))
	}))
	defer statusServer.Close()
	handler := newWebUIHandlerWithDataDir(statusServer.URL+"/status", "test-session", dir)
	response := newAuthenticatedWebUIRequest(t, handler, http.MethodGet, "/api/v1/status", nil)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d %s", response.Code, response.Body.String())
	}
	var decoded struct {
		SmartDNS SmartDNSStatus `json:"smartdns"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.SmartDNS.Active || decoded.SmartDNS.IPv4 != sdEndpointIPv4 || !decoded.SmartDNS.LastKnownGood || decoded.SmartDNS.AgeSeconds != 42 {
		t.Fatalf("smartdns section was not passed through: %+v (%s)", decoded.SmartDNS, response.Body.String())
	}
}

func TestWebUIConfigCanToggleSmartDNSAndOmittedFieldsStayUnchanged(t *testing.T) {
	dir := newTestWebUIData(t)
	handler := newWebUIHandlerWithDataDir("http://127.0.0.1:18765/status", "test-session", dir)
	configPath := filepath.Join(dir, "config.json")

	get := newAuthenticatedWebUIRequest(t, handler, http.MethodGet, "/api/v1/config", nil)
	var raw map[string]any
	if err := json.Unmarshal(get.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if v, ok := raw["smartdns_enabled"].(bool); !ok || v {
		t.Fatalf("GET must expose smartdns_enabled=false by default: %v", raw["smartdns_enabled"])
	}
	if v, ok := raw["ipv6_enabled"].(bool); !ok || v {
		t.Fatalf("GET must expose ipv6_enabled=false by default: %v", raw["ipv6_enabled"])
	}

	// Switch both on through the UI.
	raw["smartdns_enabled"], raw["ipv6_enabled"] = true, true
	body, _ := json.Marshal(raw)
	if save := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/config", body); save.Code != http.StatusOK {
		t.Fatalf("POST status=%d %s", save.Code, save.Body.String())
	}
	config, err := loadConfigNoCreate(configPath)
	if err != nil || !config.SmartDNSEnabled || !config.IPv6Enabled {
		t.Fatalf("flags not persisted: %+v err=%v", config, err)
	}

	// A client that does not know the fields must not switch them off.
	delete(raw, "smartdns_enabled")
	delete(raw, "ipv6_enabled")
	raw["dns_query_timeout_seconds"] = 14
	body, _ = json.Marshal(raw)
	if save := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/config", body); save.Code != http.StatusOK {
		t.Fatalf("POST status=%d %s", save.Code, save.Body.String())
	}
	config, err = loadConfigNoCreate(configPath)
	if err != nil || !config.SmartDNSEnabled || !config.IPv6Enabled || config.DNSQueryTimeoutSeconds != 14 {
		t.Fatalf("omitted fields changed or unrelated edit lost: %+v err=%v", config, err)
	}

	// Resetting a defaults section must not touch the switches either.
	if reset := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/config/defaults", []byte(`{"section":"cache"}`)); reset.Code != http.StatusOK {
		t.Fatalf("reset status=%d %s", reset.Code, reset.Body.String())
	}
	if config, _ = loadConfigNoCreate(configPath); !config.SmartDNSEnabled {
		t.Fatal("defaults reset switched SmartDNS off")
	}
}

// Enabling SmartDNS at runtime must not leave clients on SERVFAIL until the
// next full probe cycle when the selection and its results are still valid.
func TestSmartDNSIsPrimedFromLastCycleWhenEnabledAtRuntime(t *testing.T) {
	runtime, snapshot := sdFixture("primary")
	snapshot.cfg.SmartDNSEnabled = false
	var mu sync.Mutex
	plans := map[string]sdPlan{"primary": sdGreen("142.250.1.1")}
	runtime.runActiveDoHSelectionWithProbe(context.Background(), sdProbe(plans, &mu))

	enabled := *snapshot
	enabled.cfg.SmartDNSEnabled = true
	runtime.snapshot.Store(&enabled)
	if rcode, _ := sdAnswer(runtime, &enabled); rcode != 2 {
		t.Fatalf("precondition: before priming there is no address, rcode=%d", rcode)
	}
	runtime.primeSmartDNSFromLastCycle(&enabled)
	if rcode, ip := sdAnswer(runtime, &enabled); rcode != 0 || ip != sdEndpointIPv4 {
		t.Fatalf("after priming: rcode=%d ip=%s", rcode, ip)
	}

	// Priming never overrides an address that already exists, and a mismatching
	// selection (different generation) is never primed from stale results.
	runtime2, snapshot2 := sdFixture("primary")
	snapshot2.cfg.SmartDNSEnabled = false
	runtime2.runActiveDoHSelectionWithProbe(context.Background(), sdProbe(plans, &mu))
	runtime2.smartDNSCycle.store(runtime2.smartDNSCycle.resultsCopy(), "primary", 999)
	enabled2 := *snapshot2
	enabled2.cfg.SmartDNSEnabled = true
	runtime2.snapshot.Store(&enabled2)
	runtime2.primeSmartDNSFromLastCycle(&enabled2)
	if rcode, _ := sdAnswer(runtime2, &enabled2); rcode != 2 {
		t.Fatalf("results of another selection generation must not be used, rcode=%d", rcode)
	}
	(&Runtime{}).primeSmartDNSFromLastCycle(nil) // must not panic
}

// The embedded Web UI must actually carry the new status block and switches.
func TestWebUIAssetsWireSmartDNSStatusAndToggles(t *testing.T) {
	dir := newTestWebUIData(t)
	handler := newWebUIHandlerWithDataDir("http://127.0.0.1:18765/status", "test-session", dir)
	for path, wants := range map[string][]string{
		"/":       {`id="smartdns"`},
		"/app.js": {"renderSmartDNS", `"smartdns_enabled"`, `"ipv6_enabled"`, "status.smartdns"},
	} {
		response := newAuthenticatedWebUIRequest(t, handler, http.MethodGet, path, nil)
		if response.Code != http.StatusOK {
			t.Fatalf("%s status=%d", path, response.Code)
		}
		for _, want := range wants {
			if !strings.Contains(response.Body.String(), want) {
				t.Errorf("%s does not contain %s", path, want)
			}
		}
	}
}

func (m *smartDNSCycleMemory) resultsCopy() []activedoh.ProbeResult {
	results, _, _ := m.load()
	return results
}
