package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSmartDNSSelectionDoesNotCrossProbeWebsiteAddresses(t *testing.T) {
	var calls atomic.Int32
	verifier := func(context.Context, Check, string, string) (time.Duration, error) {
		calls.Add(1)
		return 0, nil
	}
	// A common address already exists: no extra probes.
	runtime, _ := sdFixture("primary")
	runtime.activeDoHIPVerifier = verifier
	var mu sync.Mutex
	plans := map[string]sdPlan{"primary": sdGreen("142.250.1.1")}
	runtime.runActiveDoHSelectionWithProbe(context.Background(), sdProbe(plans, &mu))
	// SmartDNS disabled: disjoint answers are fine and nothing is cross-probed.
	runtime2, snapshot2 := sdFixture("primary")
	snapshot2.cfg.SmartDNSEnabled = false
	runtime2.activeDoHIPVerifier = verifier
	plans2 := map[string]sdPlan{"primary": {dur: time.Millisecond, perDomain: map[string][]string{
		"gemini.google.com": {"142.250.1.1"}, "notebook.google.com": {"142.250.2.2"}, "claude.ai": {"142.250.1.1"}}}}
	runtime2.runActiveDoHSelectionWithProbe(context.Background(), sdProbe(plans2, &mu))
	if _, ok := runtime2.activeDoHSelector.Current(time.Now()); !ok {
		t.Fatal("outside SmartDNS the endpoint must still be selected from its health checks")
	}
	if calls.Load() != 0 {
		t.Fatalf("cross-probe ran %d times when it was not needed", calls.Load())
	}
}

func TestActiveDoHProbeTargetValidatesURL(t *testing.T) {
	if url, host, err := activeDoHProbeTarget(Check{}, "claude.ai"); err != nil || url != "https://claude.ai/" || host != "claude.ai" {
		t.Fatalf("default target: %q %q %v", url, host, err)
	}
	for _, bad := range []string{"http://claude.ai/", "https://other.example/", "https://claude.ai:8443/", "https://user@claude.ai/"} {
		if _, _, err := activeDoHProbeTarget(Check{HTTPURL: bad}, "claude.ai"); err == nil {
			t.Fatalf("%q must be rejected", bad)
		}
	}
}

func TestVerifyActiveDoHWebsiteIPAcceptanceRules(t *testing.T) {
	original := probeActiveDoHIPFunc
	t.Cleanup(func() { probeActiveDoHIPFunc = original })
	var status int
	var body string
	var probeErr error
	probeActiveDoHIPFunc = func(context.Context, string, string, string) (int, []byte, error) {
		return status, []byte(body), probeErr
	}
	oidc := `{"issuer":"https://accounts.google.com"}`
	cases := []struct {
		name    string
		check   Check
		domain  string
		url     string
		status  int
		body    string
		err     error
		wantErr string
	}{
		{name: "200 accepted", domain: "claude.ai", url: "https://claude.ai/", status: 200},
		{name: "redirect accepted", domain: "claude.ai", url: "https://claude.ai/", status: 302},
		{name: "404 rejected", domain: "claude.ai", url: "https://claude.ai/", status: 404, wantErr: "unexpected HTTP status 404"},
		{name: "expected status list accepts 404", check: Check{ExpectedStatus: []int{404}}, domain: "claude.ai", url: "https://claude.ai/", status: 404},
		{name: "expected status list rejects 200", check: Check{ExpectedStatus: []int{404}}, domain: "claude.ai", url: "https://claude.ai/", status: 200, wantErr: "unexpected HTTP status 200"},
		{name: "transport error propagates", domain: "claude.ai", url: "https://claude.ai/", err: errors.New("dial timeout"), wantErr: "dial timeout"},
		{name: "gemini 200 accepted", domain: "gemini.google.com", url: "https://gemini.google.com/", status: 200},
		{name: "gemini region block", domain: "gemini.google.com", url: "https://gemini.google.com/", status: 200, body: "Gemini is not available in your country", wantErr: "gemini regional restriction detected"},
		{name: "gemini ignores expected status", check: Check{ExpectedStatus: []int{404}}, domain: "gemini.google.com", url: "https://gemini.google.com/", status: 404, wantErr: "unexpected HTTP status 404"},
		{name: "oidc issuer matches", check: Check{VerifyOIDC: true}, domain: "accounts.google.com", url: "https://accounts.google.com/.well-known/openid-configuration", status: 200, body: oidc},
		{name: "oidc issuer mismatch", check: Check{VerifyOIDC: true}, domain: "accounts.google.com", url: "https://accounts.google.com/.well-known/openid-configuration", status: 200, body: `{"issuer":"https://evil.example"}`, wantErr: "issuer"},
	}
	for _, tc := range cases {
		status, body, probeErr = tc.status, tc.body, tc.err
		err := verifyActiveDoHWebsiteIP(context.Background(), tc.check, tc.domain, tc.url, tc.domain, "142.250.1.1")
		switch {
		case tc.wantErr == "" && err != nil:
			t.Errorf("%s: unexpected error %v", tc.name, err)
		case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
			t.Errorf("%s: error %v, want containing %q", tc.name, err, tc.wantErr)
		}
	}
}
