package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lucx-doh-health-monitor/internal/activedoh"
)

type auditTestRoundTripper func(*http.Request) (*http.Response, error)

func (f auditTestRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func auditTestHTTPResponse(request *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    request,
	}
}

func TestProbeDoHIPPinnedClientSuccessAndErrors(t *testing.T) {
	if _, err := probeDoHIP(context.Background(), "http://doh.example/dns-query", "1.1.1.1", time.Second); err == nil {
		t.Fatal("plain HTTP DoH endpoint must be rejected")
	}
	if _, err := probeDoHIP(context.Background(), "https://user:pass@doh.example/dns-query", "1.1.1.1", time.Second); err == nil {
		t.Fatal("credential-bearing DoH endpoint must be rejected")
	}

	var factoryCalls atomic.Int32
	var cleanupCalls atomic.Int32
	const timeout = 2 * time.Second
	factory := doHIPProbeClientFactory(func(host, ip, port string, gotTimeout time.Duration) (*http.Client, func()) {
		factoryCalls.Add(1)
		if host != "doh.example" || ip != "1.1.1.1" || port != "8443" || gotTimeout != timeout {
			t.Errorf("probe client parameters host=%q ip=%q port=%q timeout=%s", host, ip, port, gotTimeout)
		}
		client := &http.Client{
			Timeout: timeout,
			Transport: smartHostsBuilderEndpointRoundTripper{
				serverIP: ip,
				answerIP: "142.250.72.14",
			},
		}
		return client, func() { cleanupCalls.Add(1) }
	})
	latency, err := probeDoHIPWithClientFactory(context.Background(), "https://doh.example:8443/dns-query", "1.1.1.1", timeout, factory)
	if err != nil {
		t.Fatalf("valid pinned DoH probe failed: %v", err)
	}
	if latency < 0 || factoryCalls.Load() != 1 || cleanupCalls.Load() != 1 {
		t.Fatalf("latency=%s factory_calls=%d cleanup_calls=%d", latency, factoryCalls.Load(), cleanupCalls.Load())
	}

	failureFactory := doHIPProbeClientFactory(func(_, _, _ string, _ time.Duration) (*http.Client, func()) {
		return &http.Client{Transport: auditTestRoundTripper(func(request *http.Request) (*http.Response, error) {
			return auditTestHTTPResponse(request, http.StatusBadGateway, "upstream unavailable"), nil
		})}, nil
	})
	if _, err := probeDoHIPWithClientFactory(context.Background(), "https://doh.example/dns-query", "8.8.8.8", time.Second, failureFactory); err == nil {
		t.Fatal("HTTP 502 from the DoH endpoint must fail the probe")
	}
}

func TestProbeSmartHostsHTTPSStatusAndGeminiPolicy(t *testing.T) {
	factoryFor := func(status int, body, location string) smartHostsHTTPSClientFactory {
		return func(ip, domain string, timeout time.Duration) *http.Client {
			if ip != "93.184.216.34" || domain == "" || timeout != smartHostsProbeTimeout {
				t.Errorf("HTTPS probe factory got ip=%q domain=%q timeout=%s", ip, domain, timeout)
			}
			return &http.Client{
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
				Transport: auditTestRoundTripper(func(request *http.Request) (*http.Response, error) {
					if request.Method != http.MethodGet || request.URL.Scheme != "https" ||
						request.URL.Host != domain || request.Host != domain ||
						request.Header.Get("User-Agent") != activeDoHUserAgent {
						t.Errorf("unexpected pinned HTTPS request: method=%s url=%s host=%s user-agent=%q",
							request.Method, request.URL, request.Host, request.Header.Get("User-Agent"))
					}
					response := auditTestHTTPResponse(request, status, body)
					if location != "" {
						response.Header.Set("Location", location)
					}
					return response, nil
				}),
			}
		}
	}

	// Exercise the real production wrapper with a cancelled context: it must
	// preserve the pinned transport policy without making an external connection.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := probeSmartHostsHTTPS(cancelled, "8.8.8.8", "example.com"); err == nil {
		t.Fatal("cancelled HTTPS probe should return its context error")
	}
	if err := probeSmartHostsHTTPSWithClientFactory(context.Background(), "93.184.216.34", "example.com", factoryFor(http.StatusNoContent, "", "")); err != nil {
		t.Fatalf("successful HTTPS reachability probe rejected: %v", err)
	}
	if err := probeSmartHostsHTTPSWithClientFactory(context.Background(), "93.184.216.34", "example.com", factoryFor(http.StatusServiceUnavailable, "down", "")); err == nil {
		t.Fatal("HTTP 503 must fail ordinary Smart Hosts HTTPS reachability")
	}
	if err := probeSmartHostsHTTPSWithClientFactory(context.Background(), "93.184.216.34", "gemini.google.com", factoryFor(http.StatusOK, "This service is not available in your country", "")); err == nil {
		t.Fatal("Gemini regional restriction page must be rejected")
	}
	if err := probeSmartHostsHTTPSWithClientFactory(context.Background(), "93.184.216.34", "gemini.google.com", factoryFor(http.StatusFound, "", "https://accounts.google.com/ServiceLogin")); err != nil {
		t.Fatalf("approved Gemini account redirect rejected: %v", err)
	}
}

func TestProbeSmartHostsDoHUsesFreshSelectedWarmedResolver(t *testing.T) {
	var nilRuntime *Runtime
	if err := nilRuntime.probeSmartHostsDoH(context.Background(), "1.1.1.1", "example.com"); err == nil {
		t.Fatal("nil runtime must be rejected")
	}
	if err := (&Runtime{}).probeSmartHostsDoH(context.Background(), "1.1.1.1", "example.com"); err == nil {
		t.Fatal("runtime without a snapshot must be rejected")
	}

	runtime, snapshot := activeDoHTestFixture()
	snapshot.cfg.SmartHostsEnabled = true
	upstream := snapshot.upstreams["primary"]
	upstream.client = &http.Client{}
	upstream.bootstrap.mu.Lock()
	upstream.bootstrap.selectedIP = "1.1.1.1"
	upstream.bootstrap.selectedTil = time.Now().Add(time.Hour)
	upstream.bootstrap.lastProbe = []DoHIPProbeStatus{{IP: "1.1.1.1", Result: "ok"}}
	upstream.bootstrap.mu.Unlock()

	var clientFactoryCalls atomic.Int32
	var targetCalls atomic.Int32
	runtime.smartHostsDoHProbeClientFactory = func(ip, host string, timeout time.Duration) *http.Client {
		clientFactoryCalls.Add(1)
		if ip != "1.1.1.1" || host != "resolver.example.test" || timeout != smartHostsBuilderLookupTimeout {
			t.Errorf("stored DoH candidate was not pinned: ip=%q host=%q timeout=%s", ip, host, timeout)
		}
		return &http.Client{Transport: smartHostsBuilderEndpointRoundTripper{serverIP: ip, answerIP: "142.250.72.14"}}
	}
	runtime.smartHostsHTTPSProbe = func(_ context.Context, targetIP, domain string) error {
		targetCalls.Add(1)
		if targetIP != "142.250.72.14" || domain != "example.com" {
			return errors.New("target access check received an unexpected DNS answer")
		}
		return nil
	}

	probe := func(_ context.Context, job activeDoHProbeJob, now time.Time) activedoh.ProbeResult {
		return activedoh.ProbeResult{
			ServerID: job.serverID, Domain: job.domain, Success: true, CheckedAt: now,
		}
	}
	if !runtime.runChecksWithProbe(context.Background(), probe) {
		t.Fatal("fixture did not establish a fresh ActiveDoH selection")
	}
	if err := runtime.probeSmartHostsDoH(context.Background(), "1.1.1.1", "example.com"); err != nil {
		t.Fatalf("Smart Hosts DoH revalidation failed: %v", err)
	}
	if clientFactoryCalls.Load() != 1 || targetCalls.Load() != 1 {
		t.Fatalf("client factory calls=%d target HTTPS calls=%d, want one each",
			clientFactoryCalls.Load(), targetCalls.Load())
	}
}

func newGeminiProbeFixture(t *testing.T, status int, body string) (*Runtime, *UpstreamRuntime, *GeminiAPIConfig, *atomic.Int32) {
	t.Helper()
	dataDir := t.TempDir()
	keyPath := filepath.Join(dataDir, "gemini-api.key")
	if err := os.WriteFile(keyPath, []byte("  test-gemini-key  \n"), 0600); err != nil {
		t.Fatal(err)
	}
	runtime := &Runtime{dataDir: dataDir}
	runtime.snapshot.Store(&Snapshot{cfg: Config{DoHTimeoutSeconds: 3}})
	var calls atomic.Int32
	runtime.geminiHTTPClientFactory = func(ip, host string, timeout time.Duration) *http.Client {
		if ip != "142.250.72.14" || host != "generativelanguage.googleapis.com" || timeout != 3*time.Second {
			t.Errorf("Gemini client pinning parameters ip=%q host=%q timeout=%s", ip, host, timeout)
		}
		return &http.Client{Transport: auditTestRoundTripper(func(request *http.Request) (*http.Response, error) {
			calls.Add(1)
			if request.Method != http.MethodPost || request.URL.Host != host ||
				request.URL.Path != "/v1beta/models/gemini-test:generateContent" ||
				request.Header.Get("Content-Type") != "application/json" ||
				request.Header.Get("x-goog-api-key") != "test-gemini-key" {
				t.Errorf("unexpected Gemini request: method=%s url=%s content-type=%q key=%q",
					request.Method, request.URL, request.Header.Get("Content-Type"), request.Header.Get("x-goog-api-key"))
			}
			payload, err := io.ReadAll(request.Body)
			if err != nil {
				return nil, err
			}
			var decoded struct {
				Contents []struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"contents"`
				GenerationConfig struct {
					MaxOutputTokens int `json:"maxOutputTokens"`
				} `json:"generationConfig"`
			}
			if err := json.Unmarshal(payload, &decoded); err != nil ||
				len(decoded.Contents) != 1 || len(decoded.Contents[0].Parts) != 1 ||
				decoded.Contents[0].Parts[0].Text != "probe prompt" || decoded.GenerationConfig.MaxOutputTokens != 32 {
				t.Errorf("Gemini prompt payload mismatch: %s err=%v", payload, err)
			}
			return auditTestHTTPResponse(request, status, body), nil
		})}
	}
	resolver := &UpstreamRuntime{
		cfg: Upstream{ID: "resolver", URL: "https://resolver.example.test/dns-query"},
		client: &http.Client{Transport: smartHostsBuilderEndpointRoundTripper{
			serverIP: "1.1.1.1", answerIP: "142.250.72.14",
		}},
	}
	config := &GeminiAPIConfig{
		Enabled: true, Model: "gemini-test", KeyFile: "gemini-api.key",
		Prompt: "probe prompt", MaxOutputTokens: 32,
	}
	return runtime, resolver, config, &calls
}

func TestGeminiProbeSendsPinnedRequestAndParsesTextCandidate(t *testing.T) {
	body := `{"candidates":[{"content":{"parts":[{"text":"  Gemini is ready  "} ]}}]}`
	runtime, resolver, config, calls := newGeminiProbeFixture(t, http.StatusOK, body)
	got, err := runtime.geminiProbe(context.Background(), resolver, *config)
	if err != nil {
		t.Fatalf("Gemini probe failed: %v", err)
	}
	if got != "Gemini is ready" || calls.Load() != 1 {
		t.Fatalf("Gemini response=%q calls=%d, want trimmed text and one request", got, calls.Load())
	}
}

func TestGeminiProbeRejectsMissingKeyAndProviderErrors(t *testing.T) {
	runtime, resolver, config, _ := newGeminiProbeFixture(t, http.StatusOK,
		`{"candidates":[{"content":{"parts":[{"text":"ok"}]}}]}`)
	missing := *config
	missing.KeyFile = "missing.key"
	if _, err := runtime.geminiProbe(context.Background(), resolver, missing); err == nil {
		t.Fatal("missing Gemini API key file must fail")
	}
	if err := os.WriteFile(filepath.Join(runtime.dataDir, config.KeyFile), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.geminiProbe(context.Background(), resolver, *config); err == nil {
		t.Fatal("empty Gemini API key must fail")
	}

	runtime, resolver, config, _ = newGeminiProbeFixture(t, http.StatusForbidden, `{"error":"forbidden"}`)
	_, err := runtime.geminiProbe(context.Background(), resolver, *config)
	var httpErr GeminiHTTPError
	if !errors.As(err, &httpErr) || httpErr.Status != http.StatusForbidden || !geminiAuthOrQuotaError(err) {
		t.Fatalf("Gemini HTTP 403 classification err=%v, want GeminiHTTPError/auth-or-quota", err)
	}

	runtime, resolver, config, _ = newGeminiProbeFixture(t, http.StatusOK, `{"candidates":[]}`)
	if _, err := runtime.geminiProbe(context.Background(), resolver, *config); err == nil {
		t.Fatal("empty Gemini candidate list must fail")
	}
}

func TestGeminiProbeRejectsOversizedResponse(t *testing.T) {
	runtime, resolver, config, _ := newGeminiProbeFixture(t, http.StatusOK, strings.Repeat("x", maxHTTPBody+1))
	if _, err := runtime.geminiProbe(context.Background(), resolver, *config); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized Gemini response err=%v, want bounded body rejection", err)
	}
}
