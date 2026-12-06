package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed webui/*
var webUIAssets embed.FS

const (
	webUISessionCookie   = "doh_web_session"
	webUISessionLifetime = 8 * time.Hour
)

type webUISessionState struct {
	mu        sync.RWMutex
	token     string
	expiresAt time.Time
	active    bool
}

func (s *webUISessionState) rotate() (string, time.Time, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, fmt.Errorf("rotate Web UI session token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	expiresAt := time.Now().Add(webUISessionLifetime)
	s.mu.Lock()
	s.token = token
	s.expiresAt = expiresAt
	s.active = true
	s.mu.Unlock()
	return token, expiresAt, nil
}

func (s *webUISessionState) authorized(r *http.Request) bool {
	cookie, err := r.Cookie(webUISessionCookie)
	if err != nil {
		return false
	}
	s.mu.RLock()
	valid := s.active && time.Now().Before(s.expiresAt) &&
		subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(s.token)) == 1
	s.mu.RUnlock()
	return valid
}

func (s *webUISessionState) revoke() {
	s.mu.Lock()
	s.token = ""
	s.expiresAt = time.Time{}
	s.active = false
	s.mu.Unlock()
}

func setWebUISessionCookie(w http.ResponseWriter, token string, expiresAt time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name: webUISessionCookie, Value: token, Path: "/",
		Expires: expiresAt, MaxAge: int(webUISessionLifetime / time.Second),
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

func clearWebUISessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: webUISessionCookie, Value: "", Path: "/",
		Expires: time.Unix(1, 0), MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
}

type webUIProbeStatus struct {
	Domain      string `json:"domain"`
	Required    bool   `json:"required"`
	DNSOK       bool   `json:"dns_ok"`
	HTTPChecked bool   `json:"http_checked"`
	HTTPOK      bool   `json:"http_ok"`
	HTTPStatus  int    `json:"http_status,omitempty"`
}

type webUIUpstreamStatus struct {
	State           string             `json:"state"`
	SuccessStreak   int                `json:"success_streak"`
	FailureStreak   int                `json:"failure_streak"`
	LastCheck       *time.Time         `json:"last_check,omitempty"`
	CheckDurationMS int64              `json:"check_duration_ms,omitempty"`
	LastHTTP        int                `json:"last_http_status,omitempty"`
	Checks          []webUIProbeStatus `json:"checks,omitempty"`
}

type webUIGroupStatus struct {
	ActiveUpstream string                         `json:"active_upstream"`
	Upstreams      map[string]webUIUpstreamStatus `json:"upstreams"`
}

type webUIStatus struct {
	ID               string                      `json:"id"`
	Version          string                      `json:"version"`
	StartedAt        time.Time                   `json:"started_at"`
	UpdatedAt        time.Time                   `json:"updated_at"`
	DNSUDP           string                      `json:"dns_udp"`
	DNSTCP           string                      `json:"dns_tcp"`
	DNSMode          string                      `json:"dns_mode"`
	HTTP             string                      `json:"http"`
	Cache            CacheStatus                 `json:"cache"`
	ActiveDoH        *ActiveDoHStatus            `json:"active_doh,omitempty"`
	SmartDNS         SmartDNSStatus              `json:"smartdns"`
	SmartHosts       SmartHostsStatus            `json:"smart_hosts"`
	Groups           map[string]webUIGroupStatus `json:"groups"`
	GeminiAPI        string                      `json:"gemini_api"`
	Queries          uint64                      `json:"queries"`
	CacheHits        uint64                      `json:"cache_hits"`
	DNSCoalesced     uint64                      `json:"dns_coalesced"`
	StaleCacheHits   uint64                      `json:"stale_cache_hits"`
	ExtraAttempts    uint64                      `json:"bootstrap_extra_attempts"`
	HedgeWins        uint64                      `json:"hedge_wins"`
	DNSQualityReject uint64                      `json:"dns_quality_rejections"`
	Failures         uint64                      `json:"failures"`
	ActiveUDP        int64                       `json:"active_udp"`
	UDPQueueDepth    int64                       `json:"udp_queue_depth"`
	UDPDropped       uint64                      `json:"udp_dropped"`
	ActiveTCP        int64                       `json:"active_tcp"`
	TCPRejected      uint64                      `json:"tcp_rejected"`
}

func newWebUIHandlerWithBootstrap(statusURL, sessionToken, bootstrapToken, dataDir string) http.Handler {
	var bootstrapMu sync.Mutex
	bootstrapUsed := false
	session := &webUISessionState{token: sessionToken}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setWebUISecurityHeaders(w)
		if !isLoopbackWebHost(r.Host) {
			http.Error(w, "invalid host", http.StatusForbidden)
			return
		}
		if !validWebUIOrigin(r) {
			http.Error(w, "invalid origin", http.StatusForbidden)
			return
		}

		switch r.URL.Path {
		case "/":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !session.authorized(r) {
				if r.Method != http.MethodGet {
					http.Error(w, "authentication required", http.StatusUnauthorized)
					return
				}
				provided := r.URL.Query().Get("token")
				bootstrapMu.Lock()
				valid := !bootstrapUsed && bootstrapToken != "" &&
					subtle.ConstantTimeCompare([]byte(provided), []byte(bootstrapToken)) == 1
				if valid {
					bootstrapUsed = true
				}
				bootstrapMu.Unlock()
				if !valid {
					http.Error(w, "authentication required", http.StatusUnauthorized)
					return
				}
				rotatedToken, expiresAt, err := session.rotate()
				if err != nil {
					http.Error(w, "could not create session", http.StatusInternalServerError)
					return
				}
				setWebUISessionCookie(w, rotatedToken, expiresAt)
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
			serveWebUIAsset(w, r, "webui/index.html", "text/html; charset=utf-8")
		case "/app.js":
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			serveWebUIAsset(w, r, "webui/app.js", "text/javascript; charset=utf-8")
		case "/api/v1/logout":
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", "POST")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !session.authorized(r) {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			session.revoke()
			clearWebUISessionCookie(w)
			w.WriteHeader(http.StatusNoContent)
		case "/api/v1/status":
			if r.Method != http.MethodGet {
				w.Header().Set("Allow", "GET")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			if !webUIRequestAuthorized(r, sessionToken) {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			status, err := fetchWebUIStatus(r.Context(), statusURL, dataDir)
			if err != nil {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "{\"error\":\"daemon_status_unavailable\"}\n")
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(status)
		case "/api/v1/config", "/api/v1/config/defaults", "/api/v1/sources",
			"/api/v1/smart-hosts-cache", "/api/v1/gemini-key", "/api/v1/logs",
			"/api/v1/tests/run", "/api/v1/integration":
			if !webUIRequestAuthorized(r, sessionToken) {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			webUIAdminAPI(w, r, r.URL.Path, dataDir)
		default:
			http.NotFound(w, r)
		}
	})
}

func webUIRequestAuthorized(r *http.Request, sessionToken string) bool {
	cookie, err := r.Cookie(webUISessionCookie)
	return err == nil && subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(sessionToken)) == 1
}

func setWebUISecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
}

func serveWebUIAsset(w http.ResponseWriter, r *http.Request, name, contentType string) {
	page, err := webUIAssets.ReadFile(name)
	if err != nil {
		http.Error(w, "asset not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(page)
	}
}

func validWebUIOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	if parsed.Scheme != "http" || !isLoopbackWebHost(parsed.Host) {
		return false
	}
	return strings.EqualFold(parsed.Host, r.Host)
}

func isLoopbackWebHost(value string) bool {
	host := strings.TrimSpace(value)
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		host = parsed
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func webUIStatusURLFromConfig() (string, error) {
	dataDir := strings.TrimSpace(os.Getenv("LUCX_PLUGIN_DATA"))
	if dataDir == "" {
		return "", errors.New("LUCX_PLUGIN_DATA is required for Web UI status")
	}
	configPath := filepath.Join(dataDir, "config.json")
	cfg, err := loadConfigNoCreate(configPath)
	if err != nil {
		return "", fmt.Errorf("read plugin config for Web UI status: %w", err)
	}
	host, port, err := net.SplitHostPort(cfg.HTTPListen)
	if err != nil || !isLoopbackWebHost(host) || port == "" {
		return "", errors.New("plugin status listener must use a loopback address")
	}
	return "http://" + net.JoinHostPort(host, port) + "/status", nil
}

func fetchWebUIStatus(ctx context.Context, statusURL, dataDir string) (webUIStatus, error) {
	parsed, err := url.Parse(statusURL)
	if err != nil || parsed.Scheme != "http" || parsed.User != nil || parsed.Host == "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "/status" ||
		!isLoopbackWebHost(parsed.Host) {
		return webUIStatus{}, errors.New("invalid local status URL")
	}
	transport := &http.Transport{Proxy: nil}
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	defer transport.CloseIdleConnections()
	token, err := readStatusAPIToken(dataDir)
	if err != nil {
		return webUIStatus{}, errors.New("local status authentication is unavailable")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, statusURL, nil)
	if err != nil {
		return webUIStatus{}, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return webUIStatus{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return webUIStatus{}, fmt.Errorf("local status endpoint returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return webUIStatus{}, errors.New("local status response is invalid or too large")
	}
	var raw Status
	if err := json.Unmarshal(data, &raw); err != nil {
		return webUIStatus{}, errors.New("local status response is not valid JSON")
	}
	out := webUIStatus{
		ID: raw.ID, Version: raw.Version, StartedAt: raw.StartedAt, UpdatedAt: raw.UpdatedAt,
		DNSUDP: raw.DNSUDP, DNSTCP: raw.DNSTCP, DNSMode: raw.DNSMode, HTTP: raw.HTTP, Cache: raw.Cache, ActiveDoH: raw.ActiveDoH, SmartDNS: raw.SmartDNS, SmartHosts: raw.SmartHosts,
		Groups: map[string]webUIGroupStatus{}, GeminiAPI: raw.GeminiAPI,
		Queries: raw.Queries, CacheHits: raw.CacheHits,

		DNSCoalesced:   raw.DNSCoalesced,
		StaleCacheHits: raw.StaleCacheHits, ExtraAttempts: raw.ExtraAttempts, HedgeWins: raw.HedgeWins,
		DNSQualityReject: raw.DNSQualityReject, Failures: raw.Failures,

		ActiveUDP: raw.ActiveUDP, UDPQueueDepth: raw.UDPQueueDepth, UDPDropped: raw.UDPDropped,
		ActiveTCP: raw.ActiveTCP, TCPRejected: raw.TCPRejected,
	}
	for groupID, group := range raw.Groups {
		safeGroup := webUIGroupStatus{ActiveUpstream: group.ActiveUpstream, Upstreams: map[string]webUIUpstreamStatus{}}
		for upstreamID, upstream := range group.Upstreams {
			var lastCheck *time.Time
			if !upstream.LastCheck.IsZero() {
				checkedAt := upstream.LastCheck
				lastCheck = &checkedAt
			}
			var safeChecks []webUIProbeStatus
			for _, check := range upstream.Checks {
				safeChecks = append(safeChecks, webUIProbeStatus{
					Domain: check.Domain, Required: check.Required, DNSOK: check.DNSOK,
					HTTPChecked: check.HTTPChecked, HTTPOK: check.HTTPOK, HTTPStatus: check.HTTPStatus,
				})
			}
			safeGroup.Upstreams[upstreamID] = webUIUpstreamStatus{
				State: upstream.State, SuccessStreak: upstream.SuccessStreak, FailureStreak: upstream.FailureStreak,
				LastCheck: lastCheck, CheckDurationMS: upstream.CheckDurationMS, LastHTTP: upstream.LastHTTP, Checks: safeChecks,
			}
		}
		out.Groups[groupID] = safeGroup
	}
	return out, nil
}

// runWebUI starts only the temporary management HTTP server. EOF on stdin is
// the supervisor control signal: the SSH menu owns the pipe's write end.
func runWebUI() error {
	statusURL, err := webUIStatusURLFromConfig()
	if err != nil {
		return err
	}
	return runWebUIWithStatusURL(statusURL)
}

func runWebUIWithStatusURL(statusURL string) error {
	sessionBytes := make([]byte, 32)
	bootstrapBytes := make([]byte, 32)
	if _, err := rand.Read(sessionBytes); err != nil {
		return fmt.Errorf("create Web UI session token: %w", err)
	}
	if _, err := rand.Read(bootstrapBytes); err != nil {
		return fmt.Errorf("create Web UI bootstrap token: %w", err)
	}
	sessionToken := base64.RawURLEncoding.EncodeToString(sessionBytes)
	bootstrapToken := base64.RawURLEncoding.EncodeToString(bootstrapBytes)
	handler := newWebUIHandlerWithBootstrap(statusURL, sessionToken, bootstrapToken, strings.TrimSpace(os.Getenv("LUCX_PLUGIN_DATA")))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen on Web UI loopback: %w", err)
	}

	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 3 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	serveResult := make(chan error, 1)
	go func() {
		serveResult <- server.Serve(listener)
	}()

	port := listener.Addr().(*net.TCPAddr).Port
	if _, err := fmt.Fprintf(os.Stdout, "WEB_UI_READY port=%d token=%s\n", port, bootstrapToken); err != nil {
		_ = listener.Close()
		return fmt.Errorf("write Web UI readiness: %w", err)
	}

	controlClosed := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, os.Stdin)
		close(controlClosed)
	}()

	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)

	select {
	case serveErr := <-serveResult:
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			return fmt.Errorf("web UI HTTP server stopped: %w", serveErr)
		}
		return nil
	case <-controlClosed:
		logLine("INFO", "WEB_UI supervisor control pipe closed")
	case sig := <-signals:
		logLine("INFO", "WEB_UI shutdown signal=%s", sig)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		_ = server.Close()
		return fmt.Errorf("graceful web UI shutdown failed: %w", err)
	}
	if serveErr := <-serveResult; serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return fmt.Errorf("web UI HTTP server stopped: %w", serveErr)
	}
	logLine("INFO", "WEB_UI stopped cleanly")
	return nil
}
