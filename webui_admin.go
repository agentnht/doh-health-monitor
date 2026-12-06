package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"lucx-doh-health-monitor/internal/plugincheck"
)

const (
	webUIAdminMaxBody       = 1 << 20
	webUIAdminMaxFile       = 2 << 20
	webUIAdminMaxRows       = 1000
	webUIAdminMaxDigQueries = 50
	webUIAdminDigWorkers    = 5
	webUIAdminService       = "lucx-plugin-doh-health-monitor"
)

var webUIAdminMu sync.Mutex

type webUIEditableConfig struct {
	DNSListenUDP           string          `json:"dns_listen_udp"`
	DNSListenTCP           string          `json:"dns_listen_tcp"`
	HTTPListen             string          `json:"http_listen"`
	ReloadSecs             int             `json:"reload_interval_seconds"`
	DNSQueryTimeoutSeconds int             `json:"dns_query_timeout_seconds"`
	DoHTimeoutSeconds      int             `json:"doh_timeout_seconds"`
	DNSMaxConcurrent       int             `json:"dns_max_concurrent"`
	Health                 HealthConfig    `json:"health"`
	Cache                  CacheConfig     `json:"cache"`
	BootstrapResolvers     []string        `json:"bootstrap_resolvers"`
	GeminiAPI              GeminiAPIConfig `json:"gemini_api"`
	// Pointers: a client that omits these fields must not switch SmartDNS off.
	SmartDNSEnabled                     *bool  `json:"smartdns_enabled,omitempty"`
	SmartHostsEnabled                   *bool  `json:"smart_hosts_enabled,omitempty"`
	SmartHostsSourceMode                string `json:"smart_hosts_source_mode"`
	SmartHostsSourcePollIntervalMinutes int    `json:"smart_hosts_source_poll_interval_minutes"`
	IPv6Enabled                         *bool  `json:"ipv6_enabled,omitempty"`
}

type webUISourceRow struct {
	Active   bool     `json:"active"`
	Editable bool     `json:"editable"`
	Fields   []string `json:"fields,omitempty"`
	Raw      string   `json:"raw,omitempty"`
}

type webUISourcesResponse struct {
	DoH    []webUISourceRow `json:"doh"`
	Checks []webUISourceRow `json:"checks"`
	Hosts  []webUISourceRow `json:"hosts"`
}

type webUISourceUpdate struct {
	Kind string           `json:"kind"`
	Rows []webUISourceRow `json:"rows"`
}

type webUISecretRequest struct {
	Key string `json:"key"`
}

type webUIReadOnlyRequest struct {
	Action    string `json:"action"`
	Confirmed bool   `json:"confirmed"`
}

type webUITestResult struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Reason     string `json:"reason,omitempty"`
	Domain     string `json:"domain,omitempty"`
	QType      string `json:"qtype,omitempty"`
	Answer     string `json:"answer,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	Transport  string `json:"transport,omitempty"`
}

type webUITestSummary struct {
	Status   string            `json:"status"`
	RunAt    time.Time         `json:"run_at"`
	Tests    []webUITestResult `json:"tests"`
	Passed   int               `json:"passed"`
	Failed   int               `json:"failed"`
	Warnings int               `json:"warnings"`
}

type webUIAdminLogger struct {
	mu      sync.Mutex
	dataDir string
	lines   []string
}

func (l *webUIAdminLogger) Printf(format string, args ...any) {
	line := redactWebUILogLine(fmt.Sprintf(format, args...))
	l.mu.Lock()
	l.lines = append(l.lines, line)
	if len(l.lines) > 200 {
		l.lines = append([]string(nil), l.lines[len(l.lines)-200:]...)
	}
	l.mu.Unlock()

	if l.dataDir == "" {
		return
	}
	path := filepath.Join(l.dataDir, "webui-admin-check.log")
	fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_APPEND|syscall.O_CREAT|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = syscall.Close(fd)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	_ = file.Chmod(0600)
	_, _ = fmt.Fprintf(file, "%s level=INFO %s\n", time.Now().UTC().Format(time.RFC3339), line)
}

func (l *webUIAdminLogger) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

var webUILogSecretPattern = regexp.MustCompile("(?i)(Bearer\\s+|apiToken:\\s*|XUI_API_TOKEN=)([^\\s\\\"'<>]+)")

func redactWebUILogLine(line string) string {
	return webUILogSecretPattern.ReplaceAllString(line, "${1}[REDACTED]")
}

func webUIDataRoot(dataDir string) (string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", errors.New("LUCX_PLUGIN_DATA is not configured for Web UI management")
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return "", errors.New("could not resolve plugin data directory")
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("plugin data directory is unavailable: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", errors.New("plugin data path must be a real directory")
	}
	root, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", errors.New("could not safely resolve plugin data directory")
	}
	return root, nil
}

func webUIDataFile(dataDir, name string, maxBytes int64) (string, []byte, error) {
	root, err := webUIDataRoot(dataDir)
	if err != nil {
		return "", nil, err
	}
	switch name {
	case "config.json", "doh-servers.txt", "tst-domen.txt", localHostsSourceFile, smartHostsCacheFile:
	default:
		return "", nil, errors.New("unsupported management file")
	}
	path := filepath.Join(root, name)
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return path, nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = syscall.Close(fd)
		return path, nil, errors.New("could not open management file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return path, nil, errors.New("management file is not a regular file or exceeds the size limit")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return path, nil, errors.New("could not safely read management file")
	}
	return path, data, nil
}

func writeWebUIJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeWebUIError(w http.ResponseWriter, status int, err error) {
	message := "management request failed"
	if err != nil {
		message = err.Error()
	}
	writeWebUIJSON(w, status, map[string]any{"error": message})
}

func decodeWebUIJSON(r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, webUIAdminMaxBody)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("invalid request body: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("request body must contain exactly one JSON value")
	}
	return nil
}

func webUIAdminAPI(w http.ResponseWriter, r *http.Request, path, dataDir string) {
	if strings.TrimSpace(dataDir) == "" {
		writeWebUIError(w, http.StatusServiceUnavailable, errors.New("management is unavailable: LUCX_PLUGIN_DATA is not set"))
		return
	}
	switch path {
	case "/api/v1/config":
		switch r.Method {
		case http.MethodGet:
			config, err := readWebUIConfig(dataDir)
			if err != nil {
				writeWebUIError(w, http.StatusInternalServerError, err)
				return
			}
			writeWebUIJSON(w, http.StatusOK, config)
		case http.MethodPost:
			var config webUIEditableConfig
			if err := decodeWebUIJSON(r, &config); err != nil {
				writeWebUIError(w, http.StatusBadRequest, err)
				return
			}
			restartRequired, err := saveWebUIConfig(dataDir, config)
			if err != nil {
				writeWebUIError(w, http.StatusBadRequest, err)
				return
			}
			saved, _ := readWebUIConfig(dataDir)
			writeWebUIJSON(w, http.StatusOK, map[string]any{"ok": true, "restart_required": restartRequired, "config": saved, "reload_interval_seconds": webUIReloadSeconds(saved.ReloadSecs)})
		default:
			methodNotAllowed(w, "GET, POST")
		}
	case "/api/v1/config/defaults":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		var request struct {
			Section string `json:"section"`
		}
		if err := decodeWebUIJSON(r, &request); err != nil {
			writeWebUIError(w, http.StatusBadRequest, err)
			return
		}
		restartRequired, err := resetWebUIConfigSection(dataDir, request.Section)
		if err != nil {
			writeWebUIError(w, http.StatusBadRequest, err)
			return
		}
		config, _ := readWebUIConfig(dataDir)
		writeWebUIJSON(w, http.StatusOK, map[string]any{"ok": true, "restart_required": restartRequired, "config": config, "reload_interval_seconds": webUIReloadSeconds(config.ReloadSecs)})
	case "/api/v1/sources":
		switch r.Method {
		case http.MethodGet:
			sources, err := readWebUISources(dataDir)
			if err != nil {
				writeWebUIError(w, http.StatusInternalServerError, err)
				return
			}
			writeWebUIJSON(w, http.StatusOK, sources)
		case http.MethodPost:
			var update webUISourceUpdate
			if err := decodeWebUIJSON(r, &update); err != nil {
				writeWebUIError(w, http.StatusBadRequest, err)
				return
			}
			if err := saveWebUISources(dataDir, update); err != nil {
				writeWebUIError(w, http.StatusBadRequest, err)
				return
			}
			sources, _ := readWebUISources(dataDir)
			reloadSeconds := webUIReloadSecondsFor(dataDir)
			writeWebUIJSON(w, http.StatusOK, map[string]any{"ok": true, "sources": sources, "reload_interval_seconds": reloadSeconds, "reload_note": webUIReloadNote(reloadSeconds)})
		default:
			methodNotAllowed(w, "GET, POST")
		}
	case "/api/v1/smart-hosts-cache":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		cache, err := readWebUISmartHostsCache(dataDir)
		if err != nil {
			writeWebUIError(w, http.StatusInternalServerError, err)
			return
		}
		writeWebUIJSON(w, http.StatusOK, cache)
	case "/api/v1/gemini-key":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		var request webUISecretRequest
		if err := decodeWebUIJSON(r, &request); err != nil {
			writeWebUIError(w, http.StatusBadRequest, err)
			return
		}
		if err := saveWebUIGeminiKey(dataDir, request.Key); err != nil {
			writeWebUIError(w, http.StatusBadRequest, err)
			return
		}
		writeWebUIJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Ключ сохранён в приватный файл с правами 0600. Содержимое не возвращается."})

	case "/api/v1/logs":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		lines := 250
		if raw := r.URL.Query().Get("lines"); raw != "" {
			value, err := strconv.Atoi(raw)
			if err != nil || value < 20 || value > 1000 {
				writeWebUIError(w, http.StatusBadRequest, errors.New("lines must be between 20 and 1000"))
				return
			}
			lines = value
		}
		logs, source, err := readWebUILogs(dataDir, lines)
		if err != nil {
			writeWebUIError(w, http.StatusInternalServerError, err)
			return
		}
		writeWebUIJSON(w, http.StatusOK, map[string]any{"source": source, "lines": logs})
	case "/api/v1/tests/run":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		webUIAdminMu.Lock()
		result := runWebUIAdminTests(dataDir)
		webUIAdminMu.Unlock()
		writeWebUIJSON(w, http.StatusOK, result)
	case "/api/v1/integration":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		var request webUIReadOnlyRequest
		if err := decodeWebUIJSON(r, &request); err != nil {
			writeWebUIError(w, http.StatusBadRequest, err)
			return
		}
		action := strings.ToLower(strings.TrimSpace(request.Action))
		if action != "check" {
			writeWebUIError(w, http.StatusGone, errors.New("panel-changing Integrate/Remove are disabled for the approved Geosite DNS design; configure Xray manually using doc/GEOSITE-DNS-ROUTING-DESIGN.md"))
			return
		}
		webUIAdminMu.Lock()
		logOutput, err := runWebUIPluginPreflight(dataDir)
		webUIAdminMu.Unlock()
		if err != nil {
			writeWebUIJSON(w, http.StatusOK, map[string]any{"ok": false, "action": action, "output": logOutput, "error": err.Error()})
			return
		}
		writeWebUIJSON(w, http.StatusOK, map[string]any{"ok": true, "action": action, "output": logOutput})
	default:
		http.NotFound(w, r)
	}
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeWebUIError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
}

func readWebUIConfig(dataDir string) (webUIEditableConfig, error) {
	root, err := webUIDataRoot(dataDir)
	if err != nil {
		return webUIEditableConfig{}, err
	}
	path, _, err := webUIDataFile(dataDir, "config.json", webUIAdminMaxFile)
	if err != nil {
		return webUIEditableConfig{}, err
	}
	config, err := loadConfigNoCreate(path)
	if err != nil {
		return webUIEditableConfig{}, fmt.Errorf("config.json is invalid: %w", err)
	}
	_ = root
	return editableWebUIConfig(config), nil
}

func editableWebUIConfig(config Config) webUIEditableConfig {
	smartDNS, smartHosts, ipv6 := config.SmartDNSEnabled, config.SmartHostsEnabled, config.IPv6Enabled
	return webUIEditableConfig{
		SmartDNSEnabled: &smartDNS, SmartHostsEnabled: &smartHosts, IPv6Enabled: &ipv6,
		DNSListenUDP: config.DNSListenUDP, DNSListenTCP: config.DNSListenTCP, HTTPListen: config.HTTPListen,
		ReloadSecs: config.ReloadSecs, DNSQueryTimeoutSeconds: config.DNSQueryTimeoutSeconds,
		DoHTimeoutSeconds: config.DoHTimeoutSeconds, DNSMaxConcurrent: config.DNSMaxConcurrent,
		Health: config.Health, Cache: config.Cache,
		BootstrapResolvers:                  append([]string(nil), config.BootstrapResolvers...),
		GeminiAPI:                           config.GeminiAPI,
		SmartHostsSourceMode:                config.SmartHostsSourceMode,
		SmartHostsSourcePollIntervalMinutes: config.SmartHostsSourcePollIntervalMinutes,
	}
}

func saveWebUIConfig(dataDir string, view webUIEditableConfig) (bool, error) {
	webUIAdminMu.Lock()
	defer webUIAdminMu.Unlock()
	dnsConfigWriteMu.Lock()
	defer dnsConfigWriteMu.Unlock()
	root, err := webUIDataRoot(dataDir)
	if err != nil {
		return false, err
	}
	releaseFileLock, err := acquireDNSConfigFileLock(root)
	if err != nil {
		return false, err
	}
	defer releaseFileLock()
	path, _, err := webUIDataFile(dataDir, "config.json", webUIAdminMaxFile)
	if err != nil {
		return false, err
	}
	config, err := loadConfigNoCreate(path)
	if err != nil {
		return false, fmt.Errorf("existing config.json is invalid: %w", err)
	}
	currentConfig := config
	restartRequired := config.DNSListenUDP != view.DNSListenUDP ||
		config.DNSListenTCP != view.DNSListenTCP ||
		config.HTTPListen != view.HTTPListen ||
		config.DNSMaxConcurrent != view.DNSMaxConcurrent
	config.DNSListenUDP = strings.TrimSpace(view.DNSListenUDP)
	config.DNSListenTCP = strings.TrimSpace(view.DNSListenTCP)
	config.HTTPListen = strings.TrimSpace(view.HTTPListen)
	if view.SmartDNSEnabled != nil {
		config.SmartDNSEnabled = *view.SmartDNSEnabled
	}
	if view.SmartHostsEnabled != nil {
		config.SmartHostsEnabled = *view.SmartHostsEnabled
	}
	if view.IPv6Enabled != nil {
		config.IPv6Enabled = *view.IPv6Enabled
	}
	config.SmartHostsSourceMode = normalizeSmartHostsSourceMode(view.SmartHostsSourceMode)
	config.SmartHostsSourcePollIntervalMinutes = view.SmartHostsSourcePollIntervalMinutes
	config.ReloadSecs = view.ReloadSecs
	config.DNSQueryTimeoutSeconds = view.DNSQueryTimeoutSeconds
	config.DoHTimeoutSeconds = view.DoHTimeoutSeconds
	config.DNSMaxConcurrent = view.DNSMaxConcurrent
	config.Health = view.Health
	config.Cache = view.Cache
	config.BootstrapResolvers = append([]string(nil), view.BootstrapResolvers...)
	config.GeminiAPI = view.GeminiAPI
	config = normalizeConfigDefaults(config)
	if err := validateConfig(config); err != nil {
		return false, fmt.Errorf("config validation failed: %w", err)
	}
	if err := validateChangedListenerBinds(config, currentConfig); err != nil {
		return false, fmt.Errorf("listener preflight failed: %w", err)
	}
	config, err = prepareConfigForRuntime(root, config)
	if err != nil {
		return false, err
	}
	configPath := filepath.Join(root, "config.json")
	if err := writeConfigWithBackup(configPath, config); err != nil {
		return false, fmt.Errorf("save config.json: %w", err)
	}
	return restartRequired, nil
}

func resetWebUIConfigSection(dataDir, section string) (bool, error) {
	webUIAdminMu.Lock()
	defer webUIAdminMu.Unlock()
	dnsConfigWriteMu.Lock()
	defer dnsConfigWriteMu.Unlock()
	root, err := webUIDataRoot(dataDir)
	if err != nil {
		return false, err
	}
	releaseFileLock, err := acquireDNSConfigFileLock(root)
	if err != nil {
		return false, err
	}
	defer releaseFileLock()
	path, _, err := webUIDataFile(dataDir, "config.json", webUIAdminMaxFile)
	if err != nil {
		return false, err
	}
	config, err := loadConfigNoCreate(path)
	if err != nil {
		return false, err
	}
	defaults := defaultConfig()
	switch section {
	case "health":
		config.Health = defaults.Health
	case "cache":
		config.Cache = defaults.Cache
	case "bootstrap_resolvers":
		config.BootstrapResolvers = append([]string(nil), defaults.BootstrapResolvers...)
	default:
		return false, errors.New("default section must be health, cache or bootstrap_resolvers")
	}
	if err := validateConfig(config); err != nil {
		return false, fmt.Errorf("default values failed config validation: %w", err)
	}
	if err := writeConfigWithBackup(filepath.Join(root, "config.json"), config); err != nil {
		return false, err
	}
	return false, nil
}

func readWebUISmartHostsCache(dataDir string) (map[string]any, error) {
	_, data, err := webUIDataFile(dataDir, smartHostsCacheFile, smartHostsMaxCacheBytes)
	available := true
	if errors.Is(err, os.ErrNotExist) {
		data = nil
		available = false
	} else if err != nil {
		return nil, err
	}
	entries := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			entries++
		}
	}
	return map[string]any{"available": available, "content": string(data), "bytes": len(data), "entries": entries}, nil
}

func readWebUISources(dataDir string) (webUISourcesResponse, error) {
	_, dohData, err := webUIDataFile(dataDir, "doh-servers.txt", webUIAdminMaxFile)
	if err != nil {
		return webUISourcesResponse{}, err
	}
	_, checksData, err := webUIDataFile(dataDir, "tst-domen.txt", webUIAdminMaxFile)
	if err != nil {
		return webUISourcesResponse{}, err
	}
	_, hostsData, err := webUIDataFile(dataDir, localHostsSourceFile, webUIAdminMaxFile)
	if err != nil {
		return webUISourcesResponse{}, err
	}
	if _, err := parseLocalHostsFile(hostsData); err != nil {
		return webUISourcesResponse{}, fmt.Errorf("%s validation failed: %w", localHostsSourceFile, err)
	}
	return webUISourcesResponse{
		DoH:    parseWebUISourceRows(dohData, 2, "id;url"),
		Checks: parseWebUISourceRows(checksData, 6, "domain;qtypes"),
		Hosts:  parseWebUISourceRows(hostsData, 3, "hostname;ipv4"),
	}, nil
}

func parseWebUISourceRows(data []byte, fieldCount int, header string) []webUISourceRow {
	var rows []webUISourceRow
	for _, original := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(original)
		if trimmed == "" {
			continue
		}
		active := true
		value := trimmed
		if strings.HasPrefix(value, "#") {
			active = false
			value = strings.TrimSpace(strings.TrimPrefix(value, "#"))
			if value == "" || strings.HasPrefix(strings.ToLower(value), strings.ToLower(header)) || !strings.Contains(value, ";") {
				rows = append(rows, webUISourceRow{Active: false, Editable: false, Raw: trimmed})
				continue
			}
		}
		fields := strings.SplitN(value, ";", fieldCount)
		for len(fields) < fieldCount {
			fields = append(fields, "")
		}
		rows = append(rows, webUISourceRow{Active: active, Editable: true, Fields: fields})
	}
	return rows
}

func saveWebUISources(dataDir string, update webUISourceUpdate) error {
	webUIAdminMu.Lock()
	defer webUIAdminMu.Unlock()
	dnsConfigWriteMu.Lock()
	defer dnsConfigWriteMu.Unlock()
	root, err := webUIDataRoot(dataDir)
	if err != nil {
		return err
	}
	releaseFileLock, err := acquireDNSConfigFileLock(root)
	if err != nil {
		return err
	}
	defer releaseFileLock()

	fieldCount, fileName := 0, ""
	switch update.Kind {
	case "doh":
		fieldCount, fileName = 2, "doh-servers.txt"
	case "checks":
		fieldCount, fileName = 6, "tst-domen.txt"
	case "hosts":
		fieldCount, fileName = 3, localHostsSourceFile
	default:
		return errors.New("kind must be doh, checks or hosts")
	}
	maxRows := webUIAdminMaxRows
	if update.Kind == "hosts" {
		// Keep room for the header and user comments in addition to 1000 entries.
		maxRows = maxLocalHostEntries + webUIAdminMaxRows
	}
	if len(update.Rows) > maxRows {
		return fmt.Errorf("too many rows; maximum is %d", maxRows)
	}
	var output strings.Builder
	for index, row := range update.Rows {
		if !row.Editable {
			raw := strings.TrimSpace(row.Raw)
			if row.Active || !strings.HasPrefix(raw, "#") || strings.ContainsAny(raw, "\r\n") || len(raw) > 512 {
				return fmt.Errorf("row %d: only read-only comment rows may use raw text", index+1)
			}
			output.WriteString(raw)
			output.WriteByte('\n')
			continue
		}
		if len(row.Fields) != fieldCount {
			return fmt.Errorf("row %d: expected %d fields", index+1, fieldCount)
		}
		fields := make([]string, fieldCount)
		for fieldIndex, field := range row.Fields {
			if strings.ContainsAny(field, "\r\n") || strings.Contains(field, ";") || len(field) > 2048 {
				return fmt.Errorf("row %d field %d contains an invalid delimiter or is too long", index+1, fieldIndex+1)
			}
			fields[fieldIndex] = strings.TrimSpace(field)
		}
		if update.Kind == "hosts" {
			host, entry, err := normalizeLocalHostEntry(fields[0], LocalHost{
				IPv4: splitLocalHostIPs(fields[1]),
				IPv6: splitLocalHostIPs(fields[2]),
			})
			if err != nil {
				return fmt.Errorf("row %d: %w", index+1, err)
			}
			fields[0] = host
			fields[1] = strings.Join(entry.IPv4, ",")
			fields[2] = strings.Join(entry.IPv6, ",")
		}
		line := strings.Join(fields, ";")
		if !row.Active {
			line = "# " + line
		}
		output.WriteString(line)
		output.WriteByte('\n')
	}
	data := []byte(output.String())
	if len(strings.TrimSpace(string(data))) == 0 {
		switch update.Kind {
		case "doh":
			data = []byte("# id;url — provider ID; HTTPS endpoint\n")
		case "checks":
			return errors.New("tst-domen.txt must keep at least one valid health check")
		case "hosts":
			data = []byte(localHostsSourceHeader + "\n")
		}
	}
	switch update.Kind {
	case "doh":
		providers, err := parseDoHProviders(data)
		if err != nil {
			return fmt.Errorf("doh-servers.txt validation failed: %w", err)
		}
		if len(providers) == 0 {
			return errors.New("at least one upstream must remain enabled in doh-servers.txt")
		}
	case "checks":
		checks, err := parseHealthChecks(data)
		if err != nil {
			return fmt.Errorf("tst-domen.txt validation failed: %w", err)
		}
		if configPath, _, pathErr := webUIDataFile(dataDir, "config.json", webUIAdminMaxFile); pathErr == nil {
			if config, cfgErr := loadConfigNoCreate(configPath); cfgErr == nil && config.SmartDNSEnabled {
				if err := requireRequiredCheckForSmartDNS(checks); err != nil {
					return fmt.Errorf("tst-domen.txt validation failed: %w", err)
				}
			}
		}
	case "hosts":
		if _, err := parseLocalHostsFile(data); err != nil {
			return fmt.Errorf("local-hosts.txt validation failed: %w", err)
		}
	}
	path, _, err := webUIDataFile(dataDir, fileName, webUIAdminMaxFile)
	if err != nil {
		return err
	}
	if update.Kind == "hosts" {
		if err := writeManagedSourceWithBackup(path, data); err != nil {
			return fmt.Errorf("save %s: %w", fileName, err)
		}
	} else if err := writeAtomicFile(path, data, 0600); err != nil {
		return fmt.Errorf("save %s: %w", fileName, err)
	}
	return nil
}

func writeManagedSourceWithBackup(path string, data []byte) error {
	if len(data) > webUIAdminMaxFile {
		return errors.New("managed source exceeds the size limit")
	}
	// Read through the shared bounded O_NOFOLLOW helper. The opened file
	// descriptor itself is verified as regular, so there is no Lstat/read TOCTOU gap.
	original, err := readRegularPluginFileNoFollow(path, webUIAdminMaxFile)
	if err != nil {
		return fmt.Errorf("read managed source for backup: %w", err)
	}
	backupPath := path + ".bak"
	if info, err := os.Lstat(backupPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("refusing to replace a non-regular or symlink backup path")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect managed source backup: %w", err)
	}
	if err := writeAtomicFile(backupPath, original, 0600); err != nil {
		return fmt.Errorf("create managed source backup: %w", err)
	}
	if err := writeAtomicFile(path, data, 0600); err != nil {
		return fmt.Errorf("atomic source replacement failed (backup retained): %w", err)
	}
	return nil
}

func saveWebUIGeminiKey(dataDir, key string) error {
	webUIAdminMu.Lock()
	defer webUIAdminMu.Unlock()
	key = strings.TrimSpace(key)
	if key == "" || len(key) > 8192 || strings.ContainsAny(key, "\r\n\t ") {
		return errors.New("gemini API key must be a non-empty single-line value of at most 8192 bytes")
	}
	for _, r := range key {
		if r < 0x21 || r > 0x7e {
			return errors.New("gemini API key contains unsupported characters")
		}
	}
	root, err := webUIDataRoot(dataDir)
	if err != nil {
		return err
	}
	_, _, err = webUIDataFile(dataDir, "config.json", webUIAdminMaxFile)
	if err != nil {
		return err
	}
	config, err := loadConfigNoCreate(filepath.Join(root, "config.json"))
	if err != nil {
		return err
	}
	relative := filepath.Clean(config.GeminiAPI.KeyFile)
	if filepath.IsAbs(relative) || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return errors.New("gemini_api.key_file must stay inside the plugin data directory")
	}
	if reservedGeminiKeyPath(relative) {
		return errors.New("gemini_api.key_file must not target a managed plugin file")
	}
	target := filepath.Join(root, relative)
	parent := filepath.Dir(target)
	if err := os.MkdirAll(parent, 0700); err != nil {
		return errors.New("could not create Gemini key directory")
	}
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return errors.New("could not resolve Gemini key directory")
	}
	relParent, err := filepath.Rel(root, resolvedParent)
	if err != nil || relParent == ".." || strings.HasPrefix(relParent, ".."+string(os.PathSeparator)) {
		return errors.New("gemini key directory escapes plugin data directory")
	}
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("gemini key target must be a regular non-symlink file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("could not inspect Gemini key target")
	}
	temp, err := os.CreateTemp(resolvedParent, ".gemini-key-*")
	if err != nil {
		return errors.New("could not create temporary Gemini key file")
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return errors.New("could not secure Gemini key file")
	}
	if _, err := temp.WriteString(key + "\n"); err != nil {
		_ = temp.Close()
		return errors.New("could not write Gemini key file")
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return errors.New("could not sync Gemini key file")
	}
	if err := temp.Close(); err != nil {
		return errors.New("could not close Gemini key file")
	}
	if err := os.Rename(tempName, target); err != nil {
		return errors.New("could not atomically install Gemini key file")
	}
	return nil
}

func readWebUILogs(dataDir string, count int) ([]string, string, error) {
	var all []string
	var sources []string
	root, rootErr := webUIDataRoot(dataDir)
	if rootErr == nil {
		pluginPath := filepath.Join(filepath.Dir(root), "plugin.log")
		adminPath := filepath.Join(root, "webui-admin-check.log")
		pluginLines, _ := readWebUILogFile(pluginPath, count)
		adminLines, _ := readWebUILogFile(adminPath, count)
		switch {
		case len(pluginLines) > 0 && len(adminLines) > 0:
			budget := count - 2
			pluginBudget := budget * 2 / 3
			adminBudget := budget - pluginBudget
			pluginLines = tailLines(strings.Join(pluginLines, "\n"), pluginBudget)
			adminLines = tailLines(strings.Join(adminLines, "\n"), adminBudget)
			all = append(all, "--- plugin.log ---")
			all = append(all, pluginLines...)
			all = append(all, "--- webui-admin-check.log ---")
			all = append(all, adminLines...)
			sources = append(sources, "plugin.log", "webui-admin-check.log")
		case len(pluginLines) > 0:
			all = append(all, "--- plugin.log ---")
			all = append(all, pluginLines...)
			sources = append(sources, "plugin.log")
		case len(adminLines) > 0:
			all = append(all, "--- webui-admin-check.log ---")
			all = append(all, adminLines...)
			sources = append(sources, "webui-admin-check.log")
		}
	}
	// The daemon may redirect stdout/stderr to plugin.log. systemd journal is
	// a fallback for service lifecycle records, not a replacement for app logs.
	if len(all) == 0 {
		if journalctl, err := exec.LookPath("journalctl"); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			command := exec.CommandContext(ctx, journalctl, "-u", webUIAdminService+".service", "-n", strconv.Itoa(count), "--no-pager", "-o", "short-iso-precise")
			output, commandErr := command.Output()
			cancel()
			if commandErr == nil {
				all = append(all, tailLines(string(output), count)...)
				if len(all) > 0 {
					sources = append(sources, "systemd journal")
				}
			}
		}
	}
	if len(all) == 0 {
		return []string{"Записи журнала пока недоступны. Проверьте plugin.log, webui-admin-check.log и systemd journal."}, "no log source", nil
	}
	if len(all) > count {
		all = all[len(all)-count:]
	}
	for index := range all {
		all[index] = redactWebUILogLine(all[index])
	}
	return all, strings.Join(sources, " + "), nil
}

func readWebUILogFile(path string, count int) ([]string, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("could not open log file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("log file is not a regular file")
	}
	const maxLogRead = int64(2 << 20)
	start := int64(0)
	if info.Size() > maxLogRead {
		start = info.Size() - maxLogRead
		if _, err := file.Seek(start, io.SeekStart); err != nil {
			return nil, errors.New("could not seek to log tail")
		}
	}
	data, err := io.ReadAll(io.LimitReader(file, maxLogRead))
	if err != nil {
		return nil, errors.New("could not read log tail")
	}
	value := string(data)
	if start > 0 {
		if newline := strings.IndexByte(value, '\n'); newline >= 0 {
			value = value[newline+1:]
		}
	}
	return tailLines(value, count), nil
}

func tailLines(value string, count int) []string {
	lines := strings.Split(strings.TrimRight(value, "\r\n"), "\n")
	if len(lines) > count {
		lines = lines[len(lines)-count:]
	}
	for index := range lines {
		lines[index] = strings.TrimRight(lines[index], "\r")
	}
	return lines
}

func webUITest(name string, ok bool, reason string) webUITestResult {
	status := "NotOK"
	if ok {
		status = "OK"
	}
	return webUITestResult{Name: name, Status: status, Reason: reason}
}

func runWebUIAdminTests(dataDir string) webUITestSummary {
	summary := webUITestSummary{Status: "NotOK", RunAt: time.Now().UTC(), Tests: []webUITestResult{}}

	pluginOutput, pluginErr := runWebUIPluginPreflight(dataDir)
	pluginReason := strings.TrimSpace(pluginOutput)
	if pluginErr != nil {
		if pluginReason != "" {
			pluginReason += "\n"
		}
		pluginReason += pluginErr.Error()
	}
	summary.Tests = append(summary.Tests, webUITest("Plugin service preflight", pluginErr == nil, pluginReason))

	configPath, _, fileErr := webUIDataFile(dataDir, "config.json", webUIAdminMaxFile)
	if fileErr != nil {
		summary.Tests = append(summary.Tests, webUITest("Чтение config.json", false, fileErr.Error()))
		return finalizeWebUITests(summary)
	}
	config, configErr := loadConfigNoCreate(configPath)
	if configErr != nil {
		summary.Tests = append(summary.Tests, webUITest("Валидация config.json", false, configErr.Error()))
		return finalizeWebUITests(summary)
	}
	summary.Tests = append(summary.Tests, webUITest("Валидация config.json", true, "Структура и параметры конфигурации корректны"))

	dohPath, _, dohErr := webUIDataFile(dataDir, "doh-servers.txt", webUIAdminMaxFile)
	checksPath, _, checksErr := webUIDataFile(dataDir, "tst-domen.txt", webUIAdminMaxFile)
	if dohErr != nil || checksErr != nil {
		err := dohErr
		if err == nil {
			err = checksErr
		}
		summary.Tests = append(summary.Tests, webUITest("Проверка файлов списков", false, err.Error()))
		return finalizeWebUITests(summary)
	}
	sources, sourceErr := readConfigSources(dohPath, checksPath)
	if sourceErr != nil {
		summary.Tests = append(summary.Tests, webUITest("Проверка файлов списков", false, sourceErr.Error()))
		return finalizeWebUITests(summary)
	}
	summary.Tests = append(summary.Tests, webUITest("Проверка файлов списков", true, fmt.Sprintf("DoH-серверов: %d, DNS-проверок: %d", len(sources.Providers), len(sources.Checks))))

	udpResults := runWebUIDigTests(config.DNSListenUDP, sources.Checks, "udp")
	summary.Tests = append(summary.Tests, udpResults...)
	summary.Tests = append(summary.Tests, webUIDNSListenerResult("udp", config.DNSListenUDP, udpResults))

	tcpResults := runWebUIDigTests(config.DNSListenTCP, sources.Checks, "tcp")
	summary.Tests = append(summary.Tests, tcpResults...)
	summary.Tests = append(summary.Tests, webUIDNSListenerResult("tcp", config.DNSListenTCP, tcpResults))

	summary.Tests = append(summary.Tests, testWebUIHTTPListener(config.HTTPListen))
	summary.Tests = append(summary.Tests, runWebUIXrayPolicyCheck(dataDir))
	return finalizeWebUITests(summary)
}

func finalizeWebUITests(summary webUITestSummary) webUITestSummary {
	summary.Passed, summary.Failed, summary.Warnings = 0, 0, 0
	for _, test := range summary.Tests {
		switch test.Status {
		case "OK":
			summary.Passed++
		case "NODATA", "NXDOMAIN":
			summary.Warnings++
		default:
			summary.Failed++
		}
	}
	switch {
	case summary.Failed > 0:
		summary.Status = "NotOK"
	case summary.Warnings > 0:
		summary.Status = "Warning"
	case len(summary.Tests) > 0:
		summary.Status = "OK"
	default:
		summary.Status = "NotOK"
	}
	return summary
}

func dnsResponseReceived(status string) bool {
	switch status {
	case "OK", "NODATA", "NXDOMAIN", "SERVFAIL", "REFUSED", "OTHER_RCODE":
		return true
	default:
		return false
	}
}

func webUIDNSListenerResult(transport, address string, results []webUITestResult) webUITestResult {
	if _, err := localListenAddress(address); err != nil {
		return webUITest("DNS "+strings.ToUpper(transport)+" listener", false, err.Error())
	}
	responses := 0
	for _, result := range results {
		if result.Transport == transport && dnsResponseReceived(result.Status) {
			responses++
		}
	}
	if responses == 0 {
		return webUITest("DNS "+strings.ToUpper(transport)+" listener", false, "На настроенном listener не получен DNS-ответ; проверка не подменяется тестом занятости порта")
	}
	return webUITest("DNS "+strings.ToUpper(transport)+" listener", true, fmt.Sprintf("%s отвечает на DNS-запросы (%d ответов получено)", address, responses))
}

func localListenAddress(address string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return "", errors.New("listener address must be host:port")
	}
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return "", errors.New("для проверки Web UI допускаются только loopback listener addresses")
		}
	}
	if portNumber, err := strconv.Atoi(port); err != nil || portNumber < 1 || portNumber > 65535 {
		return "", errors.New("listener port is outside 1..65535")
	}
	return net.JoinHostPort(host, port), nil
}

func testWebUIHTTPListener(address string) webUITestResult {
	localAddress, err := localListenAddress(address)
	if err != nil {
		return webUITest("HTTP listener", false, err.Error())
	}
	host, port, _ := net.SplitHostPort(localAddress)
	target := "http://" + net.JoinHostPort(host, port) + "/healthz"
	client := &http.Client{Timeout: 1500 * time.Millisecond, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, requestErr := client.Get(target)
	if requestErr == nil {
		_ = response.Body.Close()
		if response.StatusCode == http.StatusOK {
			return webUITest("HTTP listener", true, localAddress+" отвечает на /healthz")
		}
	}
	listener, listenErr := net.Listen("tcp", localAddress)
	if listenErr == nil {
		_ = listener.Close()
		return webUITest("HTTP listener", false, "Штатный /healthz endpoint не отвечает; порт свободен, HTTP listener не запущен")
	}
	return webUITest("HTTP listener", false, "Порт занят, но штатный /healthz endpoint недоступен")
}

func webUIDigArgs(host, port, domain string, qtype uint16, transport string) []string {
	args := []string{"+time=2", "+tries=1", "+noall", "+comments", "+answer", dnsDiagnosticEDNSOptionFlag}
	if transport == "tcp" {
		args = append(args, "+tcp")
	}
	return append(args, "@"+host, "-p", port, domain, dnsQTypeName(qtype))
}

func runWebUIDigTests(address string, checks []Check, transport string) []webUITestResult {
	var queries []struct {
		domain string
		qtype  uint16
	}
	for _, check := range checks {
		for _, qtype := range check.QTypes {
			queries = append(queries, struct {
				domain string
				qtype  uint16
			}{domain: check.Domain, qtype: qtype})
		}
	}
	if len(queries) == 0 {
		return []webUITestResult{webUITest("dig "+strings.ToUpper(transport), false, "В tst-domen.txt нет активных DNS-проверок")}
	}
	results := make([]webUITestResult, len(queries))
	executable, err := exec.LookPath("dig")
	if err != nil {
		for index, query := range queries {
			results[index] = webUIDigResult(query.domain, query.qtype, transport, "", 0, errors.New("утилита dig не установлена"), false)
		}
		return results
	}
	if len(queries) > webUIAdminMaxDigQueries {
		for index, query := range queries[webUIAdminMaxDigQueries:] {
			results[index+webUIAdminMaxDigQueries] = webUIDigResult(query.domain, query.qtype, transport, "", 0, fmt.Errorf("лимит проверки: выполнено не более %d DNS-запросов за один запуск", webUIAdminMaxDigQueries), false)
		}
		queries = queries[:webUIAdminMaxDigQueries]
	}
	localAddress, addressErr := localListenAddress(address)
	if addressErr != nil {
		for index, query := range queries {
			results[index] = webUIDigResult(query.domain, query.qtype, transport, "", 0, addressErr, false)
		}
		return results
	}
	host, port, _ := net.SplitHostPort(localAddress)
	type digQuery struct {
		index  int
		domain string
		qtype  uint16
	}
	queue := make(chan digQuery)
	var workers sync.WaitGroup
	for worker := 0; worker < webUIAdminDigWorkers; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for query := range queue {
				start := time.Now()
				ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
				command := exec.CommandContext(ctx, executable, webUIDigArgs(host, port, query.domain, query.qtype, transport)...)
				output, commandErr := command.CombinedOutput()
				timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
				cancel()
				results[query.index] = webUIDigResult(query.domain, query.qtype, transport, string(output), time.Since(start).Milliseconds(), commandErr, timedOut)
			}
		}()
	}
	for index, query := range queries {
		queue <- digQuery{index: index, domain: query.domain, qtype: query.qtype}
	}
	close(queue)
	workers.Wait()
	return results
}

func digResponseCode(output string) string {
	for _, line := range strings.Split(output, "\n") {
		index := strings.Index(strings.ToLower(line), "status:")
		if index < 0 {
			continue
		}
		value := strings.TrimSpace(line[index+len("status:"):])
		value = strings.SplitN(value, ",", 2)[0]
		return strings.ToUpper(strings.TrimSpace(value))
	}
	return ""
}

func digAnswerLines(output string) string {
	var answers []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		answers = append(answers, line)
	}
	return strings.Join(answers, "\n")
}

func webUIDigResult(domain string, qtype uint16, transport, output string, elapsed int64, commandErr error, timedOut bool) webUITestResult {
	result := webUITestResult{Name: "dig " + domain + " " + dnsQTypeName(qtype), Domain: domain, QType: dnsQTypeName(qtype), DurationMS: elapsed, Transport: transport}
	rcode := digResponseCode(output)
	if commandErr != nil && rcode == "" {
		result.Status = "TRANSPORT_ERROR"
		result.Reason = "DNS transport/query failed: " + commandErr.Error()
		if timedOut || strings.Contains(strings.ToLower(output), "timed out") {
			result.Status = "TIMEOUT"
			result.Reason = "DNS request timed out"
		}
		details := strings.TrimSpace(output)
		if len(details) > 2048 {
			details = details[:2048] + "…"
		}
		result.Answer = details
		return result
	}
	answers := digAnswerLines(output)
	if len(answers) > 2048 {
		answers = answers[:2048] + "…"
	}
	result.Answer = answers
	switch rcode {
	case "NOERROR":
		if answers == "" {
			result.Status = "NODATA"
			result.Reason = "NOERROR/NODATA: DNS ответ получен, но секция Answer пустая"
		} else {
			result.Status = "OK"
		}
	case "NXDOMAIN":
		result.Status = "NXDOMAIN"
		result.Reason = "DNS ответ получен: запрошенное имя не существует (NXDOMAIN)"
	case "SERVFAIL":
		result.Status = "SERVFAIL"
		result.Reason = "DNS сервер ответил SERVFAIL"
	case "REFUSED":
		result.Status = "REFUSED"
		result.Reason = "DNS сервер отклонил запрос (REFUSED)"
	case "":
		result.Status = "INVALID_RESPONSE"
		result.Reason = "dig завершился без ошибки, но DNS RCODE не найден в выводе"
	default:
		result.Status = "OTHER_RCODE"
		result.Reason = "DNS сервер ответил RCODE " + rcode
	}
	return result
}

func dnsQTypeName(value uint16) string {
	names := map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 257: "CAA"}
	if name, ok := names[value]; ok {
		return name
	}
	return fmt.Sprintf("TYPE%d", value)
}


func openTrustedReadOnlyScript(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("could not open diagnostic script")
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("diagnostic script is not a regular file")
	}
	if info.Mode().Perm()&0022 != 0 {
		_ = file.Close()
		return nil, errors.New("diagnostic script must not be group/world writable")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Uid != uint32(os.Getuid()) && stat.Uid != 0 {
		_ = file.Close()
		return nil, errors.New("diagnostic script must be owned by the plugin user or root")
	}
	if info.Size() > 1<<20 {
		_ = file.Close()
		return nil, errors.New("diagnostic script exceeds 1 MiB")
	}
	return file, nil
}

func runWebUIXrayPolicyCheck(dataDir string) webUITestResult {
	root, err := webUIDataRoot(dataDir)
	if err != nil {
		return webUITest("Approved Xray Geosite DNS path", false, err.Error())
	}
	script := filepath.Join(filepath.Dir(root), "scripts", "check-dns-integration.sh")
	scriptFile, err := openTrustedReadOnlyScript(script)
	if err != nil {
		return webUITest("Approved Xray Geosite DNS path", false, "Не удалось безопасно открыть штатный read-only scripts/check-dns-integration.sh: "+err.Error())
	}
	defer scriptFile.Close()
	config, err := loadConfigNoCreate(filepath.Join(root, "config.json"))
	if err != nil {
		return webUITest("Approved Xray Geosite DNS path", false, "Не удалось прочитать config.json: "+err.Error())
	}
	udpAddress, err := localListenAddress(config.DNSListenUDP)
	if err != nil {
		return webUITest("Approved Xray Geosite DNS path", false, err.Error())
	}
	_, pluginPort, _ := net.SplitHostPort(udpAddress)
	httpAddress, err := localListenAddress(config.HTTPListen)
	if err != nil {
		return webUITest("Approved Xray Geosite DNS path", false, err.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "bash", "/dev/fd/3")
	command.ExtraFiles = []*os.File{scriptFile}
	command.Env = append(os.Environ(),
		"LUCX_PLUGIN_DATA="+root,
		"DOH_SKIP_PLUGIN_HEALTH_CHECK=1",
		"DOH_PLUGIN_PORT="+pluginPort,
		"DOH_STATUS_URL=http://"+httpAddress+"/status",
	)
	output, commandErr := command.CombinedOutput()
	text := strings.TrimSpace(string(output))
	if len(text) > 4096 {
		text = text[len(text)-4096:]
	}
	text = redactWebUILogLine(text)
	if ctx.Err() != nil {
		return webUITest("Approved Xray Geosite DNS path", false, "Проверка превысила лимит 35 секунд")
	}
	if commandErr != nil {
		if text == "" {
			text = commandErr.Error()
		}
		return webUITest("Approved Xray Geosite DNS path", false, text)
	}
	if text == "" {
		text = "Read-only диагностика завершилась успешно"
	}
	return webUITest("Approved Xray Geosite DNS path", true, text)
}

func runWebUIPluginPreflight(dataDir string) (string, error) {
	if os.Geteuid() != 0 {
		return "", errors.New("plugin preflight must run as root")
	}
	root, err := webUIDataRoot(dataDir)
	if err != nil {
		return "", err
	}
	config, err := loadConfigNoCreate(filepath.Join(root, "config.json"))
	if err != nil {
		return "", fmt.Errorf("config.json is invalid: %w", err)
	}
	udpAddress, err := localListenAddress(config.DNSListenUDP)
	if err != nil {
		return "", fmt.Errorf("configured DNS listener: %w", err)
	}
	_, pluginPort, _ := net.SplitHostPort(udpAddress)
	httpAddress, err := localListenAddress(config.HTTPListen)
	if err != nil {
		return "", fmt.Errorf("configured HTTP listener: %w", err)
	}
	statusURL := "http://" + httpAddress + "/healthz"
	if !plugincheck.IsLocalURL(statusURL) {
		return "", errors.New("configured health endpoint must use loopback")
	}

	logger := &webUIAdminLogger{dataDir: root}
	logger.Printf("Xray policy/plugin check started")
	err = plugincheck.RunCommand([]string{"check", "--plugin-port", pluginPort, "--plugin-status-url", statusURL}, logger)
	if err != nil {
		logger.Printf("Xray policy/plugin check failed: %v", err)
		return logger.String(), err
	}
	logger.Printf("Xray policy/plugin check completed successfully")
	return logger.String(), nil
}

// webUIReloadSeconds is the hot-reload interval the daemon really uses for a
// configured reload_interval_seconds (invalid values fall back to the default).
func webUIReloadSeconds(reloadSecs int) int {
	return int(configReloadInterval(Config{ReloadSecs: reloadSecs}) / time.Second)
}

// webUIReloadSecondsFor reads the configured interval from the data directory.
func webUIReloadSecondsFor(dataDir string) int {
	if path, _, err := webUIDataFile(dataDir, "config.json", webUIAdminMaxFile); err == nil {
		if config, loadErr := loadConfigNoCreate(path); loadErr == nil {
			return webUIReloadSeconds(config.ReloadSecs)
		}
	}
	return webUIReloadSeconds(0)
}

func webUIReloadNote(seconds int) string {
	return fmt.Sprintf("Демон проверит изменения автоматически в течение %d с.", seconds)
}
