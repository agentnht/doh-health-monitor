package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func newTestWebUIData(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := initializeConfigSourceFiles(dir); err != nil {
		t.Fatal(err)
	}
	config := defaultConfig()
	if err := writeConfigAtomic(filepath.Join(dir, "config.json"), config); err != nil {
		t.Fatal(err)
	}
	return dir
}

var webUITestSessionCookies sync.Map

func newAuthenticatedWebUIRequest(t *testing.T, handler http.Handler, method, path string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	const host = "127.0.0.1:19876"
	bootstrapToken := "test-session"
	if provider, ok := handler.(interface{ webUITestBootstrapToken() string }); ok {
		bootstrapToken = provider.webUITestBootstrapToken()
	}
	cookieValue, ok := webUITestSessionCookies.Load(handler)
	if !ok {
		root := httptest.NewRequest(http.MethodGet, "http://"+host+"/?token="+bootstrapToken, nil)
		root.Host = host
		rootRecorder := httptest.NewRecorder()
		handler.ServeHTTP(rootRecorder, root)
		cookies := rootRecorder.Result().Cookies()
		if rootRecorder.Code != http.StatusSeeOther || len(cookies) != 1 {
			t.Fatalf("valid bootstrap ticket exchange returned status=%d cookies=%d", rootRecorder.Code, len(cookies))
		}
		cookieValue = cookies[0]
		webUITestSessionCookies.Store(handler, cookieValue)
	}
	cookie := cookieValue.(*http.Cookie)

	request := httptest.NewRequest(method, "http://"+host+path, bytes.NewReader(body))
	request.Host = host
	request.Header.Set("Origin", "http://"+host)
	request.AddCookie(cookie)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func TestWebUIAdminAPIRequiresSessionCookie(t *testing.T) {
	dir := newTestWebUIData(t)
	handler := newWebUIHandlerWithDataDir("http://127.0.0.1:18765/status", "test-session", dir)
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:19876/api/v1/config", nil)
	request.Host = "127.0.0.1:19876"
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated management API status=%d, want %d", recorder.Code, http.StatusUnauthorized)
	}
}

func TestWebUIConfigAPIUpdatesValidatedSettingsAndDefaults(t *testing.T) {
	dir := newTestWebUIData(t)
	handler := newWebUIHandlerWithDataDir("http://127.0.0.1:18765/status", "test-session", dir)

	get := newAuthenticatedWebUIRequest(t, handler, http.MethodGet, "/api/v1/config", nil)
	if get.Code != http.StatusOK {
		t.Fatalf("GET config status=%d body=%s", get.Code, get.Body.String())
	}
	var view webUIEditableConfig
	if err := json.Unmarshal(get.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	view.Health.TimeoutSeconds = 9
	body, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	save := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/config", body)
	if save.Code != http.StatusOK {
		t.Fatalf("POST config status=%d body=%s", save.Code, save.Body.String())
	}
	config, err := loadConfigNoCreate(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if config.Health.TimeoutSeconds != 9 {
		t.Fatalf("saved health timeout=%d, want 9", config.Health.TimeoutSeconds)
	}
	if _, err := os.Stat(filepath.Join(dir, "config.json.bak")); err != nil {
		t.Fatalf("Web UI config save did not create backup: %v", err)
	}

	// The removed mode-2 settings are not part of the editable Web UI schema.
	if strings.Contains(get.Body.String(), "resolver_upstreams") || strings.Contains(get.Body.String(), "dns_mode") {
		t.Fatal("removed DNS mode 2 leaked into editable Web UI config")
	}

	reset := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/config/defaults", []byte(`{"section":"health"}`))
	if reset.Code != http.StatusOK {
		t.Fatalf("reset health status=%d body=%s", reset.Code, reset.Body.String())
	}
	config, err = loadConfigNoCreate(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if config.Health != defaultConfig().Health {
		t.Fatalf("health defaults not restored: %+v", config.Health)
	}
}

func TestWebUIConfigPersistsAndValidatesSmartHostsSourceMode(t *testing.T) {
	dir := newTestWebUIData(t)
	handler := newWebUIHandlerWithDataDir("http://127.0.0.1:18765/status", "test-session", dir)
	get := newAuthenticatedWebUIRequest(t, handler, http.MethodGet, "/api/v1/config", nil)
	if get.Code != http.StatusOK {
		t.Fatalf("GET config status=%d body=%s", get.Code, get.Body.String())
	}
	var view webUIEditableConfig
	if err := json.Unmarshal(get.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.SmartHostsSourceMode != smartHostsSourceModeMultiSource {
		t.Fatalf("default source mode=%q, want %q", view.SmartHostsSourceMode, smartHostsSourceModeMultiSource)
	}
	if view.SmartHostsSourcePollIntervalMinutes != 60 {
		t.Fatalf("default source poll interval=%d, want 60", view.SmartHostsSourcePollIntervalMinutes)
	}
	view.SmartHostsSourcePollIntervalMinutes = 45
	view.SmartHostsSourceMode = smartHostsSourceModeRussiaFancy
	enabled := true
	view.SmartHostsEnabled = &enabled
	body, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	save := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/config", body)
	if save.Code != http.StatusOK {
		t.Fatalf("POST config status=%d body=%s", save.Code, save.Body.String())
	}
	config, err := loadConfigNoCreate(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if config.SmartHostsSourceMode != smartHostsSourceModeRussiaFancy || !config.SmartHostsEnabled ||
		config.SmartHostsSourcePollIntervalMinutes != 45 {
		t.Fatalf("saved source settings mismatch: mode=%q enabled=%t interval=%d", config.SmartHostsSourceMode, config.SmartHostsEnabled, config.SmartHostsSourcePollIntervalMinutes)
	}

	view.SmartHostsSourceMode = "unknown"
	body, err = json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	badSave := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/config", body)
	if badSave.Code != http.StatusBadRequest {
		t.Fatalf("unknown source mode status=%d body=%s", badSave.Code, badSave.Body.String())
	}
	view.SmartHostsSourceMode = smartHostsSourceModeMultiSource
	view.SmartHostsSourcePollIntervalMinutes = 61
	badIntervalBody, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	badInterval := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/config", badIntervalBody)
	if badInterval.Code != http.StatusBadRequest {
		t.Fatalf("invalid source poll interval status=%d body=%s", badInterval.Code, badInterval.Body.String())
	}
}

func TestWebUISmartHostsCacheAPIIsAuthenticatedReadOnlyAndBounded(t *testing.T) {
	dir := newTestWebUIData(t)
	content := "# hostname;ipv4[,ipv4...]\nexample.com;8.8.8.8,1.1.1.1\nsecond.example;9.9.9.9\n"
	if err := os.WriteFile(filepath.Join(dir, smartHostsCacheFile), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	handler := newWebUIHandlerWithDataDir("http://127.0.0.1:18765/status", "test-session", dir)
	unauthorized := httptest.NewRequest(http.MethodGet, "/api/v1/smart-hosts-cache", nil)
	unauthorized.Host = "127.0.0.1:19876"
	unauthorizedRecorder := httptest.NewRecorder()
	handler.ServeHTTP(unauthorizedRecorder, unauthorized)
	if unauthorizedRecorder.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated cache status=%d", unauthorizedRecorder.Code)
	}
	get := newAuthenticatedWebUIRequest(t, handler, http.MethodGet, "/api/v1/smart-hosts-cache", nil)
	if get.Code != http.StatusOK {
		t.Fatalf("GET cache status=%d body=%s", get.Code, get.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(get.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["available"] != true || payload["content"] != content || payload["bytes"] != float64(len(content)) || payload["entries"] != float64(2) {
		t.Fatalf("cache payload mismatch: %+v", payload)
	}
	post := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/smart-hosts-cache", []byte("{}"))
	if post.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST cache status=%d, want method not allowed", post.Code)
	}
}

func TestWebUILocalHostsEditorAPIValidatesBacksUpAndPreservesComments(t *testing.T) {
	dir := newTestWebUIData(t)
	handler := newWebUIHandlerWithDataDir("http://127.0.0.1:18765/status", "test-session", dir)
	path := filepath.Join(dir, localHostsSourceFile)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	get := newAuthenticatedWebUIRequest(t, handler, http.MethodGet, "/api/v1/sources", nil)
	if get.Code != http.StatusOK {
		t.Fatalf("GET sources status=%d body=%s", get.Code, get.Body.String())
	}
	var sources webUISourcesResponse
	if err := json.Unmarshal(get.Body.Bytes(), &sources); err != nil {
		t.Fatal(err)
	}
	if len(sources.Hosts) == 0 || sources.Hosts[0].Editable || sources.Hosts[0].Raw != localHostsSourceHeader {
		t.Fatalf("local-hosts header/comment was not surfaced read-only: %+v", sources.Hosts)
	}

	update := webUISourceUpdate{Kind: "hosts", Rows: []webUISourceRow{
		{Active: false, Editable: false, Raw: localHostsSourceHeader},
		{Active: true, Editable: true, Fields: []string{"HOME.example.", "192.0.2.40,192.0.2.41", "2001:db8::40"}},
		{Active: false, Editable: true, Fields: []string{"disabled.example", "192.0.2.42", ""}},
	}}
	body, err := json.Marshal(update)
	if err != nil {
		t.Fatal(err)
	}
	save := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/sources", body)
	if save.Code != http.StatusOK {
		t.Fatalf("POST local hosts status=%d body=%s", save.Code, save.Body.String())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), localHostsSourceHeader) || !strings.Contains(string(data), "home.example;192.0.2.40,192.0.2.41;2001:db8::40") || !strings.Contains(string(data), "# disabled.example;192.0.2.42;") {
		t.Fatalf("local-hosts rows/comments were not saved as expected: %s", data)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read local-hosts backup: %v", err)
	}
	if !bytes.Equal(backup, before) {
		t.Fatalf("local-hosts backup does not preserve original bytes: got=%q want=%q", backup, before)
	}
	backupInfo, err := os.Stat(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if backupInfo.Mode().Perm() != 0600 {
		t.Fatalf("local-hosts backup permissions=%#o, want 0600", backupInfo.Mode().Perm())
	}
	hosts, err := parseLocalHostsFile(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || !reflect.DeepEqual(hosts["home.example"].IPv4, []string{"192.0.2.40", "192.0.2.41"}) || len(hosts["home.example"].IPv6) != 1 {
		t.Fatalf("active local hosts map is incorrect: %+v", hosts)
	}

	invalid := webUISourceUpdate{Kind: "hosts", Rows: []webUISourceRow{
		{Active: true, Editable: true, Fields: []string{"bad..example", "192.0.2.99", ""}},
	}}
	invalidBody, err := json.Marshal(invalid)
	if err != nil {
		t.Fatal(err)
	}
	badSave := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/sources", invalidBody)
	if badSave.Code != http.StatusBadRequest {
		t.Fatalf("invalid hosts POST status=%d body=%s", badSave.Code, badSave.Body.String())
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, data) {
		t.Fatal("invalid local hosts update changed the live source file")
	}
	backupAfter, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(backupAfter, before) {
		t.Fatal("invalid local hosts update replaced the previous backup")
	}
}

func TestWriteManagedSourceWithBackupRejectsSymlinkBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, localHostsSourceFile)
	target := filepath.Join(dir, "target")
	original := []byte(localHostsSourceHeader + "\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path+".bak"); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := writeManagedSourceWithBackup(path, []byte(localHostsSourceHeader+"\nexample.test;192.0.2.1;\n")); err == nil {
		t.Fatal("symlink backup path should be rejected")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "unchanged" {
		t.Fatalf("backup symlink target was modified: %q", got)
	}
}
func TestWebUISourceEditorCommentsRowsAndValidatesBeforeWriting(t *testing.T) {
	dir := newTestWebUIData(t)
	update := webUISourceUpdate{Kind: "doh", Rows: []webUISourceRow{
		{Active: true, Editable: true, Fields: []string{"example-provider", "https://dns.example/dns-query"}},
		{Active: false, Editable: true, Fields: []string{"disabled-provider", "https://disabled.example/dns-query"}},
	}}
	if err := saveWebUISources(dir, update); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "doh-servers.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "example-provider;https://dns.example/dns-query") ||
		!strings.Contains(string(data), "# disabled-provider;https://disabled.example/dns-query") {
		t.Fatalf("source rows were not serialized as active/commented lines: %s", data)
	}
	if _, err := parseDoHProviders(data); err != nil {
		t.Fatalf("saved DoH source does not validate: %v", err)
	}
	before := append([]byte(nil), data...)
	invalid := webUISourceUpdate{Kind: "doh", Rows: []webUISourceRow{
		{Active: true, Editable: true, Fields: []string{"bad-id", "http://not-https.example/dns-query"}},
	}}
	if err := saveWebUISources(dir, invalid); err == nil {
		t.Fatal("invalid source update unexpectedly succeeded")
	}
	after, err := os.ReadFile(filepath.Join(dir, "doh-servers.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("invalid source update changed the existing file")
	}
	noActiveUpstreams := webUISourceUpdate{Kind: "doh", Rows: []webUISourceRow{
		{Active: false, Editable: true, Fields: []string{"disabled-provider", "https://disabled.example/dns-query"}},
	}}
	if err := saveWebUISources(dir, noActiveUpstreams); err == nil {
		t.Fatal("disabling every DoH upstream must be rejected")
	}
}
func TestWebUISourceRowsPreserveHeaderComments(t *testing.T) {
	rows := parseWebUISourceRows([]byte("# id;url — provider IDs remain stable\nalpha;https://dns.example/dns-query\n# beta;https://beta.example/dns-query\n"), 2, "id;url")
	if len(rows) != 3 {
		t.Fatalf("parsed %d rows, want 3", len(rows))
	}
	if rows[0].Editable || rows[0].Active {
		t.Fatal("header comment should be preserved as read-only")
	}
	if !rows[1].Editable || !rows[1].Active {
		t.Fatal("active row was not parsed as editable")
	}
	if !rows[2].Editable || rows[2].Active {
		t.Fatal("commented provider was not parsed as an inactive editable row")
	}
}

func TestWebUIGeminiKeyIsStoredPrivatelyWithoutReturningSecret(t *testing.T) {
	dir := newTestWebUIData(t)
	if err := saveWebUIGeminiKey(dir, "test-gemini-secret"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, defaultConfig().GeminiAPI.KeyFile)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("Gemini key permissions=%#o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != "test-gemini-secret" {
		t.Fatal("Gemini key file content mismatch")
	}
}

func TestWebUISafeListenerProbeRejectsPublicAddresses(t *testing.T) {
	for _, address := range []string{"0.0.0.0:5355", "192.0.2.1:5355", "dns.example:5355"} {
		if _, err := localListenAddress(address); err == nil {
			t.Errorf("localListenAddress(%q) unexpectedly allowed", address)
		}
	}
	for _, address := range []string{"127.0.0.1:5355", "localhost:18765", "[::1]:5355"} {
		if _, err := localListenAddress(address); err != nil {
			t.Errorf("localListenAddress(%q): %v", address, err)
		}
	}
}

func TestWebUIAdminCheckLogPersistsAndRedactsCredentials(t *testing.T) {
	dir := t.TempDir()
	logger := &webUIAdminLogger{dataDir: dir}
	logger.Printf("Xray policy/plugin check started")
	logger.Printf("Authorization: Bearer secret-token-value")

	lines, err := readWebUILogFile(filepath.Join(dir, "webui-admin-check.log"), 50)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "Xray policy/plugin check started") {
		t.Fatalf("admin check log is missing record: %s", joined)
	}
	if strings.Contains(joined, "secret-token-value") || !strings.Contains(joined, "[REDACTED]") {
		t.Fatalf("admin check log did not redact credential: %s", joined)
	}
}

func TestWebUIPageHasManagementTabsButNoPanelMutationActions(t *testing.T) {
	handler := newWebUIHandlerWithDataDir("http://127.0.0.1:18765/status", "test-session", "")
	recorder := newAuthenticatedWebUIRequest(t, handler, http.MethodGet, "/", nil)
	page := recorder.Body.String()

	for _, label := range []string{"Конфигурация", "DoH-сервера", "Домены", "Проверка состояния", "Логи", "Geosite DNS"} {
		if !strings.Contains(page, label) {
			t.Errorf("Web UI page is missing %q", label)
		}
	}
	for _, forbidden := range []string{"integration-add", "integration-remove", "DeIntegrate", ">Integrate<"} {
		if strings.Contains(page, forbidden) {
			t.Errorf("Web UI must not expose panel mutation control %q", forbidden)
		}
	}
	if !strings.Contains(page, `data-page="tests"`) || !strings.Contains(page, `data-page-panel="tests"`) {
		t.Fatal("tests tab is not connected to its page")
	}
}

func TestWebUIIntegrationMutationAPIIsDisabled(t *testing.T) {
	dir := newTestWebUIData(t)
	handler := newWebUIHandlerWithDataDir("http://127.0.0.1:18765/status", "test-session", dir)

	for _, action := range []string{"integrate", "remove"} {
		body := []byte(`{"action":"` + action + `","confirmed":true}`)
		response := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/integration", body)
		if response.Code != http.StatusGone {
			t.Fatalf("%s API status=%d, want %d; body=%s", action, response.Code, http.StatusGone, response.Body.String())
		}
		if !strings.Contains(response.Body.String(), "configure Xray manually") {
			t.Fatalf("%s API response does not explain manual Xray configuration: %s", action, response.Body.String())
		}
	}
}

func TestWebUILogsPreferPluginAndAdminFilesOverJournal(t *testing.T) {
	dataDir := newTestWebUIData(t)
	pluginLog := filepath.Join(filepath.Dir(dataDir), "plugin.log")
	adminLog := filepath.Join(dataDir, "webui-admin-check.log")
	if err := os.WriteFile(pluginLog, []byte("plugin-runtime-marker\nAuthorization: Bearer plugin-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(adminLog, []byte("admin-check-marker\n"), 0600); err != nil {
		t.Fatal(err)
	}
	lines, source, err := readWebUILogs(dataDir, 100)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(lines, "\n")
	if source != "plugin.log + webui-admin-check.log" {
		t.Fatalf("log source=%q, want plugin and admin files", source)
	}
	for _, want := range []string{"plugin-runtime-marker", "admin-check-marker", "[REDACTED]"} {
		if !strings.Contains(joined, want) {
			t.Errorf("combined logs missing %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "plugin-secret") {
		t.Fatal("plugin log exposed a bearer token")
	}
}

func TestReadWebUILogFileReturnsTailWhenFileExceedsReadWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plugin.log")
	content := strings.Repeat("old-log-line\n", (2<<20)/13) + "latest-marker\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	lines, err := readWebUILogFile(path, 20)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "latest-marker") {
		t.Fatalf("tail read missed latest log entry: %v", lines)
	}
}

func TestWebUIDigResultClassifiesNODATAAndDNSFailures(t *testing.T) {
	tests := []struct {
		name     string
		output   string
		err      error
		timedOut bool
		want     string
	}{
		{name: "positive", output: ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\nexample.com. 60 IN A 192.0.2.1\n", want: "OK"},
		{name: "nodata", output: ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 2\n", want: "NODATA"},
		{name: "nxdomain", output: ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 3\n", want: "NXDOMAIN"},
		{name: "nxdomain with nonzero dig exit", output: ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 33\n", err: errors.New("exit status 9"), want: "NXDOMAIN"},
		{name: "servfail", output: ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 4\n", want: "SERVFAIL"},
		{name: "refused", output: ";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 5\n", want: "REFUSED"},
		{name: "timeout", err: context.DeadlineExceeded, timedOut: true, want: "TIMEOUT"},
		{name: "dig timeout output", output: ";; communications error to 127.0.0.1#5355: timed out\\n", err: errors.New("exit status 9"), want: "TIMEOUT"},
		{name: "transport", err: errors.New("connection refused"), want: "TRANSPORT_ERROR"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := webUIDigResult("example.com", 1, "udp", test.output, 12, test.err, test.timedOut)
			if result.Status != test.want {
				t.Fatalf("status=%q, want %q (reason=%q)", result.Status, test.want, result.Reason)
			}
		})
	}
}

func TestWebUIDNSListenerCountsNODATAAsAReceivedDNSResponse(t *testing.T) {
	results := []webUITestResult{
		{Name: "empty.example TXT", Status: "NODATA", Transport: "udp"},
		{Name: "timeout.example A", Status: "TIMEOUT", Transport: "udp"},
	}
	listener := webUIDNSListenerResult("udp", "127.0.0.1:5355", results)
	if listener.Status != "OK" {
		t.Fatalf("NODATA is still a DNS response; listener status=%q reason=%q", listener.Status, listener.Reason)
	}
	warning := finalizeWebUITests(webUITestSummary{Tests: []webUITestResult{{Status: "NODATA"}}})
	if warning.Status != "Warning" || warning.Warnings != 1 || warning.Failed != 0 {
		t.Fatalf("NODATA summary=%+v, want warning without transport failure", warning)
	}
}

func TestWebUIDigArgsSelectTransport(t *testing.T) {
	udp := strings.Join(webUIDigArgs("127.0.0.1", "5355", "example.com", 1, "udp"), " ")
	tcp := strings.Join(webUIDigArgs("127.0.0.1", "5355", "example.com", 1, "tcp"), " ")
	if strings.Contains(udp, "+tcp") {
		t.Fatalf("UDP args contain +tcp: %s", udp)
	}
	if !strings.Contains(tcp, "+tcp") {
		t.Fatalf("TCP args missing +tcp: %s", tcp)
	}
	if !strings.Contains(udp, dnsDiagnosticEDNSOptionFlag) || !strings.Contains(tcp, dnsDiagnosticEDNSOptionFlag) {
		t.Fatalf("Web UI dig checks must carry the diagnostic no-cache marker: UDP=%s TCP=%s", udp, tcp)
	}
}

func TestSaveWebUIGeminiKeyRejectsManagedFileTargets(t *testing.T) {
	dir := newTestWebUIData(t)
	configPath := filepath.Join(dir, "config.json")
	config, err := loadConfigNoCreate(configPath)
	if err != nil {
		t.Fatal(err)
	}
	config.GeminiAPI.KeyFile = "config.json"
	if err := writeConfigAtomic(configPath, config); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveWebUIGeminiKey(dir, "AAAAAAAAAAAAAAAAAAAAAAAA"); err == nil {
		t.Fatal("managed config.json target must be rejected")
	}
	after, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("rejected key save modified config.json")
	}
}

func TestRedactWebUILogLinePreservesSecretPrefix(t *testing.T) {
	got := redactWebUILogLine("Authorization: Bearer abc123SECRET")
	if !strings.Contains(got, "Authorization: Bearer [REDACTED]") {
		t.Fatalf("secret redaction damaged the prefix: %q", got)
	}
	if strings.Contains(got, "abc123SECRET") {
		t.Fatalf("secret remains in redacted output: %q", got)
	}
}

func TestWebUIDigOverflowResultsKeepOriginalIndexes(t *testing.T) {
	dir := t.TempDir()
	fakeDig := filepath.Join(dir, "dig")
	if err := os.WriteFile(fakeDig, []byte("#!/bin/sh\necho ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1'\necho 'example.com. 60 IN A 192.0.2.1'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	checks := make([]Check, 26)
	for i := range checks {
		checks[i] = Check{Domain: fmt.Sprintf("d%d.example.com", i), QTypes: []uint16{1, 28}}
	}
	results := runWebUIDigTests("127.0.0.1:5355", checks, "udp")
	if len(results) != 52 {
		t.Fatalf("result count=%d, want 52", len(results))
	}
	for i, result := range results {
		if result.Name == "" || result.Domain == "" {
			t.Fatalf("result %d is empty; overflow results must retain original indexes: %+v", i, result)
		}
	}
	for i := webUIAdminMaxDigQueries; i < len(results); i++ {
		if results[i].Status == "" || !strings.Contains(results[i].Reason, "лимит проверки") {
			t.Fatalf("overflow result %d is not marked as intentionally skipped: %+v", i, results[i])
		}
	}
}

func TestWebUIHTTPListenerDoesNotPassWhenOnlyPortIsFree(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	result := testWebUIHTTPListener(address)
	if result.Status == "OK" {
		t.Fatalf("free port without a running /healthz endpoint must not pass: %+v", result)
	}
	if !strings.Contains(result.Reason, "не отвечает") {
		t.Fatalf("failure should explain that /healthz is not responding: %+v", result)
	}
}

func TestValidateChangedListenerBindsRejectsOccupiedTCPAndUDPAddresses(t *testing.T) {
	tcpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpListener.Close()
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()

	current := defaultConfig()
	requested := current
	requested.DNSListenTCP = tcpListener.Addr().String()
	if err := validateChangedListenerBinds(requested, current); err == nil {
		t.Fatal("occupied DNS/TCP address passed listener preflight")
	}
	requested = current
	requested.DNSListenUDP = udpConn.LocalAddr().String()
	if err := validateChangedListenerBinds(requested, current); err == nil {
		t.Fatal("occupied DNS/UDP address passed listener preflight")
	}
}

func TestValidateChangedListenerBindsAllowsUnchangedActiveListeners(t *testing.T) {
	config := defaultConfig()
	if err := validateChangedListenerBinds(config, config); err != nil {
		t.Fatalf("unchanged active listener addresses should not be re-bound: %v", err)
	}
}

func TestValidateChangedListenerBindsRejectsDuplicateTCPListeners(t *testing.T) {
	config := defaultConfig()
	config.HTTPListen = config.DNSListenTCP
	if err := validateChangedListenerBinds(config, defaultConfig()); err == nil {
		t.Fatal("DNS/TCP and HTTP must not use the same TCP address")
	}
}

func TestWriteManagedSourceWithBackupRejectsSymlinkSource(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, localHostsSourceFile)
	original := []byte(localHostsSourceHeader + "\\nexample.test;192.0.2.10;\\n")
	if err := os.WriteFile(target, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if err := writeManagedSourceWithBackup(link, []byte(localHostsSourceHeader+"\\nexample.test;192.0.2.20;\\n")); err == nil {
		t.Fatal("symlink source path should be rejected")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("symlink target changed: %q", got)
	}
	if _, err := os.Lstat(link + ".bak"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup must not be created for symlink source, stat err=%v", err)
	}
}
