package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func decodeJSONMap(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return decoded
}

func TestWebUIConfigSaveReportsTheRealReloadInterval(t *testing.T) {
	dir := newTestWebUIData(t)
	handler := newWebUIHandlerWithDataDir("http://127.0.0.1:18765/status", "test-session", dir)
	view := decodeJSONMap(t, newAuthenticatedWebUIRequest(t, handler, http.MethodGet, "/api/v1/config", nil).Body.Bytes())
	view["reload_interval_seconds"] = 7
	body, _ := json.Marshal(view)
	save := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/config", body)
	if save.Code != http.StatusOK {
		t.Fatalf("status=%d %s", save.Code, save.Body.String())
	}
	if got := decodeJSONMap(t, save.Body.Bytes())["reload_interval_seconds"]; got != float64(7) {
		t.Fatalf("reload_interval_seconds=%v, want the saved 7", got)
	}
	reset := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/config/defaults", []byte(`{"section":"cache"}`))
	if reset.Code != http.StatusOK {
		t.Fatalf("reset status=%d %s", reset.Code, reset.Body.String())
	}
	if got := decodeJSONMap(t, reset.Body.Bytes())["reload_interval_seconds"]; got != float64(7) {
		t.Fatalf("after reset reload_interval_seconds=%v, want the saved 7", got)
	}
}

func TestWebUISourcesSaveNoteUsesTheConfiguredInterval(t *testing.T) {
	dir := newTestWebUIData(t)
	handler := newWebUIHandlerWithDataDir("http://127.0.0.1:18765/status", "test-session", dir)
	configPath := filepath.Join(dir, "config.json")
	config, err := loadConfigNoCreate(configPath)
	if err != nil {
		t.Fatal(err)
	}
	config.ReloadSecs = 7
	if err := writeConfigAtomic(configPath, config); err != nil {
		t.Fatal(err)
	}
	sources := decodeJSONMap(t, newAuthenticatedWebUIRequest(t, handler, http.MethodGet, "/api/v1/sources", nil).Body.Bytes())
	rows, _ := json.Marshal(map[string]any{"kind": "doh", "rows": sources["doh"]})
	save := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/sources", rows)
	if save.Code != http.StatusOK {
		t.Fatalf("status=%d %s", save.Code, save.Body.String())
	}
	decoded := decodeJSONMap(t, save.Body.Bytes())
	note, _ := decoded["reload_note"].(string)
	if decoded["reload_interval_seconds"] != float64(7) || !strings.Contains(note, "7 с") || strings.Contains(note, "30") {
		t.Fatalf("note=%q interval=%v", note, decoded["reload_interval_seconds"])
	}
	if err := os.Remove(configPath); err != nil {
		t.Fatal(err)
	}
	save = newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/sources", rows)
	if save.Code != http.StatusOK {
		t.Fatalf("status=%d %s", save.Code, save.Body.String())
	}
	if got := decodeJSONMap(t, save.Body.Bytes())["reload_interval_seconds"]; got != float64(configSourcePollInterval.Seconds()) {
		t.Fatalf("fallback interval=%v, want %v", got, configSourcePollInterval.Seconds())
	}
}

func TestWebUIReloadSecondsMatchesTheDaemonsInterval(t *testing.T) {
	for _, secs := range []int{-1, 0, 1, 5, 300, 301, 5000} {
		want := int(configReloadInterval(Config{ReloadSecs: secs}).Seconds())
		if got := webUIReloadSeconds(secs); got != want {
			t.Errorf("ReloadSecs=%d: UI says %d, daemon uses %d", secs, got, want)
		}
	}
}

func TestWebUIFrontendDoesNotHardCodeTheReloadDelay(t *testing.T) {
	source, err := os.ReadFile("webui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	if strings.Contains(text, "30 секунд") {
		t.Fatal("app.js still hard-codes a 30 second reload delay; the interval is configurable")
	}
	if !strings.Contains(text, "reload_interval_seconds") {
		t.Fatal("app.js must use the interval reported by the daemon")
	}
}
