package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyConfigSourcesRequiresARequiredCheckOnlyForSmartDNS(t *testing.T) {
	dohDir := t.TempDir()
	if err := initializeConfigSourceFiles(dohDir); err != nil {
		t.Fatal(err)
	}
	sources, err := readConfigSources(filepath.Join(dohDir, "doh-servers.txt"), filepath.Join(dohDir, "tst-domen.txt"))
	if err != nil {
		t.Fatal(err)
	}

	// The shipped defaults contain required checks, so enabling SmartDNS works out of the box.
	config := defaultConfig()
	config.SmartDNSEnabled = true
	if _, err := applyConfigSources(config, sources); err != nil {
		t.Fatalf("default checks must satisfy SmartDNS: %v", err)
	}

	optionalOnly := sources
	optionalOnly.Checks = nil
	for _, check := range sources.Checks {
		check.Required = false
		optionalOnly.Checks = append(optionalOnly.Checks, check)
	}
	if _, err := applyConfigSources(config, optionalOnly); err == nil || !strings.Contains(err.Error(), "required=1") {
		t.Fatalf("SmartDNS with only optional checks must be rejected with an actionable message, got %v", err)
	}
	config.SmartDNSEnabled = false
	if _, err := applyConfigSources(config, optionalOnly); err != nil {
		t.Fatalf("outside SmartDNS optional-only lists stay valid: %v", err)
	}
}

func TestWebUISourcesCannotRemoveTheLastRequiredCheckWhileSmartDNSIsOn(t *testing.T) {
	dir := newTestWebUIData(t)
	handler := newWebUIHandlerWithDataDir("http://127.0.0.1:18765/status", "test-session", dir)
	checksPath := filepath.Join(dir, "tst-domen.txt")
	before, err := os.ReadFile(checksPath)
	if err != nil {
		t.Fatal(err)
	}

	optionalBody := func() []byte {
		get := newAuthenticatedWebUIRequest(t, handler, http.MethodGet, "/api/v1/sources", nil)
		var sources webUISourcesResponse
		if err := json.Unmarshal(get.Body.Bytes(), &sources); err != nil {
			t.Fatal(err)
		}
		rows := make([]webUISourceRow, 0, len(sources.Checks))
		for _, row := range sources.Checks {
			if row.Editable && len(row.Fields) >= 3 {
				row.Fields[2] = "0"
			}
			rows = append(rows, row)
		}
		body, _ := json.Marshal(webUISourceUpdate{Kind: "checks", Rows: rows})
		return body
	}()

	// SmartDNS off: an optional-only list is accepted.
	if save := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/sources", optionalBody); save.Code != http.StatusOK {
		t.Fatalf("optional-only list with SmartDNS off: status=%d %s", save.Code, save.Body.String())
	}
	if err := os.WriteFile(checksPath, before, 0o600); err != nil { // restore the defaults
		t.Fatal(err)
	}

	// SmartDNS on: the same edit is rejected and the file stays untouched.
	config, err := loadConfigNoCreate(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	config.SmartDNSEnabled = true
	if err := writeConfigAtomic(filepath.Join(dir, "config.json"), config); err != nil {
		t.Fatal(err)
	}
	save := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/sources", optionalBody)
	if save.Code != http.StatusBadRequest || !strings.Contains(save.Body.String(), "required=1") {
		t.Fatalf("optional-only list with SmartDNS on: status=%d %s", save.Code, save.Body.String())
	}
	if after, _ := os.ReadFile(checksPath); string(after) != string(before) {
		t.Fatal("a rejected edit must not touch tst-domen.txt")
	}
}

func TestWebUIConfigCannotEnableSmartDNSWithoutARequiredCheck(t *testing.T) {
	dir := newTestWebUIData(t)
	handler := newWebUIHandlerWithDataDir("http://127.0.0.1:18765/status", "test-session", dir)
	var optionalOnly strings.Builder
	optionalOnly.WriteString("claude.ai;A,AAAA;0;;;0\nchatgpt.com;A,AAAA;0;;;0\n")
	if err := os.WriteFile(filepath.Join(dir, "tst-domen.txt"), []byte(optionalOnly.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.json")
	before, _ := os.ReadFile(configPath)

	get := newAuthenticatedWebUIRequest(t, handler, http.MethodGet, "/api/v1/config", nil)
	var raw map[string]any
	if err := json.Unmarshal(get.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	raw["smartdns_enabled"] = true
	body, _ := json.Marshal(raw)
	save := newAuthenticatedWebUIRequest(t, handler, http.MethodPost, "/api/v1/config", body)
	if save.Code != http.StatusBadRequest || !strings.Contains(save.Body.String(), "required=1") {
		t.Fatalf("enabling SmartDNS without required checks: status=%d %s", save.Code, save.Body.String())
	}
	if after, _ := os.ReadFile(configPath); string(after) != string(before) {
		t.Fatal("a rejected save must not touch config.json")
	}
}
