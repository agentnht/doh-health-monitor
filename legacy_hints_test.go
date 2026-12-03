package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLegacySystemDNSRowErrorIsActionable(t *testing.T) {
	_, err := parseDoHProviders([]byte("system-dns;\ngeohide-eu;https://eu.geohide.ru/dns-query\n"))
	if err == nil || !strings.Contains(err.Error(), "line 1") || !strings.Contains(err.Error(), "system-dns") ||
		!strings.Contains(err.Error(), "delete this row") || !strings.Contains(err.Error(), "clean install") {
		t.Fatalf("error is not actionable: %v", err)
	}
	if _, err := parseDoHProviders([]byte("geohide-eu;https://eu.geohide.ru/dns-query\n")); err != nil {
		t.Fatalf("a valid list must still parse: %v", err)
	}
}

func TestLegacyConfigFieldErrorPointsToCleanInstall(t *testing.T) {
	dir := t.TempDir()
	encoded, _ := json.Marshal(defaultConfig())
	var raw map[string]any
	_ = json.Unmarshal(encoded, &raw)
	raw["dns_mode"] = "resolver"
	legacy, _ := json.Marshal(raw)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, load := range map[string]func(string) (Config, error){"loadConfig": loadConfig, "loadConfigNoCreate": loadConfigNoCreate} {
		_, err := load(path)
		if err == nil || !strings.Contains(err.Error(), `unknown field "dns_mode"`) || !strings.Contains(err.Error(), "clean install") {
			t.Fatalf("%s: error does not explain the rejection: %v", name, err)
		}
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) {
			t.Fatalf("%s: unexpected error type", name)
		}
	}
	// A current config is unaffected and an unrelated error is not decorated.
	if err := explainLegacyConfigError(errors.New("disk full")); err == nil || strings.Contains(err.Error(), "clean install") {
		t.Fatalf("unrelated errors must not get the hint: %v", err)
	}
}
