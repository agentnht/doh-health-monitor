package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyManagedFeatureFlag(t *testing.T) {
	t.Run("Smart Hosts", func(t *testing.T) {
		config := Config{}
		if err := applyManagedFeatureFlag(&config, "smart-hosts", true); err != nil {
			t.Fatal(err)
		}
		if !config.SmartHostsEnabled || config.SmartDNSEnabled {
			t.Fatalf("unexpected flags: %+v", config)
		}
		if err := applyManagedFeatureFlag(&config, "smart-hosts", false); err != nil {
			t.Fatal(err)
		}
		if config.SmartHostsEnabled {
			t.Fatal("Smart Hosts remained enabled after disable")
		}
	})

	t.Run("SmartDNS", func(t *testing.T) {
		config := Config{}
		if err := applyManagedFeatureFlag(&config, "smartdns", true); err != nil {
			t.Fatal(err)
		}
		if !config.SmartDNSEnabled || config.SmartHostsEnabled {
			t.Fatalf("unexpected flags: %+v", config)
		}
		if err := applyManagedFeatureFlag(&config, "smartdns", false); err != nil {
			t.Fatal(err)
		}
		if config.SmartDNSEnabled {
			t.Fatal("SmartDNS remained enabled after disable")
		}
	})

	t.Run("unknown feature", func(t *testing.T) {
		if err := applyManagedFeatureFlag(&Config{}, "unknown", true); err == nil {
			t.Fatal("unknown feature was accepted")
		}
	})
}

func newManagedFeatureTestDataDir(t *testing.T) string {
	t.Helper()
	dataDir := t.TempDir()
	if err := initializeConfigSourceFiles(dataDir); err != nil {
		t.Fatalf("initialize sources: %v", err)
	}
	if err := writeConfigAtomic(filepath.Join(dataDir, "config.json"), defaultConfig()); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return dataDir
}

func TestUpdateManagedFeatureWritesBackupAndCanDisable(t *testing.T) {
	dataDir := newManagedFeatureTestDataDir(t)
	changed, config, err := updateManagedFeature(dataDir, "smart-hosts", true)
	if err != nil {
		t.Fatalf("enable Smart Hosts: %v", err)
	}
	if !changed || !config.SmartHostsEnabled {
		t.Fatalf("enable result changed=%t enabled=%t", changed, config.SmartHostsEnabled)
	}

	info, err := os.Stat(filepath.Join(dataDir, "config.json.bak"))
	if err != nil {
		t.Fatalf("stat config backup: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("backup permissions=%#o, want 0600", info.Mode().Perm())
	}

	changed, config, err = updateManagedFeature(dataDir, "smart-hosts", false)
	if err != nil {
		t.Fatalf("disable Smart Hosts: %v", err)
	}
	if !changed || config.SmartHostsEnabled {
		t.Fatalf("disable result changed=%t enabled=%t", changed, config.SmartHostsEnabled)
	}
}

func TestUpdateManagedFeatureRejectsSmartDNSWithoutRequiredChecks(t *testing.T) {
	dataDir := newManagedFeatureTestDataDir(t)
	checksPath := filepath.Join(dataDir, "tst-domen.txt")
	raw, err := os.ReadFile(checksPath)
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "#") || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, ";")
		if len(fields) < 3 {
			t.Fatalf("unexpected embedded check row: %q", line)
		}
		fields[2] = "0"
		lines[i] = strings.Join(fields, ";")
	}
	if err := writeAtomicFile(checksPath, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}

	if changed, _, err := updateManagedFeature(dataDir, "smartdns", true); err == nil {
		t.Fatalf("SmartDNS enable accepted without required checks (changed=%t)", changed)
	}

	_, _, config, unlock, err := lockManagedFeatureConfig(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	if config.SmartDNSEnabled {
		t.Fatal("SmartDNS flag was saved despite failed validation")
	}
}
