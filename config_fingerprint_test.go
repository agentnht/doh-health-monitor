package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadConfigFingerprintDetectsContentChangeWithRestoredMtime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{\"health\":{\"timeout\":1}}"), 0600); err != nil {
		t.Fatal(err)
	}
	original := time.Unix(1_700_000_000, 0)
	if err := os.Chtimes(path, original, original); err != nil {
		t.Fatal(err)
	}
	before, err := readConfigFingerprint(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{\"health\":{\"timeout\":2}}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, original, original); err != nil {
		t.Fatal(err)
	}
	after, err := readConfigFingerprint(path)
	if err != nil {
		t.Fatal(err)
	}
	if before == after {
		t.Fatal("config fingerprint did not change when content changed with identical mtime")
	}
}
