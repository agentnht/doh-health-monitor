package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenTrustedReadOnlyScript(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "check.sh")
	if err := os.WriteFile(path, []byte("exit 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := openTrustedReadOnlyScript(path)
	if err != nil {
		t.Fatalf("trusted script rejected: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(path, 0620); err != nil {
		t.Fatal(err)
	}
	if file, err := openTrustedReadOnlyScript(path); err == nil {
		_ = file.Close()
		t.Fatal("group-writable script was accepted")
	}

	link := filepath.Join(dir, "linked.sh")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if file, err := openTrustedReadOnlyScript(link); err == nil {
		_ = file.Close()
		t.Fatal("symlink script was accepted")
	}
}

func TestOpenTrustedReadOnlyScriptRejectsNonRegularFile(t *testing.T) {
	dir := t.TempDir()
	file, err := openTrustedReadOnlyScript(dir)
	if err == nil {
		_ = file.Close()
		t.Fatal("directory was accepted as a script")
	}
}
