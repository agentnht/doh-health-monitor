package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestWriteConfigWithBackupRejectsBackupSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(path, []byte(`{"dns_mode":"endpoint_ip"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("must stay unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path+".bak"); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	cfg := defaultConfig()
	if err := writeConfigWithBackup(path, cfg); err == nil {
		t.Fatal("backup symlink should be rejected")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "must stay unchanged" {
		t.Fatalf("backup symlink target was modified: %q", got)
	}
}

func TestDNSConfigFileLockIsInterprocessAndSymlinkSafe(t *testing.T) {
	dir := t.TempDir()
	release, err := acquireDNSConfigFileLock(dir)
	if err != nil {
		t.Fatalf("acquire config lock: %v", err)
	}
	lockPath := filepath.Join(dir, "config.json.lock")
	info, err := os.Stat(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("lock permissions=%#o, want 0600", info.Mode().Perm())
	}
	fd, err := syscall.Open(lockPath, syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		release()
		t.Fatal(err)
	}
	lockErr := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
	if lockErr == nil {
		_ = syscall.Flock(fd, syscall.LOCK_UN)
		_ = syscall.Close(fd)
		release()
		t.Fatal("second independent file descriptor acquired an already held lock")
	}
	if lockErr != syscall.EWOULDBLOCK && lockErr != syscall.EAGAIN {
		_ = syscall.Close(fd)
		release()
		t.Fatalf("second lock returned unexpected error: %v", lockErr)
	}
	release()
	if err := syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = syscall.Close(fd)
		t.Fatalf("lock remained held after release: %v", err)
	}
	_ = syscall.Flock(fd, syscall.LOCK_UN)
	_ = syscall.Close(fd)

	symlinkDir := t.TempDir()
	target := filepath.Join(symlinkDir, "target")
	if err := os.WriteFile(target, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(symlinkDir, "config.json.lock")); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := acquireDNSConfigFileLock(symlinkDir); err == nil {
		t.Fatal("symlink config lock path should be rejected")
	}
}
