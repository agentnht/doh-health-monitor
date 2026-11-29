package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestSaveDNSModeConfigOnlyPersistsMode1AndCreatesBackup(t *testing.T) {
	dir := newTestWebUIData(t)
	configPath := filepath.Join(dir, "config.json")
	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := saveDNSModeConfig(dir, "endpoint_ip", nil)
	if err != nil {
		t.Fatalf("save mode 1 config: %v", err)
	}
	if got.DNSMode != "endpoint_ip" || len(got.ResolverUpstreams) != 0 {
		t.Fatalf("saved config = mode %q, legacy resolver count %d", got.DNSMode, len(got.ResolverUpstreams))
	}
	backup, err := os.ReadFile(configPath + ".bak")
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if !bytes.Equal(backup, before) {
		t.Fatal("backup does not contain exact pre-change config")
	}
	info, err := os.Stat(configPath + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("backup permissions=%#o, want 0600", info.Mode().Perm())
	}
}

func TestSaveDNSModeConfigRejectsRemovedResolverModeWithoutChangingConfig(t *testing.T) {
	dir := newTestWebUIData(t)
	configPath := filepath.Join(dir, "config.json")
	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = saveDNSModeConfig(dir, "resolver", []ResolverUpstream{
		{ID: "legacy", Type: "udp", Address: "9.9.9.9"},
	})
	if err == nil {
		t.Fatal("removed resolver mode unexpectedly accepted")
	}
	after, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("rejected update changed config.json")
	}
	if _, err := os.Lstat(configPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("rejected update unexpectedly created backup: %v", err)
	}
}

func TestRunDNSConfigCLIOnlyOffersMode1(t *testing.T) {
	dir := newTestWebUIData(t)
	input := "yes\n"
	var output bytes.Buffer
	if err := runDNSConfigCLIWithIO(nil, dir, bufio.NewReader(strings.NewReader(input)), &output); err != nil {
		t.Fatalf("run DNS config CLI: %v", err)
	}
	cfg, err := loadConfigNoCreate(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DNSMode != "endpoint_ip" || len(cfg.ResolverUpstreams) != 0 {
		t.Fatalf("CLI persisted removed mode or legacy upstreams: mode=%s upstreams=%+v", cfg.DNSMode, cfg.ResolverUpstreams)
	}
	for _, want := range []string{
		"[OK] Режим DNS подтверждён: dns_mode=endpoint_ip",
		"НЕ выбирает и НЕ переключает активный DoH-сервер",
		"ActiveDoHSelector",
		"doh-servers.txt",
		"tst-domen.txt",
	} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("DNS CLI output is missing clarification %q: %s", want, output.String())
		}
	}
	if strings.Contains(output.String(), "2) resolver") || strings.Contains(output.String(), "resolver_upstreams JSON") {
		t.Fatalf("CLI still exposes removed mode 2: %s", output.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "config.json.bak")); err != nil {
		t.Fatalf("CLI did not create backup: %v", err)
	}
}

func TestRunDNSConfigCLIRejectsLegacyModeChoiceAndSupportsCancel(t *testing.T) {
	dir := newTestWebUIData(t)
	configPath := filepath.Join(dir, "config.json")
	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runDNSConfigCLIWithIO(nil, dir, bufio.NewReader(strings.NewReader("2\n")), &output); err != nil {
		t.Fatalf("legacy choice should be treated as a negative confirmation: %v", err)
	}
	after, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("legacy mode choice changed config.json")
	}
	if !strings.Contains(output.String(), "Изменения отменены") {
		t.Fatalf("legacy choice was not safely cancelled: %s", output.String())
	}
	if _, err := os.Lstat(configPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("legacy mode choice unexpectedly created a backup: %v", err)
	}
}

func TestSaveDNSModeConfigRejectsInvalidSourceFilesBeforeBackup(t *testing.T) {
	dir := newTestWebUIData(t)
	configPath := filepath.Join(dir, "config.json")
	before, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "doh-servers.txt"), []byte("not-an-id-url-row\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := saveDNSModeConfig(dir, "endpoint_ip", nil); err == nil {
		t.Fatal("invalid DoH source file unexpectedly passed runtime validation")
	}
	after, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("invalid source file caused config.json to change")
	}
	if _, err := os.Lstat(configPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("invalid runtime config unexpectedly created backup: %v", err)
	}
}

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
