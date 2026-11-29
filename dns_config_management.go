package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// dnsConfigWriteMu serializes config updates within one process; the stable
// config.json.lock file coordinates independent daemon, CLI and Web UI processes.
var dnsConfigWriteMu sync.Mutex

// acquireDNSConfigFileLock coordinates independent daemon and Web UI
// processes. The lock file is stable and is never renamed with config.json.
func acquireDNSConfigFileLock(dataDir string) (func(), error) {
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return nil, errors.New("plugin data directory is not configured")
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve plugin data directory: %w", err)
	}
	root, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("resolve plugin data directory: %w", err)
	}
	info, err := os.Lstat(root)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, errors.New("plugin data directory must be an existing real directory")
	}
	lockPath := filepath.Join(root, "config.json.lock")
	fd, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, fmt.Errorf("open config lock file: %w", err)
	}
	file := os.NewFile(uintptr(fd), lockPath)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("open config lock file failed")
	}
	fileInfo, err := file.Stat()
	if err != nil || !fileInfo.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("config lock path must be a regular non-symlink file")
	}
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("secure config lock file: %w", err)
	}
	if err := syscall.Flock(fd, syscall.LOCK_EX); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("lock config file: %w", err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = syscall.Flock(fd, syscall.LOCK_UN)
			_ = file.Close()
		})
	}, nil
}

// writeConfigWithBackup is shared by Web UI for config.json writes.
func writeConfigWithBackup(path string, cfg Config) error {
	original, err := readRegularPluginFileNoFollow(path, 2<<20)
	if err != nil {
		return fmt.Errorf("read current config.json for backup: %w", err)
	}
	backupPath := path + ".bak"
	if backupInfo, err := os.Lstat(backupPath); err == nil && backupInfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to replace a symlink at config.json.bak")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect config backup: %w", err)
	}
	if err := writeAtomicFile(backupPath, original, 0600); err != nil {
		return fmt.Errorf("create config.json.bak: %w", err)
	}
	if err := writeConfigAtomic(path, cfg); err != nil {
		return fmt.Errorf("atomic config.json replacement failed (backup retained): %w", err)
	}
	return nil
}

// prepareConfigForRuntime applies the same source-file generation and snapshot
// construction as the daemon before a management write is allowed.
func prepareConfigForRuntime(dataDir string, cfg Config) (Config, error) {
	dohPath, _, err := webUIDataFile(dataDir, "doh-servers.txt", webUIAdminMaxFile)
	if err != nil {
		return Config{}, fmt.Errorf("read DoH source for runtime validation: %w", err)
	}
	checksPath, _, err := webUIDataFile(dataDir, "tst-domen.txt", webUIAdminMaxFile)
	if err != nil {
		return Config{}, fmt.Errorf("read health-check source for runtime validation: %w", err)
	}
	sources, err := readConfigSources(dohPath, checksPath)
	if err != nil {
		return Config{}, fmt.Errorf("configuration sources are invalid: %w", err)
	}
	cfg, err = applyConfigSources(cfg, sources)
	if err != nil {
		return Config{}, fmt.Errorf("generated config validation failed: %w", err)
	}
	if _, err := buildSnapshot(cfg, sources.DoHURLs); err != nil {
		return Config{}, fmt.Errorf("runtime snapshot validation failed: %w", err)
	}
	return cfg, nil
}

func validateChangedListenerBinds(requested, current Config) error {
	if requested.DNSListenTCP == requested.HTTPListen {
		return errors.New("dns_listen_tcp and http_listen cannot use the same address and port")
	}
	type listener struct {
		name, network, address string
	}
	requestedListeners := []listener{
		{name: "DNS UDP", network: "udp", address: requested.DNSListenUDP},
		{name: "DNS TCP", network: "tcp", address: requested.DNSListenTCP},
		{name: "HTTP", network: "tcp", address: requested.HTTPListen},
	}
	currentAddresses := map[string]map[string]bool{
		"udp": {current.DNSListenUDP: true},
		"tcp": {current.DNSListenTCP: true, current.HTTPListen: true},
	}
	for _, item := range requestedListeners {
		previous := ""
		switch item.name {
		case "DNS UDP":
			previous = current.DNSListenUDP
		case "DNS TCP":
			previous = current.DNSListenTCP
		case "HTTP":
			previous = current.HTTPListen
		}
		if item.address == previous || currentAddresses[item.network][item.address] {
			continue // unchanged or currently occupied by a listener moving in this update
		}
		if item.network == "udp" {
			address, err := net.ResolveUDPAddr("udp", item.address)
			if err != nil {
				return fmt.Errorf("%s listener address %q is invalid: %w", item.name, item.address, err)
			}
			conn, err := net.ListenUDP("udp", address)
			if err != nil {
				return fmt.Errorf("%s listener address %q cannot be bound: %w", item.name, item.address, err)
			}
			_ = conn.Close()
		} else {
			listener, err := net.Listen("tcp", item.address)
			if err != nil {
				return fmt.Errorf("%s listener address %q cannot be bound: %w", item.name, item.address, err)
			}
			_ = listener.Close()
		}
	}
	return nil
}

