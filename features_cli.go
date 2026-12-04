package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// lockManagedFeatureConfig follows the same lock order and symlink-safe file
// access rules as Web UI config writes and the daemon reload loop.
func lockManagedFeatureConfig(dataDir string) (string, string, Config, func(), error) {
	root, err := webUIDataRoot(dataDir)
	if err != nil {
		return "", "", Config{}, nil, err
	}
	dnsConfigWriteMu.Lock()
	releaseFileLock, err := acquireDNSConfigFileLock(root)
	if err != nil {
		dnsConfigWriteMu.Unlock()
		return "", "", Config{}, nil, err
	}
	unlock := func() {
		releaseFileLock()
		dnsConfigWriteMu.Unlock()
	}
	path, _, err := webUIDataFile(root, "config.json", webUIAdminMaxFile)
	if err != nil {
		unlock()
		return "", "", Config{}, nil, err
	}
	config, err := loadConfigNoCreate(path)
	if err != nil {
		unlock()
		return "", "", Config{}, nil, fmt.Errorf("config.json is invalid: %w", err)
	}
	return root, path, config, unlock, nil
}

func applyManagedFeatureFlag(config *Config, feature string, enabled bool) error {
	if config == nil {
		return errors.New("configuration is unavailable")
	}
	switch feature {
	case "smart-hosts":
		config.SmartHostsEnabled = enabled
	case "smartdns":
		config.SmartDNSEnabled = enabled
	default:
		return fmt.Errorf("unknown feature %q (use smart-hosts or smartdns)", feature)
	}
	return nil
}

func updateManagedFeature(dataDir, feature string, enabled bool) (bool, Config, error) {
	feature = strings.ToLower(strings.TrimSpace(feature))
	root, configPath, config, unlock, err := lockManagedFeatureConfig(dataDir)
	if err != nil {
		return false, Config{}, err
	}
	defer unlock()
	previous := config
	if err := applyManagedFeatureFlag(&config, feature, enabled); err != nil {
		return false, Config{}, err
	}
	if previous.SmartHostsEnabled == config.SmartHostsEnabled &&
		previous.SmartDNSEnabled == config.SmartDNSEnabled {
		return false, config, nil
	}
	// SmartDNS needs a required health check before a global resolver address
	// can be exposed for all DNS clients.
	if feature == "smartdns" && enabled {
		sources, err := readConfigSources(
			filepath.Join(root, "doh-servers.txt"),
			filepath.Join(root, "tst-domen.txt"),
			filepath.Join(root, localHostsSourceFile),
		)
		if err != nil {
			return false, Config{}, fmt.Errorf("cannot validate SmartDNS health checks: %w", err)
		}
		if err := requireRequiredCheckForSmartDNS(sources.Checks); err != nil {
			return false, Config{}, err
		}
	}
	config = normalizeConfigDefaults(config)
	if err := validateConfig(config); err != nil {
		return false, Config{}, fmt.Errorf("configuration validation failed: %w", err)
	}
	config, err = prepareConfigForRuntime(root, config)
	if err != nil {
		return false, Config{}, err
	}
	if err := writeConfigWithBackup(configPath, config); err != nil {
		return false, Config{}, fmt.Errorf("save config.json: %w", err)
	}
	return true, config, nil
}

func runFeaturesCLI(args []string) error {
	if len(args) < 2 || args[0] != "features" {
		return errors.New("usage: doh-health-monitor features status | smart-hosts enable|disable | smartdns enable|disable")
	}
	dataDir := strings.TrimSpace(os.Getenv("LUCX_PLUGIN_DATA"))
	if dataDir == "" {
		return errors.New("LUCX_PLUGIN_DATA is required")
	}
	if args[1] == "status" {
		if len(args) != 2 {
			return errors.New("usage: doh-health-monitor features status")
		}
		return printManagedFeatureStatus(dataDir)
	}
	if len(args) != 3 {
		return errors.New("usage: doh-health-monitor features smart-hosts|smartdns enable|disable")
	}
	action := strings.ToLower(strings.TrimSpace(args[2]))
	var enabled bool
	switch action {
	case "enable":
		enabled = true
	case "disable":
		enabled = false
	default:
		return errors.New("action must be enable or disable")
	}
	feature := strings.ToLower(strings.TrimSpace(args[1]))
	changed, config, err := updateManagedFeature(dataDir, feature, enabled)
	if err != nil {
		return err
	}
	label := "SmartDNS"
	if feature == "smart-hosts" {
		label = "Smart Hosts"
	}
	state := "отключён"
	if enabled {
		state = "включён"
	}
	if changed {
		fmt.Printf("[OK] %s %s: config.json сохранён; резервная копия — config.json.bak.\n", label, state)
	} else {
		fmt.Printf("[INFO] %s уже %s.\n", label, state)
	}
	fmt.Printf("[INFO] При работающем демоне настройка применится автоматически в течение примерно %s; перезапуск не требуется.\n",
		configReloadInterval(config).Round(time.Second))
	return nil
}

func printManagedFeatureStatus(dataDir string) error {
	_, _, config, unlock, err := lockManagedFeatureConfig(dataDir)
	if err != nil {
		return err
	}
	unlock()
	fmt.Printf("Конфигурация config.json:\n")
	fmt.Printf("  Smart Hosts: %s\n", managedFeatureState(config.SmartHostsEnabled))
	fmt.Printf("  SmartDNS:    %s\n", managedFeatureState(config.SmartDNSEnabled))
	statusURL, err := webUIStatusURLFromConfig()
	if err != nil {
		fmt.Printf("[WARN] Runtime status недоступен: %v\n", err)
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	status, err := fetchWebUIStatus(ctx, statusURL, dataDir)
	if err != nil {
		fmt.Printf("[WARN] Runtime status недоступен (демон остановлен или API не отвечает): %v\n", err)
		return nil
	}
	fmt.Printf("Фактическое состояние демона:\n")
	fmt.Printf("  Smart Hosts: %s; source domains=%d, IPv4 candidates=%d, cache=%d domains / %d IPv4, probes OK/FAIL=%d/%d, active=%d\n",
		managedFeatureState(status.SmartHosts.Enabled),
		status.SmartHosts.SourceDomains, status.SmartHosts.SourceIPv4Candidates,
		status.SmartHosts.CacheDomains, status.SmartHosts.CacheIPv4,
		status.SmartHosts.ProbeSuccesses, status.SmartHosts.ProbeFailures,
		status.SmartHosts.ActiveProbes)
	if !status.SmartHosts.LastSuccess.IsZero() {
		fmt.Printf("    Последнее успешное обновление источника: %s\n", status.SmartHosts.LastSuccess.Format(time.RFC3339))
	}
	if status.SmartHosts.LastError != "" {
		fmt.Printf("    Последняя ошибка Smart Hosts: %s\n", status.SmartHosts.LastError)
	}
	smartDNSState := "отключён"
	if status.SmartDNS.Enabled {
		smartDNSState = "включён"
	}
	activeState := "ожидает активный адрес"
	if status.SmartDNS.Active {
		activeState = "активен"
	}
	fmt.Printf("  SmartDNS: %s; resolver=%s", smartDNSState, activeState)
	if status.SmartDNS.Active {
		fmt.Printf("; IPv4=%s", status.SmartDNS.IPv4)
		if status.SmartDNS.IPv6 != "" {
			fmt.Printf("; IPv6=%s", status.SmartDNS.IPv6)
		}
	}
	fmt.Println()
	return nil
}

func managedFeatureState(enabled bool) string {
	if enabled {
		return "ВКЛЮЧЕНО"
	}
	return "ОТКЛЮЧЕНО"
}
