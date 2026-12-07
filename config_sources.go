package main

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

//go:embed defaults/doh-servers.txt defaults/tst-domen.txt defaults/local-hosts.txt
var embeddedConfigSources embed.FS

const (
	configSourcePollInterval = 30 * time.Second
	localHostsSourceFile     = "local-hosts.txt"
	localHostsSourceHeader   = "# hostname;ipv4[,ipv4...];ipv6[,ipv6...]"
	maxLocalHostEntries      = 1000
	maxLocalHostIPsPerFamily = 16
)

// legacySystemDNSProviderID was a reserved row in doh-servers.txt before the
// system resolver was removed as a candidate.
const legacySystemDNSProviderID = "system-dns"

type DoHProvider struct {
	ID  string
	URL string
}

type ConfigSourceChecksums struct {
	DoH      string
	Checks   string
	Hosts    string
	Combined string
}

type ConfigSources struct {
	Providers  []DoHProvider
	Checks     []Check
	LocalHosts map[string]LocalHost
	DoHURLs    map[string]string
	Checksums  ConfigSourceChecksums
}

func initializeConfigSourceFiles(dataDir string) error {
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return fmt.Errorf("create plugin data directory: %w", err)
	}
	files := []string{"defaults/doh-servers.txt", "defaults/tst-domen.txt"}
	for _, embeddedPath := range files {
		name := filepath.Base(embeddedPath)
		path := filepath.Join(dataDir, name)
		if _, err := os.Stat(path); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat %s: %w", name, err)
		}
		data, err := fs.ReadFile(embeddedConfigSources, embeddedPath)
		if err != nil {
			return fmt.Errorf("read embedded %s: %w", name, err)
		}
		if err := writeAtomicFile(path, data, 0600); err != nil {
			return fmt.Errorf("create %s from embedded defaults: %w", name, err)
		}
		logLine("INFO", "CONFIG_SOURCE_CREATED file=%s source=embedded_default", name)
	}

	if err := initializeLocalHostsSourceFile(dataDir); err != nil {
		return fmt.Errorf("initialize %s: %w", localHostsSourceFile, err)
	}
	return nil
}

func readConfigSources(dohPath, checksPath string, localHostsPaths ...string) (ConfigSources, error) {
	dohData, err := readRegularPluginFileNoFollow(dohPath, 2<<20)
	if err != nil {
		return ConfigSources{}, fmt.Errorf("read doh-servers.txt: %w", err)
	}
	checksData, err := readRegularPluginFileNoFollow(checksPath, 2<<20)
	if err != nil {
		return ConfigSources{}, fmt.Errorf("read tst-domen.txt: %w", err)
	}
	localHostsPath := filepath.Join(filepath.Dir(dohPath), localHostsSourceFile)
	if len(localHostsPaths) > 0 && strings.TrimSpace(localHostsPaths[0]) != "" {
		localHostsPath = localHostsPaths[0]
	}
	hostsData, err := readRegularPluginFileNoFollow(localHostsPath, 2<<20)
	if err != nil {
		return ConfigSources{}, fmt.Errorf("read %s: %w", localHostsSourceFile, err)
	}
	checksums := configSourceChecksums(dohData, checksData, hostsData)
	providers, err := parseDoHProviders(dohData)
	if err != nil {
		return ConfigSources{Checksums: checksums}, fmt.Errorf("doh-servers.txt: %w", err)
	}
	checks, err := parseHealthChecks(checksData)
	if err != nil {
		return ConfigSources{Checksums: checksums}, fmt.Errorf("tst-domen.txt: %w", err)
	}
	localHosts, err := parseLocalHostsFile(hostsData)
	if err != nil {
		return ConfigSources{Checksums: checksums}, fmt.Errorf("%s: %w", localHostsSourceFile, err)
	}
	urls := make(map[string]string, len(providers))
	for _, provider := range providers {
		urls[provider.ID] = provider.URL
	}
	return ConfigSources{Providers: providers, Checks: checks, LocalHosts: localHosts, DoHURLs: urls, Checksums: checksums}, nil
}
func configSourceChecksums(dohData, checksData []byte, localHostsData ...[]byte) ConfigSourceChecksums {
	if len(localHostsData) == 0 {
		localHostsData = [][]byte{[]byte(localHostsSourceHeader + "\n")}
	}
	dohHash := sha256.Sum256(dohData)
	checksHash := sha256.Sum256(checksData)
	hostsHash := sha256.Sum256(localHostsData[0])
	dohHex := hex.EncodeToString(dohHash[:])
	checksHex := hex.EncodeToString(checksHash[:])
	hostsHex := hex.EncodeToString(hostsHash[:])
	combinedHash := sha256.Sum256([]byte(dohHex + "\n" + checksHex + "\n" + hostsHex))
	return ConfigSourceChecksums{DoH: dohHex, Checks: checksHex, Hosts: hostsHex, Combined: hex.EncodeToString(combinedHash[:])}
}

func initializeLocalHostsSourceFile(dataDir string) error {
	path := filepath.Join(dataDir, localHostsSourceFile)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > webUIAdminMaxFile {
			return errors.New("existing local-hosts.txt must be a regular non-symlink file within the size limit")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	data, err := fs.ReadFile(embeddedConfigSources, "defaults/local-hosts.txt")
	if err != nil {
		return fmt.Errorf("read embedded local-hosts.txt: %w", err)
	}
	if _, err := parseLocalHostsFile(data); err != nil {
		return fmt.Errorf("validate embedded local-hosts.txt: %w", err)
	}
	if err := writeAtomicFile(path, data, 0600); err != nil {
		return fmt.Errorf("create local-hosts.txt: %w", err)
	}
	logLine("INFO", "CONFIG_SOURCE_CREATED file=local-hosts.txt source=embedded_default")
	return nil
}

func parseLocalHostsFile(data []byte) (map[string]LocalHost, error) {
	if len(data) > webUIAdminMaxFile {
		return nil, errors.New("file exceeds the size limit")
	}
	result := make(map[string]LocalHost)
	for lineNumber, raw := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ";")
		if len(fields) != 3 {
			return nil, fmt.Errorf("line %d: expected hostname;ipv4[,ipv4...];ipv6[,ipv6...]", lineNumber+1)
		}
		host, entry, err := normalizeLocalHostEntry(fields[0], LocalHost{
			IPv4: splitLocalHostIPs(fields[1]),
			IPv6: splitLocalHostIPs(fields[2]),
		})
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNumber+1, err)
		}
		if _, exists := result[host]; exists {
			return nil, fmt.Errorf("line %d: duplicate hostname %q", lineNumber+1, host)
		}
		result[host] = entry
		if len(result) > maxLocalHostEntries {
			return nil, fmt.Errorf("more than %d host entries", maxLocalHostEntries)
		}
	}
	return result, nil
}

func splitLocalHostIPs(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	items := strings.Split(raw, ",")
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, strings.TrimSpace(item))
	}
	return out
}

func normalizeLocalHostEntry(rawHost string, entry LocalHost) (string, LocalHost, error) {
	host := normalizeDomain(rawHost)
	if !validLocalHostHostname(host) {
		return "", LocalHost{}, fmt.Errorf("invalid hostname %q", rawHost)
	}
	if len(entry.IPv4) > maxLocalHostIPsPerFamily || len(entry.IPv6) > maxLocalHostIPsPerFamily {
		return "", LocalHost{}, fmt.Errorf("at most %d IPv4 and %d IPv6 addresses are allowed per hostname", maxLocalHostIPsPerFamily, maxLocalHostIPsPerFamily)
	}
	normalized := LocalHost{}
	seen4, seen6 := map[string]bool{}, map[string]bool{}
	for _, raw := range entry.IPv4 {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil || ip.To4() == nil {
			return "", LocalHost{}, fmt.Errorf("invalid IPv4 address %q", raw)
		}
		value := ip.To4().String()
		if seen4[value] {
			return "", LocalHost{}, fmt.Errorf("duplicate IPv4 address %q", value)
		}
		seen4[value] = true
		normalized.IPv4 = append(normalized.IPv4, value)
	}
	for _, raw := range entry.IPv6 {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil || ip.To4() != nil || ip.To16() == nil {
			return "", LocalHost{}, fmt.Errorf("invalid IPv6 address %q", raw)
		}
		value := ip.String()
		if seen6[value] {
			return "", LocalHost{}, fmt.Errorf("duplicate IPv6 address %q", value)
		}
		seen6[value] = true
		normalized.IPv6 = append(normalized.IPv6, value)
	}
	return host, normalized, nil
}

func parseDoHProviders(data []byte) ([]DoHProvider, error) {
	if len(data) == 0 {
		return nil, errors.New("file is empty; keep the header comment even when no DoH providers are configured")
	}
	seen := make(map[string]bool)
	var providers []DoHProvider
	for lineNumber, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, ";", 2)
		if len(fields) != 2 {
			return nil, fmt.Errorf("line %d: expected id;https://host/dns-query", lineNumber+1)
		}
		id := strings.TrimSpace(fields[0])
		endpoint := strings.TrimSpace(fields[1])
		if !validProviderID(id) {
			return nil, fmt.Errorf("line %d: invalid provider ID %q", lineNumber+1, id)
		}
		id = strings.ToLower(id)
		if id == legacySystemDNSProviderID {
			return nil, fmt.Errorf("line %d: %q is no longer supported because system DNS is not an ActiveDoH candidate; delete this row (%s)", lineNumber+1, id, cleanInstallHint)
		}
		if seen[id] {
			return nil, fmt.Errorf("line %d: duplicate provider ID %q", lineNumber+1, id)
		}
		parsed, err := url.Parse(endpoint)
		if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || parsed.Path == "" {
			return nil, fmt.Errorf("line %d: endpoint must be an HTTPS URL with a path and without userinfo or fragment", lineNumber+1)
		}
		if parsed.Port() != "" {
			if _, err := strconv.Atoi(parsed.Port()); err != nil {
				return nil, fmt.Errorf("line %d: invalid endpoint port", lineNumber+1)
			}
		}
		seen[id] = true
		providers = append(providers, DoHProvider{ID: id, URL: endpoint})
	}
	return providers, nil
}

func validProviderID(id string) bool {
	if id == "" || len(id) > 64 || id[0] == '-' || id[0] == '_' || id[0] == '.' {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '-' && r != '_' && r != '.' {
			return false
		}
	}
	return true
}

func parseHealthChecks(data []byte) ([]Check, error) {
	var checks []Check
	seen := make(map[string]bool)
	for lineNumber, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.SplitN(line, ";", 6)
		if len(fields) != 6 {
			return nil, fmt.Errorf("line %d: expected domain;qtypes;required;http_url;expected_status;verify_oidc", lineNumber+1)
		}
		domain := normalizeDomain(fields[0])
		if !validDNSHostname(domain) {
			return nil, fmt.Errorf("line %d: invalid domain %q", lineNumber+1, fields[0])
		}
		if seen[domain] {
			return nil, fmt.Errorf("line %d: duplicate domain %q", lineNumber+1, domain)
		}
		qtypes, err := parseHealthQTypes(fields[1])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNumber+1, err)
		}
		required, err := parseBinaryFlag(fields[2])
		if err != nil {
			return nil, fmt.Errorf("line %d: required: %w", lineNumber+1, err)
		}
		httpURL := strings.TrimSpace(fields[3])
		var parsedURL *url.URL
		expected, err := parseExpectedHTTPStatuses(fields[4])
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNumber+1, err)
		}
		verifyOIDC, err := parseBinaryFlag(fields[5])
		if err != nil {
			return nil, fmt.Errorf("line %d: verify_oidc: %w", lineNumber+1, err)
		}
		if httpURL == "" {
			if len(expected) != 0 || verifyOIDC {
				return nil, fmt.Errorf("line %d: expected_status and verify_oidc require http_url", lineNumber+1)
			}
		} else {
			var parseErr error
			parsedURL, parseErr = url.Parse(httpURL)
			if parseErr != nil || parsedURL.Scheme != "https" || !strings.EqualFold(parsedURL.Hostname(), domain) || parsedURL.User != nil || parsedURL.Fragment != "" {
				return nil, fmt.Errorf("line %d: http_url must be HTTPS on the same hostname as domain", lineNumber+1)
			}
		}
		if verifyOIDC && (parsedURL == nil || parsedURL.RawQuery != "" || parsedURL.Fragment != "" || !strings.HasSuffix(parsedURL.Path, "/.well-known/openid-configuration")) {
			return nil, fmt.Errorf("line %d: verify_oidc requires an exact OIDC discovery URL without query, fragment or trailing slash", lineNumber+1)
		}
		seen[domain] = true
		checks = append(checks, Check{
			Domain: domain, QTypes: qtypes, Required: required, HTTPURL: httpURL,
			ExpectedStatus: expected, VerifyOIDC: verifyOIDC,
		})
	}
	if len(checks) == 0 {
		return nil, errors.New("no health checks configured")
	}
	return checks, nil
}

func parseBinaryFlag(raw string) (bool, error) {
	switch strings.TrimSpace(raw) {
	case "0":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, fmt.Errorf("expected 0 or 1, got %q", strings.TrimSpace(raw))
	}
}

func parseHealthQTypes(raw string) ([]uint16, error) {
	var out []uint16
	seen := make(map[uint16]bool)
	for _, item := range strings.Split(strings.TrimSpace(raw), ",") {
		name := strings.ToUpper(strings.TrimSpace(item))
		if name == "" {
			return nil, errors.New("qtypes must contain one or more comma-separated DNS types")
		}
		var value uint64
		switch name {
		case "A":
			value = 1
		case "NS":
			value = 2
		case "CNAME":
			value = 5
		case "SOA":
			value = 6
		case "PTR":
			value = 12
		case "MX":
			value = 15
		case "TXT":
			value = 16
		case "AAAA":
			value = 28
		case "SRV":
			value = 33
		case "SVCB":
			value = 64
		case "HTTPS":
			value = 65
		case "CAA":
			value = 257
		default:
			parsed, err := strconv.ParseUint(name, 10, 16)
			if err != nil || parsed == 0 {
				return nil, fmt.Errorf("unsupported DNS qtype %q", item)
			}
			value = parsed
		}
		qt := uint16(value)
		if seen[qt] {
			return nil, fmt.Errorf("duplicate DNS qtype %s", name)
		}
		seen[qt] = true
		out = append(out, qt)
	}
	return out, nil
}

func parseExpectedHTTPStatuses(raw string) ([]int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []int
	seen := make(map[int]bool)
	for _, item := range strings.Split(raw, ",") {
		status, err := strconv.Atoi(strings.TrimSpace(item))
		if err != nil || status < 100 || status > 599 {
			return nil, fmt.Errorf("invalid expected HTTP status %q", item)
		}
		if seen[status] {
			return nil, fmt.Errorf("duplicate expected HTTP status %d", status)
		}
		seen[status] = true
		out = append(out, status)
	}
	return out, nil
}

func applyConfigSources(base Config, sources ConfigSources) (Config, error) {
	if len(base.Groups) == 0 {
		return Config{}, errors.New("config.json has no Google group")
	}
	groupIndex := -1
	for i := range base.Groups {
		if base.Groups[i].ID == "google" {
			groupIndex = i
			break
		}
	}
	if groupIndex < 0 {
		return Config{}, errors.New("config.json has no Google group")
	}

	existing := make(map[string]Upstream, len(base.Upstreams))
	for _, upstream := range base.Upstreams {
		existing[upstream.ID] = upstream
	}
	upstreams := make([]Upstream, 0, len(sources.Providers))
	ordered := make([]string, 0, len(sources.Providers))
	for _, provider := range sources.Providers {
		upstream, ok := existing[provider.ID]
		if !ok {
			upstream = Upstream{ID: provider.ID, Name: provider.ID}
		}
		upstream.ID = provider.ID
		upstream.Type = ""
		upstream.URL = ""
		if strings.TrimSpace(upstream.Name) == "" {
			upstream.Name = provider.ID
		}
		upstreams = append(upstreams, upstream)
		ordered = append(ordered, provider.ID)
	}
	if len(ordered) == 0 {
		return Config{}, errors.New("at least one DoH upstream must be enabled")
	}

	base.Upstreams = upstreams
	if sources.LocalHosts != nil {
		base.LocalHosts = make(map[string]LocalHost, len(sources.LocalHosts))
		for host, entry := range sources.LocalHosts {
			base.LocalHosts[host] = LocalHost{IPv4: append([]string(nil), entry.IPv4...), IPv6: append([]string(nil), entry.IPv6...)}
		}
	}
	group := base.Groups[groupIndex]
	group.Upstreams = ordered
	group.Checks = append([]Check(nil), sources.Checks...)
	if base.SmartDNSEnabled {
		if err := requireRequiredCheckForSmartDNS(group.Checks); err != nil {
			return Config{}, err
		}
	}
	base.Groups = []Group{group}
	if err := validateConfig(base); err != nil {
		return Config{}, fmt.Errorf("generated config validation failed: %w", err)
	}
	return base, nil
}

func writeConfigAtomic(path string, cfg Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("encode generated config: %w", err)
	}
	return writeAtomicFile(path, append(data, '\n'), 0600)
}

func writeAtomicFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".config-source-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// requireRequiredCheckForSmartDNS: SmartDNS answers every routed domain with one
// address. Only required checks prove that the address serves anything, so with
// none configured an address verified for a single optional domain could be
// handed out for all of them.
func requireRequiredCheckForSmartDNS(checks []Check) error {
	for _, check := range checks {
		if check.Required {
			return nil
		}
	}
	return errors.New("smartdns_enabled requires at least one required=1 row in tst-domen.txt: the global address is only verified against required checks")
}
