#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
CHECKER="$SCRIPT_DIR/check-dns-integration.sh"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
CONFIG="$TMP_DIR/xray-config.json"
PLUGIN_CONFIG="$TMP_DIR/plugin-config.json"
printf '{"initialized":true,"dns_listen_udp":"127.0.0.1:5533","dns_listen_tcp":"127.0.0.1:5533"}\n' >"$PLUGIN_CONFIG"
OUTPUT="$TMP_DIR/check-output.txt"

write_approved_config() {
  cat >"$CONFIG" <<'JSON'
{
  "outbounds": [
    {
      "tag": "direct",
      "protocol": "freedom",
      "settings": {
        "finalRules": [
          {"action": "block", "ip": ["geoip:private"]},
          {"action": "allow"}
        ]
      }
    },
    {"tag": "blocked", "protocol": "blackhole", "settings": {}},
    {
      "tag": "dns-out",
      "protocol": "dns",
      "settings": {
        "rewriteNetwork": "udp",
        "rewriteAddress": "127.0.0.1",
        "rewritePort": 5533,
        "rules": [
          {"action": "direct", "domain": ["geosite:habr"]},
          {"action": "hijack"}
        ]
      }
    }
  ],
  "routing": {
    "rules": [
      {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
      {
        "type": "field",
        "enabled": true,
        "port": "53",
        "network": "tcp,udp",
        "outboundTag": "dns-out",
        "ruleTag": "doh-health-monitor-dns-port53"
      },
      {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"}
    ],
    "domainStrategy": "AsIs"
  },
  "dns": {"servers": ["https://9.9.9.9/dns-query"]}
}
JSON
}

expect_pass() {
  local label="$1"
  if DOH_SKIP_PLUGIN_HEALTH_CHECK=1 DOH_PLUGIN_CONFIG="$PLUGIN_CONFIG" XRAY_CONFIG="$CONFIG" bash "$CHECKER" >"$OUTPUT" 2>&1; then
    printf '[PASS] %s\n' "$label"
  else
    cat "$OUTPUT" >&2
    printf '[FAIL] %s (checker unexpectedly rejected config)\n' "$label" >&2
    exit 1
  fi
}

expect_warning() {
  local label="$1"
  if DOH_SKIP_PLUGIN_HEALTH_CHECK=1 DOH_PLUGIN_CONFIG="$PLUGIN_CONFIG" XRAY_CONFIG="$CONFIG" bash "$CHECKER" >"$OUTPUT" 2>&1; then
    grep -q '\[WARN\] Xray:' "$OUTPUT" || { cat "$OUTPUT" >&2; printf '[FAIL] %s (expected Xray advisory warning)\n' "$label" >&2; exit 1; }
    printf '[PASS] %s\n' "$label"
  else
    cat "$OUTPUT" >&2
    printf '[FAIL] %s (Xray policy incorrectly blocked checker)\n' "$label" >&2
    exit 1
  fi
}

# Stub the status API request so subsystem reporting is deterministic in CI.
mkdir -p "$TMP_DIR/mock-bin"
cat >"$TMP_DIR/mock-bin/curl" <<'MOCK'
#!/usr/bin/env bash
set -e
out=""
while (($#)); do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    --config) [[ "$2" == "-" ]]; shift 2 ;;
    *) shift ;;
  esac
done
config="$(cat)"
[[ "$config" == "header = \"Authorization: Bearer ${MOCK_STATUS_TOKEN:-}\"" ]]
[[ -n "$out" && -n "${MOCK_STATUS_JSON:-}" ]]
: > "${MOCK_CURL_CALLED:?}"
cp "$MOCK_STATUS_JSON" "$out"
MOCK
chmod +x "$TMP_DIR/mock-bin/curl"
export PATH="$TMP_DIR/mock-bin:$PATH"
export DOH_STATUS_URL="http://127.0.0.1:18765/status"
export MOCK_STATUS_TOKEN="$(printf '%064d' 0)"
export MOCK_CURL_CALLED="$TMP_DIR/mock-curl-called"
export LUCX_PLUGIN_DATA="$TMP_DIR/status-data"
mkdir -p "$LUCX_PLUGIN_DATA"
printf '%s\n' "$MOCK_STATUS_TOKEN" > "$LUCX_PLUGIN_DATA/status-api.token"
chmod 0600 "$LUCX_PLUGIN_DATA/status-api.token"
cat >"$TMP_DIR/status-current.json" <<'JSON'
{"dns_mode":"endpoint_ip","smartdns":{"enabled":true,"ipv6_enabled":true,"active":true,"endpoint_health":"healthy","ipv4":"192.0.2.20","ipv6":"2001:db8::20","last_known_good":false},"src_updater":{"state":"healthy","generation":"src-generation-test","domain_count":120,"source_count":4,"source_errors":0},"smartdns_prewarmer":{"state":"partial","domain_count":120,"candidate_domains":115,"sentinel_domains":5,"candidate_ips":145},"quad_doh":{"enabled":true,"hostname":"dns.quad9.net","available":true,"requests":10,"successes":9,"failures":1},"smart_hosts":{"enabled":true,"source_domains":120,"source_ipv4_candidates":145,"cache_domains":3,"cache_ipv4":4,"probe_successes":8,"probe_failures":2,"active_operations":1,"active_probes":2,"last_error":""}}
JSON
export MOCK_STATUS_JSON="$TMP_DIR/status-current.json"

# A caller-controlled external status URL must never receive the bearer token.
write_approved_config
rm -f "$MOCK_CURL_CALLED"
export DOH_STATUS_URL="http://status.attacker.example:18765/status"
expect_pass "non-loopback status URL is never called with the bearer token"
if [[ -e "$MOCK_CURL_CALLED" ]]; then
  printf '[FAIL] bearer token was sent to a non-loopback status URL\n' >&2
  exit 1
fi
export DOH_STATUS_URL="http://127.0.0.1:18765/status"

write_approved_config
expect_pass "approved Geosite config passes with the current subsystem status contract"
grep -Fq "SmartDNS/ActiveDoH: endpoint проверен; клиентский IPv4 endpoint=192.0.2.20" "$OUTPUT"
grep -Fq "SRC updater: healthy; доменов=120; ошибок источников=0" "$OUTPUT"
grep -Fq "SmartDNS Prewarmer: partial; доменов=120; sentinel=5" "$OUTPUT"
grep -Fq "Quad DoH: доступен (dns.quad9.net); запросы/успехи/ошибки=10/9/1" "$OUTPUT"
grep -Fq "Smart Hosts: включён; source=120 доменов/145 IPv4-кандидатов; verified cache=3 доменов/4 IPv4" "$OUTPUT"
grep -Fq "Smart Hosts probes: success=8 failure=2 active_operations=1 active_probes=2" "$OUTPUT"
grep -Fq "DNS outbound dns-out использует UDP rewrite на 127.0.0.1:5533" "$OUTPUT"
if grep -Eiq 'режим 1|DNS mode|dns_mode|active DoH server' "$OUTPUT"; then
  printf '[FAIL] checker still reports the obsolete DNS mode model\n' >&2
  exit 1
fi

# An uninitialized install has no DNS port and must remain a non-error state.
printf '{"initialized":false}\n' >"$TMP_DIR/plugin-uninitialized.json"
if DOH_PLUGIN_CONFIG="$TMP_DIR/plugin-uninitialized.json" XRAY_CONFIG="$TMP_DIR/no-such-xray.json" bash "$CHECKER" >"$OUTPUT" 2>&1; then
  grep -Fq "Плагин ещё не инициализирован" "$OUTPUT"
  grep -Fq "Xray: config недоступен" "$OUTPUT"
  printf '[PASS] uninitialized plugin skips runtime checks and Xray remains advisory\n'
else
  cat "$OUTPUT" >&2
  printf '[FAIL] uninitialized plugin was incorrectly treated as failed\n' >&2
  exit 1
fi

write_approved_config
jq '(.outbounds[] | select(.tag == "dns-out") | .settings.rewritePort) = 5355' "$CONFIG" >"$TMP_DIR/mutated.json"
mv "$TMP_DIR/mutated.json" "$CONFIG"
expect_warning "Xray rewritePort mismatch is advisory and does not block plugin checks"

cat >"$TMP_DIR/status-legacy-only.json" <<'JSON'
{"dns_mode":"resolver"}
JSON
export MOCK_STATUS_JSON="$TMP_DIR/status-legacy-only.json"
expect_pass "legacy dns_mode is ignored rather than interpreted as a supported mode"
if grep -Eiq 'режим 1|DNS mode|dns_mode|resolver mode' "$OUTPUT"; then
  printf '[FAIL] legacy dns_mode leaked into checker output\n' >&2
  exit 1
fi

cat >"$TMP_DIR/status-smart-hosts-off.json" <<'JSON'
{"smartdns":{"active":true,"endpoint_health":"healthy","ipv4":"1.1.1.1"},"src_updater":{"state":"healthy","domain_count":10},"smartdns_prewarmer":{"state":"disabled"},"quad_doh":{"available":false,"hostname":"dns.quad9.net"},"smart_hosts":{"enabled":false}}
JSON
export MOCK_STATUS_JSON="$TMP_DIR/status-smart-hosts-off.json"
expect_pass "mandatory SmartDNS, independent SRC, Quad DoH and disabled optional Smart Hosts are reported"
grep -Fq "SmartDNS/ActiveDoH: endpoint проверен; клиентский IPv4 endpoint=1.1.1.1" "$OUTPUT"
grep -Fq "SmartDNS Prewarmer: выключен вместе со Smart Hosts" "$OUTPUT"
grep -Fq "Quad DoH: последний запрос неуспешен или ещё не выполнялся (dns.quad9.net)" "$OUTPUT"
grep -Fq "Smart Hosts: выключен" "$OUTPUT"

cat >"$TMP_DIR/status-smartdns-degraded.json" <<'JSON'
{"smartdns":{"active":true,"endpoint_health":"degraded","ipv4":"192.0.2.30","last_known_good":true},"src_updater":{"state":"healthy"},"smartdns_prewarmer":{"state":"ready"},"quad_doh":{"available":true},"smart_hosts":{"enabled":true}}
JSON
export MOCK_STATUS_JSON="$TMP_DIR/status-smartdns-degraded.json"
expect_pass "SmartDNS Last Known Good is reported as degraded, not as a separate mode"
grep -Fq "SmartDNS/ActiveDoH: используется Last Known Good; IPv4=192.0.2.30" "$OUTPUT"

export MOCK_STATUS_JSON="$TMP_DIR/status-current.json"

write_approved_config
jq '(.outbounds[] | select(.tag == "dns-out") | .settings.rules[0].domain) = ["geosite:cn", "domain:example.org"]' "$CONFIG" >"$TMP_DIR/mutated.json"
mv "$TMP_DIR/mutated.json" "$CONFIG"
expect_pass "arbitrary direct domain values are accepted"

write_approved_config
jq '(.outbounds[] | select(.tag == "dns-out") | .settings.rules) |= reverse' "$CONFIG" >"$TMP_DIR/mutated.json"
mv "$TMP_DIR/mutated.json" "$CONFIG"
expect_pass "DNS rules may contain any order and additional rules"

write_approved_config
jq '(.outbounds[] | select(.tag == "dns-out") | .settings.rules) = [{"action":"hijack"}]' "$CONFIG" >"$TMP_DIR/mutated.json"
mv "$TMP_DIR/mutated.json" "$CONFIG"
expect_pass "dns-out rules do not require direct/domain entries"
if grep -Eq 'direct rule|direct domain|DNS policy содержит direct' "$OUTPUT"; then
  fail "checker must not validate or print dns-out direct/domain rules"
fi

write_approved_config
jq '(.outbounds[] | select(.tag == "dns-out") | .settings.rules) = [{"action":"direct"}]' "$CONFIG" >"$TMP_DIR/mutated.json"
mv "$TMP_DIR/mutated.json" "$CONFIG"
expect_pass "dns-out direct rule without domain is not inspected"

write_approved_config
jq '(.outbounds[] | select(.tag == "dns-out") | .settings.rewriteNetwork) = "tcp"' "$CONFIG" >"$TMP_DIR/mutated.json"
mv "$TMP_DIR/mutated.json" "$CONFIG"
expect_warning "approved local rewrite transport is UDP"

write_approved_config
jq '(.routing.rules) |= (.[0:1] + .[2:] + .[1:2])' "$CONFIG" >"$TMP_DIR/mutated.json"
mv "$TMP_DIR/mutated.json" "$CONFIG"
expect_warning "port-53 route must precede geoip:private block"

write_approved_config
jq '.dns.servers += [{"address":"127.0.0.1","port":5533}]' "$CONFIG" >"$TMP_DIR/mutated.json"
mv "$TMP_DIR/mutated.json" "$CONFIG"
expect_warning "plugin listener must not be added to dns.servers"

write_approved_config
jq '.routing.rules += [.routing.rules[1]]' "$CONFIG" >"$TMP_DIR/mutated.json"
mv "$TMP_DIR/mutated.json" "$CONFIG"
expect_warning "duplicate global port-53 routes are ambiguous"

printf 'All DNS integration checker tests passed.\n'
