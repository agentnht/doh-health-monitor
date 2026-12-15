#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TEST_TMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TEST_TMP_DIR"' EXIT
export DHM_TEST_MODE=1
export DHM_TEST_TMP_DIR="$TEST_TMP_DIR"
export DHM_SYSTEMD_UNIT_DIR="$TEST_TMP_DIR/systemd"
export DHM_SYSTEMD_HEALTHCHECK_PATH="$TEST_TMP_DIR/libexec/doh-health-monitor-healthcheck"
mkdir -p "$DHM_SYSTEMD_UNIT_DIR" "$(dirname -- "$DHM_SYSTEMD_HEALTHCHECK_PATH")"
source "$SCRIPT_DIR/plugin-management.sh"
fail_test() { printf '[FAIL] %s\n' "$*" >&2; exit 1; }
env -u DHM_TEST_MODE \
  DHM_SYSTEMD_UNIT_DIR="$TEST_TMP_DIR/untrusted-systemd" \
  DHM_SYSTEMD_HEALTHCHECK_PATH="$TEST_TMP_DIR/untrusted-healthcheck" \
  bash -c 'source "$1/plugin-management.sh"; [[ "$SYSTEMD_UNIT_DIR" == "/etc/systemd/system" ]] && [[ "$SYSTEMD_HEALTHCHECK_PATH" == "/usr/local/libexec/doh-health-monitor-healthcheck" ]]' _ "$SCRIPT_DIR" \
  || fail_test "production mode must ignore environment path overrides"
printf '[PASS] production systemd paths ignore environment overrides without explicit test mode.\n'
pass() { printf '[PASS] %s\n' "$*"; }

export USER=root SUDO_USER=alice
unset SSH_TUNNEL_USER || true
[[ "$(resolve_ssh_tunnel_user)" == "alice" ]] || fail_test "SUDO_USER fallback"
pass "SUDO_USER is selected after sudo"
export SSH_TUNNEL_USER=operator
[[ "$(resolve_ssh_tunnel_user)" == "operator" ]] || fail_test "explicit SSH_TUNNEL_USER"
pass "SSH_TUNNEL_USER override"
export SSH_TUNNEL_USER='bad user'
if resolve_ssh_tunnel_user >/dev/null 2>&1; then fail_test "invalid account accepted"; fi
pass "invalid account rejected"
expected='ssh -o ExitOnForwardFailure=yes -L 19876:127.0.0.1:41237 operator@203.0.113.8'
[[ "$(build_ssh_tunnel_command 19876 41237 operator 203.0.113.8)" == "$expected" ]] || fail_test "tunnel command format"
pass "tunnel command uses the selected account"
ready_line='WEB_UI_READY port=41237 token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
[[ "$(parse_web_ui_ready_port "$ready_line")" == "41237" ]] || fail_test "valid readiness line"
[[ "$(parse_web_ui_ready_token "$ready_line")" == "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" ]] || fail_test "valid bootstrap token"
for invalid in "" "WEB_UI_READY port=41237" "WEB_UI_READY port=0 token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "WEB_UI_READY port=65536 token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "WEB_UI_READY port=abc token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "noise WEB_UI_READY port=19876 token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; do
  if parse_web_ui_ready_port "$invalid" >/dev/null 2>&1; then fail_test "invalid readiness accepted: $invalid"; fi
done
pass "readiness protocol, one-time token and port range validated"
menu_output="$(show_menu)"
if grep -Fq 'DNS mode' <<<"$menu_output" || grep -Fq 'run_dns_config' "$SCRIPT_DIR/plugin-management.sh"; then
  fail_test "removed DNS mode confirmation action is still exposed"
fi
grep -Fq '3) Smart Hosts / SmartDNS: включение, отключение и статус' <<<"$menu_output" || fail_test "Smart Hosts / SmartDNS menu entry missing"
grep -Fq '4) Управление через LucX-UI API и автозапуск' <<<"$menu_output" || fail_test "main menu was not renumbered"
pass "legacy DNS mode confirmation action is absent"

# Simulate systemd unit states so the menu selects the active process manager.
MOCK_PANEL_LOAD="loaded"
MOCK_STANDALONE_LOAD="loaded"
MOCK_XUI_LOAD="loaded"
MOCK_PANEL_ACTIVE="inactive"
MOCK_STANDALONE_ACTIVE="active"
MOCK_TIMER_ACTIVE="active"
MOCK_PANEL_AUTOSTART_ACTIVE="inactive"
MOCK_PANEL_AUTOSTART_ENABLED="disabled"
MOCK_FAIL_ENABLE=0
MOCK_FAIL_DISABLE=0
MOCK_DAEMON_RELOAD_COUNT=0
systemctl() {
  local command="$1" service
  case "$command" in
    show) service="$4" ;;
    is-active) service="$3" ;;
    is-enabled|enable) service="$2" ;;
    disable) service="$3" ;;
    daemon-reload|reset-failed) service="" ;;
    *) return 1 ;;
  esac
  case "$command" in
    show)
      case "$service" in
        "$PANEL_SERVICE_NAME") printf '%s\n' "$MOCK_PANEL_LOAD" ;;
        "$SYSTEMD_SERVICE_NAME") printf '%s\n' "$MOCK_STANDALONE_LOAD" ;;
        x-ui.service) printf '%s\n' "$MOCK_XUI_LOAD" ;;
        *) return 1 ;;
      esac
      ;;
    is-active)
      case "$service" in
        "$PANEL_SERVICE_NAME") [[ "$MOCK_PANEL_ACTIVE" == "active" ]] ;;
        "$SYSTEMD_SERVICE_NAME") [[ "$MOCK_STANDALONE_ACTIVE" == "active" ]] ;;
        "$SYSTEMD_TIMER_NAME") [[ "$MOCK_TIMER_ACTIVE" == "active" ]] ;;
        "$PANEL_AUTOSTART_SERVICE_NAME") [[ "$MOCK_PANEL_AUTOSTART_ACTIVE" == "active" ]] ;;
        *) return 1 ;;
      esac
      ;;
    is-enabled)
      [[ "$service" == "$PANEL_AUTOSTART_SERVICE_NAME" ]] || return 1
      printf '%s\n' "$MOCK_PANEL_AUTOSTART_ENABLED"
      ;;
    disable)
      case "$service" in
        "$SYSTEMD_TIMER_NAME") MOCK_TIMER_ACTIVE="inactive" ;;
        "$SYSTEMD_SERVICE_NAME") MOCK_STANDALONE_ACTIVE="inactive" ;;
        "$PANEL_AUTOSTART_SERVICE_NAME")
          if (( MOCK_FAIL_DISABLE == 1 )); then return 1; fi
          MOCK_PANEL_AUTOSTART_ACTIVE="inactive"
          MOCK_PANEL_AUTOSTART_ENABLED="disabled"
          ;;
        *) return 1 ;;
      esac
      ;;
    enable)
      [[ "$service" == "$PANEL_AUTOSTART_SERVICE_NAME" ]] || return 1
      if (( MOCK_FAIL_ENABLE == 1 )); then return 1; fi
      MOCK_PANEL_AUTOSTART_ENABLED="enabled"
      ;;
    daemon-reload)
      MOCK_DAEMON_RELOAD_COUNT=$((MOCK_DAEMON_RELOAD_COUNT + 1))
      ;;
    reset-failed)
      return 0
      ;;
  esac
}

[[ "$(detect_plugin_service)" == "$SYSTEMD_SERVICE_NAME" ]] || fail_test "standalone active service detection"
pass "read-only check detects active standalone systemd service"

MOCK_PANEL_ACTIVE="active"
MOCK_STANDALONE_ACTIVE="inactive"
[[ "$(detect_plugin_service)" == "$PANEL_SERVICE_NAME" ]] || fail_test "panel active service detection"
pass "read-only check preserves panel-managed service detection"

MOCK_PANEL_ACTIVE="active"
MOCK_STANDALONE_ACTIVE="active"
if detect_plugin_service >/dev/null 2>&1; then fail_test "both active managers accepted"; fi
pass "read-only check rejects two simultaneously active managers"

MOCK_PANEL_LOAD="not-found"
MOCK_STANDALONE_LOAD="loaded"
MOCK_PANEL_ACTIVE="inactive"
MOCK_STANDALONE_ACTIVE="inactive"
[[ "$(detect_plugin_service)" == "$SYSTEMD_SERVICE_NAME" ]] || fail_test "standalone inactive unit detection"
pass "read-only check identifies an installed but inactive standalone unit"

MOCK_PANEL_LOAD="loaded"
MOCK_STANDALONE_LOAD="loaded"
if detect_plugin_service >/dev/null 2>&1; then fail_test "two inactive installed managers accepted"; fi
pass "read-only check rejects ambiguous inactive manager configuration"

MOCK_PANEL_LOAD="not-found"
MOCK_STANDALONE_LOAD="not-found"
[[ "$(detect_plugin_service)" == "$PANEL_SERVICE_NAME" ]] || fail_test "legacy panel diagnostic fallback"
pass "read-only check retains the panel diagnostic when no standalone unit is installed"

unit="$(render_panel_api_autostart /usr/local/x-ui/bin/plugins/doh-health-monitor/scripts/plugin-management.sh /usr/local/x-ui/bin/plugins/doh-health-monitor/data x-ui.service)"
grep -Fq 'Type=oneshot' <<<"$unit" || fail_test "panel API autostart must be a one-shot unit"
grep -Fq 'After=network-online.target x-ui.service' <<<"$unit" || fail_test "panel API autostart ordering"
grep -Fq 'Wants=network-online.target x-ui.service' <<<"$unit" || fail_test "panel API autostart dependency"
grep -Fq 'LUCX_PLUGIN_DATA=/usr/local/x-ui/bin/plugins/doh-health-monitor/data' <<<"$unit" || fail_test "panel API data directory"
grep -Fq 'ExecStart=/bin/bash "/usr/local/x-ui/bin/plugins/doh-health-monitor/scripts/plugin-management.sh" --panel-api-start-on-boot' <<<"$unit" || fail_test "panel API startup command"
grep -Fq 'Restart=on-failure' <<<"$unit" || fail_test "panel API startup retry policy"
pass "boot unit invokes the root helper after x-ui.service and does not own the daemon"

[[ "$(extract_panel_setting port $'port: 2053\nwebBasePath: /admin/')" == "2053" ]] || fail_test "panel port parser"
[[ "$(extract_panel_setting webBasePath $'port: 2053\nwebBasePath: /admin/')" == "/admin/" ]] || fail_test "panel base path parser"
[[ "$(panel_api_token_from_output $'noise\napiToken: AbCdEf0123456789_-AbCdEf0123456789_-AbCdEf0123456789_-')" == "AbCdEf0123456789_-AbCdEf0123456789_-AbCdEf0123456789_-" ]] || fail_test "CLI API token parser"
panel_api_json_success '{"success":true,"obj":{}}' || fail_test "successful API response parser"
if panel_api_json_success '{"success":false,"msg":"denied"}'; then fail_test "API error response accepted"; fi
[[ "$(panel_api_json_running '{"success":true,"obj":{"running":true}}')" == "running" ]] || fail_test "running status parser"
[[ "$(panel_api_json_running '{"success":true,"obj":{"running":false}}')" == "stopped" ]] || fail_test "stopped status parser"
[[ "$(panel_api_token_id_from_response '{"success":true,"obj":[{"id":7,"name":"doh-health-monitor-plugin-management","scope":"admin"}]}')" == "7" ]] || fail_test "one-shot token ID parser"
panel_api_host_valid "panel.example.com" || fail_test "valid panel webDomain rejected"
panel_api_host_valid "192.0.2.10" || fail_test "valid IPv4 Host rejected"
if panel_api_host_valid "-panel.example.com" || panel_api_host_valid "panel..example.com" || panel_api_host_valid "panel.example.com/path"; then
  fail_test "invalid panel webDomain accepted"
fi
PANEL_API_HOST_HEADER="panel.example.com"
PANEL_API_PORT="2053"
PANEL_API_BASE_URL="http://127.0.0.1:2053/panel/api"
PANEL_API_CURL_CONFIG="/run/test-curl-config"
PANEL_API_INSECURE=0
curl() { printf '%s\n' "$@"; }
panel_api_request GET "/plugins/doh-health-monitor/status" || fail_test "mocked panel API request"
grep -Fq 'Host: panel.example.com:2053' <<<"$PANEL_API_RESPONSE" || fail_test "panel webDomain Host header missing"
grep -Fq 'http://127.0.0.1:2053/panel/api/plugins/doh-health-monitor/status' <<<"$PANEL_API_RESPONSE" || fail_test "API request must connect to loopback, not webDomain"
unset -f curl
pass "panel API Host override is sent while the TCP URL stays on loopback"
pass "panel API response, status, token and webDomain parsers handle valid and rejected input"

grep -Fq '4) Управление через LucX-UI API и автозапуск' <<<"$menu_output" || fail_test "panel API menu entry"
grep -Fq '3) manage_smart_features' "$SCRIPT_DIR/plugin-management.sh" || fail_test "Smart Hosts / SmartDNS menu dispatch"
grep -Fq '4) manage_panel_api_autostart' "$SCRIPT_DIR/plugin-management.sh" || fail_test "panel API menu dispatch"
grep -Fq 'run_feature_cli smart-hosts enable' "$SCRIPT_DIR/plugin-management.sh" || fail_test "Smart Hosts enable action missing"
grep -Fq 'run_feature_cli smartdns disable' "$SCRIPT_DIR/plugin-management.sh" || fail_test "SmartDNS disable action missing"
grep -Fq '7) Настроить webDomain (Host) для API панели' "$SCRIPT_DIR/plugin-management.sh" || fail_test "panel webDomain submenu entry"
grep -Fq '7) configure_panel_api_host' "$SCRIPT_DIR/plugin-management.sh" || fail_test "panel webDomain submenu dispatch"
pass "panel API lifecycle, autostart and webDomain configuration are reachable from plugin-management menu"

export SERVER_ADDRESS=203.0.113.8
[[ "$(resolve_server_address)" == "203.0.113.8" ]] || fail_test "server address override"
pass "explicit server address override"
# Exercise install/disable/rollback transitions without touching host units.
systemd_require_available() { return 0; }
panel_api_begin() { return 0; }
panel_api_finish() { return 0; }
panel_api_read_plugin_state() { printf '%s\n' "$MOCK_PLUGIN_STATE"; }
panel_api_request() {
  local method="$1" path="$2"
  if [[ "$path" == */start ]]; then MOCK_PLUGIN_STATE="running"; fi
  PANEL_API_RESPONSE='{"success":true,"obj":{}}'
  return 0
}
panel_api_json_success() { [[ "$1" == *'"success":true'* ]]; }
panel_api_wait_plugin_state() { [[ "$1" == "$MOCK_PLUGIN_STATE" ]]; }

PLUGIN_BIN="$TEST_TMP_DIR/bin/doh-health-monitor"
MANAGEMENT_SCRIPT_PATH="$SCRIPT_DIR/plugin-management.sh"
PLUGIN_DATA_DIR="$TEST_TMP_DIR/plugin-data"
mkdir -p "$(dirname -- "$PLUGIN_BIN")" "$PLUGIN_DATA_DIR"
printf '#!/bin/sh\nexit 0\n' >"$PLUGIN_BIN"
chmod 0755 "$PLUGIN_BIN"
MOCK_PLUGIN_STATE="running"
MOCK_STANDALONE_ACTIVE="active"
MOCK_TIMER_ACTIVE="active"
printf 'legacy service\n' >"$SYSTEMD_UNIT_DIR/$SYSTEMD_SERVICE_NAME"
printf 'legacy healthcheck service\n' >"$SYSTEMD_UNIT_DIR/$SYSTEMD_HEALTHCHECK_SERVICE"
printf 'legacy timer\n' >"$SYSTEMD_UNIT_DIR/$SYSTEMD_TIMER_NAME"
printf '#!/bin/sh\n' >"$SYSTEMD_HEALTHCHECK_PATH"

install_panel_api_autostart || fail_test "install panel API autostart"
panel_unit="$SYSTEMD_UNIT_DIR/$PANEL_AUTOSTART_SERVICE_NAME"
[[ -f "$panel_unit" ]] || fail_test "panel autostart unit was not installed"
[[ "$MOCK_PANEL_AUTOSTART_ENABLED" == "enabled" ]] || fail_test "panel autostart unit was not enabled"
[[ "$MOCK_STANDALONE_ACTIVE" == "inactive" && "$MOCK_TIMER_ACTIVE" == "inactive" ]] || fail_test "legacy standalone units were not stopped"
[[ ! -e "$SYSTEMD_UNIT_DIR/$SYSTEMD_SERVICE_NAME" && ! -e "$SYSTEMD_UNIT_DIR/$SYSTEMD_HEALTHCHECK_SERVICE" && ! -e "$SYSTEMD_UNIT_DIR/$SYSTEMD_TIMER_NAME" ]] || fail_test "legacy unit files were not removed"
[[ ! -e "$SYSTEMD_HEALTHCHECK_PATH" ]] || fail_test "legacy healthcheck helper was not removed"
grep -Fq 'After=network-online.target x-ui.service' "$panel_unit" || fail_test "installed unit ordering"
grep -Fq 'ExecStart=/bin/bash ' "$panel_unit" || fail_test "installed unit ExecStart"
pass "systemd autostart installation enables the unit and removes legacy standalone units"

MOCK_FAIL_ENABLE=1
if install_panel_api_autostart >/dev/null 2>&1; then fail_test "failed systemctl enable was accepted"; fi
[[ ! -e "$panel_unit" ]] || fail_test "failed enable left a stale unit file"
[[ "$MOCK_PANEL_AUTOSTART_ENABLED" == "enabled" ]] || fail_test "failed enable changed the enabled state"
MOCK_FAIL_ENABLE=0
pass "systemd enable failure rolls back the newly installed unit"

install_panel_api_autostart || fail_test "reinstall panel API autostart before disable test"
MOCK_PANEL_AUTOSTART_ACTIVE="active"
MOCK_FAIL_DISABLE=1
if disable_panel_api_autostart >/dev/null 2>&1; then fail_test "failed disable of active unit was accepted"; fi
[[ -f "$panel_unit" ]] || fail_test "active unit file was deleted after failed disable"
MOCK_FAIL_DISABLE=0
disable_panel_api_autostart || fail_test "disable panel API autostart"
[[ ! -e "$panel_unit" ]] || fail_test "disabled unit file was not removed"
[[ "$MOCK_PANEL_AUTOSTART_ENABLED" == "disabled" && "$MOCK_PANEL_AUTOSTART_ACTIVE" == "inactive" ]] || fail_test "panel autostart did not reach disabled/inactive state"
pass "systemd disable failure preserves active unit; successful disable stops and removes it"

printf 'All plugin management shell tests passed.\n'
