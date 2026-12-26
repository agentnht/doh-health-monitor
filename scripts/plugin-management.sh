#!/usr/bin/env bash
# Interactive SSH management menu for DoH Health Monitor.
set -Eeuo pipefail

readonly PLUGIN_ID="doh-health-monitor"
readonly PLUGIN_BIN_NAME="doh-health-monitor"
readonly PANEL_SERVICE_NAME="lucx-plugin-doh-health-monitor"
readonly DHM_SYMLINK_PATH="/usr/local/bin/dhm"

MANAGEMENT_SCRIPT_PATH=""
MANAGEMENT_SCRIPT_DIR=""
if [[ -f "${BASH_SOURCE[0]:-}" ]]; then
  MANAGEMENT_SCRIPT_PATH="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || true)"
  if [[ -n "$MANAGEMENT_SCRIPT_PATH" && -f "$MANAGEMENT_SCRIPT_PATH" ]]; then
    MANAGEMENT_SCRIPT_DIR="$(cd -- "$(dirname -- "$MANAGEMENT_SCRIPT_PATH")" && pwd -P)"
  fi
fi

WEB_CHILD_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""

fail() {
  printf '[FAIL] %s\n' "$*" >&2
  return 1
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    fail "Запустите меню от root: sudo -i, затем повторите запуск."
    exit 1
  fi
}

detect_panel_cwd() {
  local proc exe cwd process_uid selected="" preferred=""
  for proc in /proc/[0-9]*; do
    [[ -r "$proc/exe" && -r "$proc/cwd" && -r "$proc/status" ]] || continue

    # The menu runs as root. Never infer the panel data directory from an
    # x-ui process owned by another UID.
    process_uid="$(awk '$1 == "Uid:" { print $2; exit }' "$proc/status" 2>/dev/null || true)"
    [[ "$process_uid" == "$EUID" ]] || continue

    exe="$(readlink "$proc/exe" 2>/dev/null || true)"
    exe="${exe% (deleted)}"
    [[ "${exe##*/}" == "x-ui" ]] || continue
    cwd="$(readlink "$proc/cwd" 2>/dev/null || true)"
    [[ -n "$cwd" ]] || continue
    if [[ "$exe" == "/usr/local/x-ui/x-ui" ]]; then
      if [[ -z "$preferred" ]]; then
        preferred="$cwd"
      elif [[ "$preferred" != "$cwd" ]]; then
        fail "Обнаружено несколько основных процессов LucX-UI с разными рабочими каталогами; задайте LUCX_PLUGIN_DATA явно."
        return 1
      fi
    elif [[ -z "$selected" ]]; then
      selected="$cwd"
    elif [[ "$selected" != "$cwd" ]]; then
      selected="__ambiguous__"
    fi
  done

  if [[ -n "$preferred" ]]; then
    printf '%s\n' "$preferred"
  elif [[ "$selected" == "__ambiguous__" ]]; then
    fail "Обнаружено несколько процессов LucX-UI с разными рабочими каталогами; задайте LUCX_PLUGIN_DATA явно."
    return 1
  elif [[ -n "$selected" ]]; then
    printf '%s\n' "$selected"
  else
    # Keep the same fallback path when x-ui is not found.
    printf '%s\n' "/usr/local/x-ui"
  fi
}

resolve_plugin_paths() {
  local panel_cwd data_dir allow_missing_binary="${1:-}"
  if [[ -n "${LUCX_PLUGIN_DATA:-}" ]]; then
    data_dir="$LUCX_PLUGIN_DATA"
    [[ "$data_dir" == /* ]] || data_dir="$PWD/$data_dir"
  else
    panel_cwd="$(detect_panel_cwd)" || return 1
    data_dir="${panel_cwd}/bin/plugins/${PLUGIN_ID}/data"
  fi

  PLUGIN_DATA_DIR="$data_dir"
  PLUGIN_ROOT_DIR="$(cd -- "$(dirname -- "$data_dir")" 2>/dev/null && pwd -P)" || {
    fail "Не найден реальный каталог plugin root для данных: $data_dir"
    return 1
  }
  PLUGIN_BIN="$PLUGIN_ROOT_DIR/bin/$PLUGIN_BIN_NAME"

  # Host-level Panel API autostart must remain runnable even if the plugin
  # executable was deleted by an interrupted package replacement. The
  # independent recovery executable repairs it before the API Start request.
  if [[ "$allow_missing_binary" != "--panel-api-start-on-boot" ]] &&
     [[ ! -x "$PLUGIN_BIN" || ! -f "$PLUGIN_BIN" ]]; then
    fail "Не найден исполняемый файл плагина: $PLUGIN_BIN"
    printf 'Проверьте установку плагина или задайте LUCX_PLUGIN_DATA.\n' >&2
    return 1
  fi
}


ensure_dhm_symlink() {
  local plugin_scripts_dir current_target

  # A process-substitution launch (bash <(curl ...)) has no persistent script
  # path. Keep that GitHub bootstrap mode working without creating a dangling
  # link; only the installed copy inside the plugin package creates /usr/local/bin/dhm.
  [[ -n "$MANAGEMENT_SCRIPT_PATH" && -n "$MANAGEMENT_SCRIPT_DIR" ]] || return 0
  plugin_scripts_dir="$(cd -- "$(dirname -- "$PLUGIN_BIN")/../scripts" 2>/dev/null && pwd -P)" || return 0
  [[ "$MANAGEMENT_SCRIPT_DIR" == "$plugin_scripts_dir" ]] || return 0
  [[ "$MANAGEMENT_SCRIPT_PATH" == "$plugin_scripts_dir/plugin-management.sh" ]] || return 0

  if ! mkdir -p "$(dirname -- "$DHM_SYMLINK_PATH")"; then
    printf '[WARN] Не удалось создать каталог для команды dhm: %s\n' "$(dirname -- "$DHM_SYMLINK_PATH")" >&2
    return 0
  fi

  if ! chmod 0755 "$MANAGEMENT_SCRIPT_PATH"; then
    printf '[WARN] Не удалось сделать локальный скрипт исполняемым: %s\n' "$MANAGEMENT_SCRIPT_PATH" >&2
    return 0
  fi

  if [[ -L "$DHM_SYMLINK_PATH" ]]; then
    current_target="$(readlink -f -- "$DHM_SYMLINK_PATH" 2>/dev/null || true)"
    if [[ "$current_target" == "$MANAGEMENT_SCRIPT_PATH" ]]; then
      return 0
    fi
    printf '[WARN] %s уже указывает на другой файл; ссылка не изменена.\n' "$DHM_SYMLINK_PATH" >&2
    return 0
  fi
  if [[ -e "$DHM_SYMLINK_PATH" ]]; then
    printf '[WARN] %s уже существует и не является симлинком; файл не изменён.\n' "$DHM_SYMLINK_PATH" >&2
    return 0
  fi

  if ln -s -- "$MANAGEMENT_SCRIPT_PATH" "$DHM_SYMLINK_PATH"; then
    printf '[OK] Создана команда dhm -> %s\n' "$MANAGEMENT_SCRIPT_PATH"
  elif [[ -L "$DHM_SYMLINK_PATH" ]] && [[ "$(readlink -f -- "$DHM_SYMLINK_PATH" 2>/dev/null || true)" == "$MANAGEMENT_SCRIPT_PATH" ]]; then
    :
  else
    printf '[WARN] Не удалось создать симлинк %s.\n' "$DHM_SYMLINK_PATH" >&2
  fi
}


resolve_ssh_tunnel_user() {
  local user="${SSH_TUNNEL_USER:-${SUDO_USER:-${USER:-root}}}"
  if [[ ! "$user" =~ ^[A-Za-z_][A-Za-z0-9_.-]*\$?$ ]]; then
    fail "Имя пользователя SSH-туннеля содержит недопустимые символы."
    return 1
  fi
  printf '%s\n' "$user"
}

parse_web_ui_ready_port() {
  local ready="${1:-}" port
  if [[ ! "$ready" =~ ^WEB_UI_READY\ port=([0-9]{1,5})\ token=[0-9a-f]{64}$ ]]; then
    return 1
  fi
  port="${BASH_REMATCH[1]}"
  if (( port < 1 || port > 65535 )); then return 1; fi
  printf '%s\n' "$port"
}

parse_web_ui_ready_token() {
  local ready="${1:-}" token
  if [[ ! "$ready" =~ ^WEB_UI_READY\ port=[0-9]{1,5}\ token=([0-9a-f]{64})$ ]]; then
    return 1
  fi
  token="${BASH_REMATCH[1]}"
  printf '%s\n' "$token"
}

build_ssh_tunnel_command() {
  local local_port="$1" remote_port="$2" user="$3" address="$4"
  [[ "$local_port" =~ ^[0-9]{1,5}$ && "$remote_port" =~ ^[0-9]{1,5}$ ]] || return 1
  (( local_port >= 1 && local_port <= 65535 && remote_port >= 1 && remote_port <= 65535 )) || return 1
  [[ "$user" =~ ^[A-Za-z_][A-Za-z0-9_.-]*\$?$ ]] || return 1
  [[ "$address" =~ ^[A-Za-z0-9][A-Za-z0-9._:%-]*$ ]] || return 1
  printf 'ssh -o ExitOnForwardFailure=yes -L %s:127.0.0.1:%s %s@%s\n' "$local_port" "$remote_port" "$user" "$address"
}

resolve_server_address() {
  local address="" client_addr="" client_port="" server_port="" extra=""

  # An explicit override is useful when SSH terminates behind NAT or a proxy.
  address="${SERVER_ADDRESS:-}"
  if [[ -z "$address" && -n "${SSH_CONNECTION:-}" ]]; then
    read -r client_addr client_port address server_port extra <<< "$SSH_CONNECTION"
    if [[ -n "$extra" || -z "$client_addr" || -z "$client_port" || -z "$server_port" ]]; then
      address=""
    fi
  fi

  if [[ -z "$address" ]]; then
    printf 'Не удалось определить адрес SSH-сервера автоматически. Введите IP или hostname для подключения с Windows: ' >&2
    if ! IFS= read -r address </dev/tty; then
      return 1
    fi
  fi

  if [[ ! "$address" =~ ^[A-Za-z0-9][A-Za-z0-9._:%-]*$ ]]; then
    fail "Адрес сервера содержит недопустимые символы."
    return 1
  fi
  printf '%s\n' "$address"
}

detect_plugin_service() {
  local panel_load="" standalone_load="" panel_active=0 standalone_active=0

  if ! command -v systemctl >/dev/null 2>&1; then
    # Let the plugin checker report the missing preflight tool.
    printf '%s\n' "$PANEL_SERVICE_NAME"
    return 0
  fi

  panel_load="$(systemctl show --property=LoadState --value "$PANEL_SERVICE_NAME" 2>/dev/null || true)"
  standalone_load="$(systemctl show --property=LoadState --value "$SYSTEMD_SERVICE_NAME" 2>/dev/null || true)"

  if systemctl is-active --quiet "$PANEL_SERVICE_NAME"; then
    panel_active=1
  fi
  if systemctl is-active --quiet "$SYSTEMD_SERVICE_NAME"; then
    standalone_active=1
  fi

  if (( panel_active == 1 && standalone_active == 1 )); then
    fail "Одновременно активны panel и standalone службы DoH Health Monitor. Оставьте только одного владельца процесса и повторите проверку."
    return 1
  fi
  if (( standalone_active == 1 )); then
    printf '%s\n' "$SYSTEMD_SERVICE_NAME"
    return 0
  fi
  if (( panel_active == 1 )); then
    printf '%s\n' "$PANEL_SERVICE_NAME"
    return 0
  fi

  # If neither unit is running, use the only installed unit so the plugin checker
  # can report that it is inactive. Do not guess when both managers are installed.
  if [[ "$standalone_load" == "loaded" && "$panel_load" == "loaded" ]]; then
    fail "Обе службы DoH Health Monitor установлены, но ни одна не активна. Запустите выбранный менеджер процесса или удалите неиспользуемый unit."
    return 1
  elif [[ "$standalone_load" == "loaded" ]]; then
    printf '%s\n' "$SYSTEMD_SERVICE_NAME"
  else
    # Preserve the panel-mode diagnostic when its service is the only loaded
    # one or neither unit has been installed.
    printf '%s\n' "$PANEL_SERVICE_NAME"
  fi
}

run_check() {
  local checker_file="" package_scripts_dir="" rc plugin_service
  printf 'Проверка состояния плагина через read-only command...\n'
  if ! plugin_service="$(detect_plugin_service)"; then
    return 1
  fi
  printf '[INFO] Используется служба плагина: %s\n' "$plugin_service"
  if ! LUCX_PLUGIN_DATA="$PLUGIN_DATA_DIR" "$PLUGIN_BIN" check --plugin-service "$plugin_service"; then
    fail "Проверка плагина завершилась с ошибкой."
    return 1
  fi

  # Run only the checker shipped in the installed plugin package. Do not
  # download a mutable shell script and execute it as root.
  package_scripts_dir="$(cd -- "$(dirname -- "$PLUGIN_BIN")/../scripts" 2>/dev/null && pwd -P || true)"
  if [[ -n "$package_scripts_dir" && -r "$package_scripts_dir/check-dns-integration.sh" ]]; then
    checker_file="$package_scripts_dir/check-dns-integration.sh"
  elif [[ -n "$MANAGEMENT_SCRIPT_DIR" && -r "$MANAGEMENT_SCRIPT_DIR/check-dns-integration.sh" ]]; then
    checker_file="$MANAGEMENT_SCRIPT_DIR/check-dns-integration.sh"
  else
    fail "В установленном ZIP отсутствует scripts/check-dns-integration.sh. Переустановите архив плагина 3.2.0."
    return 1
  fi

  printf 'Проверка Xray DNS path выполняется в режиме read-only; конфигурация не изменяется.\n'
  if LUCX_PLUGIN_DATA="$PLUGIN_DATA_DIR" DOH_SKIP_PLUGIN_HEALTH_CHECK=1 bash "$checker_file"; then
    rc=0
  else
    rc=$?
  fi
  return "$rc"
}



initialize_plugin() (
  local config="$PLUGIN_DATA_DIR/config.json" lock="$PLUGIN_DATA_DIR/config.json.lock"
  local choice port address tmp backup="$PLUGIN_DATA_DIR/config.json.bak" init_lock_fd
  require_root
  command -v jq >/dev/null 2>&1 || { fail "Для инициализации требуется jq."; return 1; }
  command -v python3 >/dev/null 2>&1 || { fail "Для проверки UDP/TCP порта требуется Python 3."; return 1; }
  command -v ss >/dev/null 2>&1 || { fail "Для проверки listener после запуска требуется ss."; return 1; }
  [[ -d "$PLUGIN_DATA_DIR" && ! -L "$PLUGIN_DATA_DIR" ]] || {
    fail "Каталог данных плагина должен существовать и не быть symlink."
    return 1
  }
  if [[ ! -e "$config" ]]; then
    [[ -r "$PLUGIN_ROOT_DIR/defaults/config.json" ]] || {
      fail "Нет config.json и отсутствует defaults/config.json в пакете."
      return 1
    }
    install -m 0600 "$PLUGIN_ROOT_DIR/defaults/config.json" "$config" || return 1
    chown --reference="$PLUGIN_DATA_DIR" "$config" || return 1
  fi
  [[ -f "$config" && ! -L "$config" ]] || {
    fail "config.json должен быть обычным файлом, не symlink."
    return 1
  }
  if [[ -L "$lock" || ( -e "$lock" && ! -f "$lock" ) ]]; then
    fail "config.json.lock должен быть обычным файлом."
    return 1
  fi
  touch "$lock" || return 1
  chown --reference="$config" "$lock" && chmod 0600 "$lock" || return 1
  exec {init_lock_fd}>>"$lock" || return 1
  flock -x "$init_lock_fd" || return 1
  if [[ -L "$backup" || ( -e "$backup" && ! -f "$backup" ) ]]; then
    fail "config.json.bak должен быть обычным файлом, не symlink."
    return 1
  fi
  jq -e '.initialized == false' "$config" >/dev/null 2>&1 || {
    fail "Инициализация доступна только для новой конфигурации с initialized=false. Существующие конфигурации поколения 1 мигрируются автоматически при обновлении плагина; не запускайте инициализацию вручную."
    return 1
  }

  printf '\nИнициализация DNS listener\n'
  printf '  Введите порт 1..65535 или оставьте пустым для автоматического выбора: '
  if ! IFS= read -r choice </dev/tty; then
    printf '\nВвод закрыт.\n'
    return 1
  fi
  if [[ -z "$choice" || "$choice" == "auto" ]]; then
    port="$(python3 - <<'PY'
import socket
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    udp.bind(("127.0.0.1", 0))
    port = udp.getsockname()[1]
    tcp.bind(("127.0.0.1", port))
    print(port)
finally:
    tcp.close()
    udp.close()
PY
)" || return 1
  else
    [[ "$choice" =~ ^[0-9]{1,5}$ ]] && (( choice >= 1 && choice <= 65535 )) || {
      fail "Порт должен быть целым числом от 1 до 65535."
      return 1
    }
    port=$((10#$choice))
    if ! python3 - "$port" <<'PY'
import socket, sys
port = int(sys.argv[1])
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    udp.bind(("127.0.0.1", port))
    tcp.bind(("127.0.0.1", port))
except OSError as exc:
    print(f"Port {port} unavailable for UDP/TCP: {exc}", file=sys.stderr)
    sys.exit(1)
finally:
    tcp.close()
    udp.close()
PY
    then
      fail "Выберите другой порт."
      return 1
    fi
  fi
  address="127.0.0.1:$port"
  printf '[OK] Порт %s свободен для UDP и TCP на момент проверки.\n' "$port"
  printf '[INFO] Проверка и bind не атомарны: после закрытия probe-сокетов порт может занять другой процесс.\n'

  tmp="$(mktemp "$PLUGIN_DATA_DIR/.config.json.init.XXXXXX")" || return 1
  if ! jq --arg address "$address" '
      .initialized = true |
      .dns_listen_udp = $address |
      .dns_listen_tcp = $address
    ' "$config" >"$tmp"; then
    rm -f -- "$tmp"
    fail "Не удалось сформировать новую конфигурацию."
    return 1
  fi
  cp -p -- "$config" "$backup" || { rm -f -- "$tmp"; return 1; }
  chmod 0600 "$backup" || { rm -f -- "$tmp"; return 1; }
  chown --reference="$config" "$tmp" && chmod 0600 "$tmp" && mv -f -- "$tmp" "$config" || {
    rm -f -- "$tmp"
    fail "Не удалось атомарно сохранить конфигурацию."
    return 1
  }
  # Release the shared config lock before restart: daemon startup takes this same lock.
  exec {init_lock_fd}>&-

  if ! panel_api_action restart; then
    exec {init_lock_fd}>>"$lock" || return 1
    flock -x "$init_lock_fd" || return 1
    cp -p -- "$backup" "$config"
    exec {init_lock_fd}>&-
    panel_api_action restart >/dev/null 2>&1 || true
    fail "Restart через Plugin Manager не подтверждён; исходная конфигурация восстановлена."
    return 1
  fi

  local ready=0 i
  for ((i=0; i<25; i++)); do
    if ss -H -ltn 2>/dev/null | grep -Eq "127\\.0\\.0\\.1:\${port}([[:space:]]|$)" &&
       ss -H -lun 2>/dev/null | grep -Eq "127\\.0\\.0\\.1:\${port}([[:space:]]|$)"; then
      ready=1
      break
    fi
    sleep 1
  done
  if (( ready == 0 )); then
    exec {init_lock_fd}>>"$lock" || return 1
    flock -x "$init_lock_fd" || return 1
    cp -p -- "$backup" "$config"
    exec {init_lock_fd}>&-
    panel_api_action restart >/dev/null 2>&1 || true
    fail "После restart не обнаружены оба listener-а на $address; конфигурация восстановлена из backup."
    return 1
  fi

  printf '\n[OK] Плагин инициализирован; UDP/TCP listeners активны на %s.\n' "$address"
  printf '\nДобавьте вручную в Xray config. DHM не изменяет Xray config.\n'
  cat <<EOF
DNS outbound:
{
  "protocol": "dns",
  "settings": {
    "rewriteNetwork": "udp",
    "rewriteAddress": "127.0.0.1",
    "rewritePort": $port,
    "rules": [
      { "action": "direct", "domain": ["geosite:habr"] }
    ]
  },
  "tag": "dns-out"
}

Routing rule (разместить до geoip:private block):
{
  "type": "field",
  "enabled": true,
  "port": "53",
  "network": "tcp,udp",
  "outboundTag": "dns-out",
  "ruleTag": "doh-health-monitor-dns-port53"
}

В direct.domain укажите ваши Geosite/domain entries; массив должен быть непустым.
После изменения Xray config проверьте его и перезапустите Xray штатными средствами панели.
EOF
  printf '[INFO] Backup конфигурации плагина: %s\n' "$backup"
)

readonly SYSTEMD_SERVICE_NAME="doh-health-monitor.service"
readonly SYSTEMD_TIMER_NAME="doh-health-monitor-healthcheck.timer"
readonly SYSTEMD_HEALTHCHECK_SERVICE="doh-health-monitor-healthcheck.service"
readonly SYSTEMD_HEALTHCHECK_PATH="/usr/local/libexec/doh-health-monitor-healthcheck"
readonly PANEL_AUTOSTART_SERVICE_NAME="doh-health-monitor-panel-autostart.service"
readonly SYSTEMD_UNIT_DIR="/etc/systemd/system"
readonly PANEL_API_TOKEN_NAME="doh-health-monitor-plugin-management"
readonly PANEL_API_LOCK_PATH="/run/lock/doh-health-monitor-panel-api.lock"
readonly TELEGRAM_BOT_UNIT_NAME="doh-health-monitor-telegram-bot.service"
readonly TELEGRAM_BROKER_UNIT_NAME="doh-health-monitor-management-broker.service"
readonly TELEGRAM_CLEANUP_SERVICE_NAME="doh-health-monitor-telegram-bot-cleanup.service"
readonly TELEGRAM_CLEANUP_TIMER_NAME="doh-health-monitor-telegram-bot-cleanup.timer"
readonly BACKUP_SERVICE_NAME="doh-health-monitor-backup.service"
readonly BACKUP_TIMER_NAME="doh-health-monitor-backup.timer"
readonly BACKUP_HELPER_PATH="/usr/local/libexec/doh-health-monitor/plugin-backup.sh"
readonly TELEGRAM_BOT_USER="doh-health-monitor-bot"
readonly TELEGRAM_BOT_GROUP="doh-health-monitor-bot"
readonly TELEGRAM_MANAGEMENT_GROUP="doh-health-monitor-management"
readonly TELEGRAM_LIBEXEC_DIR="/usr/local/libexec/doh-health-monitor"
readonly TELEGRAM_REGISTRATION_DIR="/var/lib/doh-health-monitor"
readonly TELEGRAM_REGISTRATION_FILE="/var/lib/doh-health-monitor/telegram-bot-registration.json"

TELEGRAM_PLUGIN_UID=""
TELEGRAM_PLUGIN_GID=""
TELEGRAM_BOT_UID=""
TELEGRAM_BOT_GID=""
TELEGRAM_MANAGEMENT_GID=""
TELEGRAM_CREATED_BOT_USER=0
TELEGRAM_CREATED_BOT_GROUP=0
TELEGRAM_CREATED_MANAGEMENT_GROUP=0

PANEL_CLI=""
PANEL_API_BASE_URL=""
PANEL_API_PORT=""
PANEL_API_HOST_HEADER=""
PANEL_API_HOST_OVERRIDE=""
PANEL_API_HOST_OVERRIDE_ACTIVE=0
PANEL_API_CURL_CONFIG=""
PANEL_API_LOCK_FD=""
PANEL_API_TOKEN_ACTIVE=0
PANEL_API_CLEANUP_TRAP_INSTALLED=0
PANEL_API_INSECURE=0
PANEL_API_RESPONSE=""

systemd_quote() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  value="${value//%/%%}"
  printf '"%s"' "$value"
}

render_panel_api_autostart() {
  local script_path="$1" data_dir="$2" panel_service="${3:-x-ui.service}"
  cat <<EOF
[Unit]
Description=Start DoH Health Monitor through the LucX-UI plugin API
Wants=network-online.target $panel_service
After=network-online.target $panel_service
StartLimitIntervalSec=300
StartLimitBurst=3

[Service]
Type=oneshot
Environment=$(systemd_quote "LUCX_PLUGIN_DATA=$data_dir")
ExecStart=/bin/bash $(systemd_quote "$script_path") --panel-api-start-on-boot
TimeoutStartSec=180
Restart=on-failure
RestartSec=20s
UMask=0077
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF
}

systemd_require_available() {
  command -v systemctl >/dev/null 2>&1 || {
    fail "systemctl не найден; автозапуск доступен только на systemd-хосте."
    return 1
  }
  [[ -d /run/systemd/system ]] || {
    fail "systemd не запущен как системный init; unit нельзя безопасно активировать."
    return 1
  }
}

prepare_transactional_update_baseline() {
  local last_good_root="/var/lib/doh-health-monitor/last-good"
  local next_snapshot="$last_good_root.next.$BASHPID"
  local previous_build_id previous_release_id previous_generation config_file state_tmp recovery_tmp management_script_tmp panel_unit_tmp panel_unit_path
  [[ -d "$PLUGIN_ROOT_DIR" && ! -L "$PLUGIN_ROOT_DIR" ]] || {
    fail "Plugin root должен быть существующим реальным каталогом."
    return 1
  }
  [[ -d "$PLUGIN_DATA_DIR" && -f "$PLUGIN_DATA_DIR/config.json" && ! -L "$PLUGIN_DATA_DIR/config.json" ]] || {
    fail "Не найден безопасный рабочий config.json."
    return 1
  }
  if pid_file_running_for_plugin; then
    fail "Перед подготовкой baseline остановите основной плагин через Panel API."
    return 1
  fi
  [[ ! -e "$PLUGIN_DATA_DIR/installed-state.json" && ! -L "$PLUGIN_DATA_DIR/installed-state.json" ]] || {
    fail "installed-state.json уже существует; baseline повторно не перезаписывается."
    return 1
  }
  if [[ -e "$PLUGIN_DATA_DIR/update-state.json" || -L "$PLUGIN_DATA_DIR/update-state.json" ]]; then
    [[ ! -L "$PLUGIN_DATA_DIR/update-state.json" ]] || {
      fail "update-state.json не должен быть symlink."
      return 1
    }
    local current_status
    current_status="$(jq -er '.status | strings' "$PLUGIN_DATA_DIR/update-state.json" 2>/dev/null)" || {
      fail "update-state.json повреждён; baseline не создаётся."
      return 1
    }
    case "$current_status" in
      committed|rolled_back) ;;
      *) fail "Нельзя создавать baseline при состоянии транзакции $current_status."; return 1 ;;
    esac
  fi
  [[ ! -e "$last_good_root" && ! -L "$last_good_root" && ! -e "$next_snapshot" && ! -L "$next_snapshot" ]] || {
    fail "Last-good уже существует; автоматическая перезапись запрещена."
    return 1
  }
  if [[ -n "$(find "$PLUGIN_ROOT_DIR" -type l -print -quit)" ]]; then
    fail "Plugin root содержит symlink; безопасный baseline не создан."
    return 1
  fi
  if [[ -d "$TELEGRAM_LIBEXEC_DIR" ]] &&
     [[ -n "$(find "$TELEGRAM_LIBEXEC_DIR" -type l -print -quit)" ]]; then
    fail "Host libexec содержит symlink; безопасный baseline не создан."
    return 1
  fi

  config_file="$PLUGIN_DATA_DIR/config.json"
  previous_generation="$(jq -er 'if has("config_generation") then .config_generation else "1" end | strings' "$config_file")" || return 1
  case "$previous_generation" in 1|1.1) ;; *) fail "Unsupported config generation: $previous_generation"; return 1 ;; esac

  if [[ -f "$PLUGIN_ROOT_DIR/build-manifest.json" && ! -L "$PLUGIN_ROOT_DIR/build-manifest.json" ]]; then
    previous_build_id="$(jq -er '.build_id | strings' "$PLUGIN_ROOT_DIR/build-manifest.json")" || return 1
    previous_release_id="$(jq -er '.release_id | strings' "$PLUGIN_ROOT_DIR/build-manifest.json")" || return 1
    local manifest_generation
    manifest_generation="$(jq -er '.config_generation | strings' "$PLUGIN_ROOT_DIR/build-manifest.json")" || return 1
    [[ "$manifest_generation" == "$previous_generation" ]] || {
      fail "Installed build manifest and config.json generations do not match."
      return 1
    }
  else
    previous_build_id="legacy-$(sha256sum "$PLUGIN_BIN" | awk '{print substr($1,1,24)}')"
    previous_release_id="$(jq -er '.version | strings' "$PLUGIN_ROOT_DIR/manifest.json" 2>/dev/null || printf 'legacy')"
  fi

  install -d -o root -g root -m 0700 "$(dirname "$last_good_root")" || return 1
  [[ ! -L "$(dirname "$last_good_root")" ]] || {
    fail "Last-good parent не должен быть symlink."
    return 1
  }
  mkdir -m 0700 "$next_snapshot" || return 1
  mkdir -m 0755 "$next_snapshot/plugin" "$next_snapshot/host" "$next_snapshot/host/systemd" || {
    rm -rf -- "$next_snapshot"
    return 1
  }
  if ! tar --exclude='./data' --exclude='./backup' --exclude='./plugin.log' \
      -C "$PLUGIN_ROOT_DIR" -cf - . | tar -C "$next_snapshot/plugin" -xf -; then
    rm -rf -- "$next_snapshot"
    fail "Не удалось сохранить текущий plugin package."
    return 1
  fi
  if [[ ! -f "$next_snapshot/plugin/build-manifest.json" ]]; then
    jq -n --arg build_id "$previous_build_id" --arg release_id "$previous_release_id" \
      --arg config_generation "$previous_generation" \
      '{format_version:1,build_id:$build_id,release_id:$release_id,config_generation:$config_generation,satellites:[]}' \
      >"$next_snapshot/plugin/build-manifest.json" || {
        rm -rf -- "$next_snapshot"
        return 1
      }
    chmod 0644 "$next_snapshot/plugin/build-manifest.json"
  fi
  # Bootstrap the independent recovery executable before the first
  # transactional update. The installed Rust Core must explicitly support this
  # mode; otherwise we refuse to create a baseline that cannot recover without
  # the replaceable plugin tree.
  if ! LUCX_PLUGIN_DATA="$PLUGIN_DATA_DIR" "$PLUGIN_BIN" --recover-rollback >/dev/null; then
    rm -rf -- "$next_snapshot"
    fail "Installed Rust Core binary does not support host-level rollback recovery."
    return 1
  fi
  install -d -o root -g root -m 0755 "$TELEGRAM_LIBEXEC_DIR" || {
    rm -rf -- "$next_snapshot"
    return 1
  }
  recovery_tmp="$TELEGRAM_LIBEXEC_DIR/.doh-health-monitor-recovery.$BASHPID"
  if ! install -o root -g root -m 0755 "$PLUGIN_BIN" "$recovery_tmp" ||
     ! mv -fT -- "$recovery_tmp" "$TELEGRAM_LIBEXEC_DIR/doh-health-monitor-recovery"; then
    rm -f -- "$recovery_tmp"
    rm -rf -- "$next_snapshot"
    fail "Не удалось атомарно опубликовать host-level recovery executable."
    return 1
  fi
  sync

  [[ -f "$PLUGIN_ROOT_DIR/scripts/plugin-management.sh" &&
     ! -L "$PLUGIN_ROOT_DIR/scripts/plugin-management.sh" ]] || {
    rm -rf -- "$next_snapshot"
    fail "Не найден безопасный plugin-management.sh для host-level autostart."
    return 1
  }
  management_script_tmp="$TELEGRAM_LIBEXEC_DIR/.plugin-management.sh.$BASHPID"
  if ! install -o root -g root -m 0755 "$PLUGIN_ROOT_DIR/scripts/plugin-management.sh" "$management_script_tmp" ||
     ! mv -fT -- "$management_script_tmp" "$TELEGRAM_LIBEXEC_DIR/plugin-management.sh"; then
    rm -f -- "$management_script_tmp"
    rm -rf -- "$next_snapshot"
    fail "Не удалось опубликовать host-level plugin-management.sh."
    return 1
  fi
  sync

  panel_unit_path="$SYSTEMD_UNIT_DIR/doh-health-monitor-panel-autostart.service"
  if [[ -e "$panel_unit_path" || -L "$panel_unit_path" ]]; then
    [[ -f "$panel_unit_path" && ! -L "$panel_unit_path" ]] || {
      rm -rf -- "$next_snapshot"
      fail "Panel API autostart unit должен быть обычным файлом."
      return 1
    }
    command -v systemctl >/dev/null 2>&1 || {
      rm -rf -- "$next_snapshot"
      fail "systemctl недоступен для обновления host-level autostart unit."
      return 1
    }
    panel_unit_tmp="$(mktemp "$SYSTEMD_UNIT_DIR/.doh-health-monitor-panel-autostart.XXXXXX")" || {
      rm -rf -- "$next_snapshot"
      return 1
    }
    render_panel_api_autostart "$TELEGRAM_LIBEXEC_DIR/plugin-management.sh" "$PLUGIN_DATA_DIR" x-ui.service >"$panel_unit_tmp"
    chown root:root "$panel_unit_tmp" && chmod 0644 "$panel_unit_tmp" &&
      mv -fT -- "$panel_unit_tmp" "$panel_unit_path" || {
        rm -f -- "$panel_unit_tmp"
        rm -rf -- "$next_snapshot"
        fail "Не удалось переключить Panel API autostart на host-level script."
        return 1
      }
    systemctl daemon-reload || {
      rm -rf -- "$next_snapshot"
      fail "systemctl daemon-reload не принял обновлённый host-level autostart unit."
      return 1
    }
    sync
  fi

  if [[ -d "$TELEGRAM_LIBEXEC_DIR" ]]; then
    cp -a "$TELEGRAM_LIBEXEC_DIR" "$next_snapshot/host/libexec" || {
      rm -rf -- "$next_snapshot"
      return 1
    }
  fi
  local unit
  for unit in \
    "$TELEGRAM_BOT_UNIT_NAME" \
    "$TELEGRAM_BROKER_UNIT_NAME" \
    "$TELEGRAM_CLEANUP_SERVICE_NAME" \
    "$TELEGRAM_CLEANUP_TIMER_NAME" \
    "doh-health-monitor-panel-autostart.service" \
    "$BACKUP_SERVICE_NAME" \
    "$BACKUP_TIMER_NAME"; do
    if [[ -f "$SYSTEMD_UNIT_DIR/$unit" && ! -L "$SYSTEMD_UNIT_DIR/$unit" ]]; then
      cp -a "$SYSTEMD_UNIT_DIR/$unit" "$next_snapshot/host/systemd/$unit" || {
        rm -rf -- "$next_snapshot"
        return 1
      }
    fi
  done
  chown -R root:root "$next_snapshot"
  chmod 0700 "$next_snapshot"
  mv -- "$next_snapshot" "$last_good_root" || {
    rm -rf -- "$next_snapshot"
    return 1
  }

  state_tmp="$(mktemp "$PLUGIN_DATA_DIR/.installed-state.XXXXXX")" || {
    rm -rf -- "$last_good_root"
    return 1
  }
  jq -n --arg build_id "$previous_build_id" --arg release_id "$previous_release_id" \
    --arg config_generation "$previous_generation" \
    '{installed_build_id:$build_id,release_id:$release_id,config_generation:$config_generation,satellites_build_id:null}' \
    >"$state_tmp" || {
      rm -f -- "$state_tmp"
      rm -rf -- "$last_good_root"
      return 1
    }
  chmod 0600 "$state_tmp" || {
    rm -f -- "$state_tmp"
    rm -rf -- "$last_good_root"
    return 1
  }
  chown root:root "$state_tmp" || {
    rm -f -- "$state_tmp"
    rm -rf -- "$last_good_root"
    return 1
  }
  mv -f -- "$state_tmp" "$PLUGIN_DATA_DIR/installed-state.json" || {
    rm -f -- "$state_tmp"
    rm -rf -- "$last_good_root"
    return 1
  }
  sync
  printf '[OK] First-update rollback baseline saved: %s (build=%s, config=%s).\n' \
    "$last_good_root" "$previous_build_id" "$previous_generation"
}

install_daily_backup_timer() {
  local backup_dir="$PLUGIN_ROOT_DIR/backup" service_tmp timer_tmp
  systemd_require_available || return 1
  [[ ! -L "$backup_dir" ]] || { fail "Каталог backup не должен быть symlink."; return 1; }
  [[ ! -L "$BACKUP_HELPER_PATH" &&
     ! -L "$SYSTEMD_UNIT_DIR/$BACKUP_SERVICE_NAME" &&
     ! -L "$SYSTEMD_UNIT_DIR/$BACKUP_TIMER_NAME" ]] || {
    fail "Backup helper и systemd units не должны быть symlink."
    return 1
  }
  [[ -r "$PLUGIN_ROOT_DIR/scripts/plugin-backup.sh" && -f "$PLUGIN_ROOT_DIR/scripts/plugin-backup.sh" ]] || {
    fail "Не найден scripts/plugin-backup.sh."
    return 1
  }
  install -d -o root -g root -m 0700 "$backup_dir" || return 1
  install -d -o root -g root -m 0755 "$TELEGRAM_LIBEXEC_DIR" || return 1
  install -o root -g root -m 0755 "$PLUGIN_ROOT_DIR/scripts/plugin-backup.sh" "$BACKUP_HELPER_PATH" || return 1

  service_tmp="$(mktemp)" || return 1
  timer_tmp="$(mktemp)" || { rm -f "$service_tmp"; return 1; }
  cat >"$service_tmp" <<EOF
[Unit]
Description=Create the daily DoH Health Monitor package archive
After=local-fs.target

[Service]
Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=$(systemd_quote "$BACKUP_HELPER_PATH") $(systemd_quote "$PLUGIN_ROOT_DIR")
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ReadOnlyPaths=$(systemd_quote "$PLUGIN_ROOT_DIR")
ReadWritePaths=$(systemd_quote "$backup_dir")
EOF
  cat >"$timer_tmp" <<EOF
[Unit]
Description=Daily DoH Health Monitor package backup

[Timer]
OnCalendar=*-*-* 03:00:00
Persistent=true
Unit=$BACKUP_SERVICE_NAME

[Install]
WantedBy=timers.target
EOF
  if ! install -o root -g root -m 0644 "$service_tmp" "$SYSTEMD_UNIT_DIR/$BACKUP_SERVICE_NAME" ||
     ! install -o root -g root -m 0644 "$timer_tmp" "$SYSTEMD_UNIT_DIR/$BACKUP_TIMER_NAME"; then
    rm -f "$service_tmp" "$timer_tmp"
    fail "Не удалось установить backup systemd units."
    return 1
  fi
  rm -f "$service_tmp" "$timer_tmp"
  systemctl daemon-reload || return 1
  systemctl enable --now "$BACKUP_TIMER_NAME" || return 1
  systemctl is-active --quiet "$BACKUP_TIMER_NAME" || {
    fail "Daily backup timer не перешёл в active."
    return 1
  }
  printf '[OK] Ежедневный архив включён: %s в 03:00, хранится одна последняя копия.\n' "$backup_dir"
}

pid_file_running_for_plugin() {
  local pid_file="$PLUGIN_DATA_DIR/doh-health-monitor.pid" pid actual expected
  [[ -s "$pid_file" ]] || return 1
  pid="$(cat "$pid_file" 2>/dev/null || true)"
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  actual="$(readlink -f "/proc/$pid/exe" 2>/dev/null || true)"
  expected="$(readlink -f "$PLUGIN_BIN" 2>/dev/null || true)"
  [[ -n "$expected" && "$actual" == "$expected" ]]
}

panel_cli() {
  local panel_dir
  panel_dir="$(dirname -- "$PANEL_CLI")"
  (cd -- "$panel_dir" && exec "$PANEL_CLI" "$@")
}

extract_panel_setting() {
  local key="$1" output="$2"
  sed -n "s/^${key}:[[:space:]]*//p" <<<"$output" | tail -n 1 | tr -d '\r'
}

panel_api_discover() {
  local panel_cwd settings listen_output port base_path listen_ip host scheme
  panel_cwd="$(detect_panel_cwd)" || return 1
  PANEL_CLI="$panel_cwd/x-ui"
  [[ -x "$PANEL_CLI" && -f "$PANEL_CLI" ]] || {
    fail "Не найден CLI панели: $PANEL_CLI"
    return 1
  }
  settings="$(panel_cli setting -show=true 2>/dev/null)" || {
    fail "Не удалось прочитать настройки LucX-UI через локальный CLI."
    return 1
  }
  listen_output="$(panel_cli setting -getListen=true 2>/dev/null)" || {
    fail "Не удалось прочитать адрес прослушивания LucX-UI."
    return 1
  }

  port="$(extract_panel_setting port "$settings")"
  base_path="$(extract_panel_setting webBasePath "$settings")"
  listen_ip="$(extract_panel_setting listenIP "$listen_output")"
  [[ "$port" =~ ^[0-9]{1,5}$ ]] && (( port >= 1 && port <= 65535 )) || {
    fail "CLI панели вернул некорректный порт; API URL не сформирован."
    return 1
  }

  case "$base_path" in
    ""|"/") base_path="" ;;
    *)
      [[ "$base_path" == /* ]] || base_path="/$base_path"
      base_path="${base_path%/}"
      [[ "$base_path" =~ ^/[A-Za-z0-9._~/-]+$ && ! "$base_path" =~ (^|/)\.\.?(/|$) ]] || {
        fail "webBasePath содержит неподдерживаемые символы; API URL не сформирован."
        return 1
      }
      ;;
  esac

  case "$listen_ip" in
    ""|"0.0.0.0") host="127.0.0.1" ;;
    "::"|"::0") host="::1" ;;
    *) host="$listen_ip" ;;
  esac
  if ! python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$host" >/dev/null 2>&1; then
    fail "LucX-UI listenIP не является IP-адресом; API-клиент отказывается отправлять admin-токен."
    return 1
  fi
  if [[ "$host" == *:* ]]; then host="[$host]"; fi

  if grep -Fq "Panel is secure with SSL" <<<"$settings"; then
    scheme="https"
    PANEL_API_INSECURE=1
  else
    scheme="http"
    PANEL_API_INSECURE=0
  fi
  PANEL_API_PORT="$port"
  if (( PANEL_API_HOST_OVERRIDE_ACTIVE == 1 )); then
    PANEL_API_HOST_HEADER="$PANEL_API_HOST_OVERRIDE"
  else
    PANEL_API_HOST_HEADER=""
    if [[ -s "$PLUGIN_DATA_DIR/panel-api-host" ]]; then
      PANEL_API_HOST_HEADER="$(head -c 254 "$PLUGIN_DATA_DIR/panel-api-host")"
    fi
  fi
  if [[ -n "$PANEL_API_HOST_HEADER" ]] && ! panel_api_host_valid "$PANEL_API_HOST_HEADER"; then
    fail "Файл panel-api-host содержит некорректный Host; поправьте его через пункт 7."
    return 1
  fi
  PANEL_API_BASE_URL="$scheme://$host:$port${base_path}/panel/api"
}

panel_api_host_valid() {
  local host="$1"
  (( ${#host} >= 1 && ${#host} <= 253 )) &&
    [[ "$host" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]]
}

panel_api_token_from_output() {
  sed -n 's/^[[:space:]]*apiToken:[[:space:]]*//p' <<<"$1" | tail -n 1 | tr -d '\r'
}

panel_api_json_success() {
  python3 -c 'import json,sys
try:
    value=json.load(sys.stdin)
except Exception:
    sys.exit(2)
sys.exit(0 if value.get("success") is True else 1)' <<<"$1"
}

panel_api_json_running() {
  python3 -c 'import json,sys
try:
    value=json.load(sys.stdin)
    obj=value.get("obj")
    running=obj.get("running") if isinstance(obj,dict) else None
except Exception:
    sys.exit(2)
if value.get("success") is not True or not isinstance(running,bool):
    sys.exit(2)
print("running" if running else "stopped")' <<<"$1"
}

panel_api_token_id_from_response() {
  python3 -c 'import json,sys
try:
    value=json.load(sys.stdin)
    rows=value.get("obj")
    if value.get("success") is not True or not isinstance(rows,list):
        sys.exit(2)
    matches=[row.get("id") for row in rows if isinstance(row,dict) and row.get("name")==sys.argv[1] and row.get("scope")=="admin"]
    if len(matches)!=1 or not isinstance(matches[0],int) or matches[0]<=0:
        sys.exit(2)
    print(matches[0])
except Exception:
    sys.exit(2)' "$PANEL_API_TOKEN_NAME" <<<"$1"
}

panel_api_begin() {
  local token_output token
  if (( PANEL_API_CLEANUP_TRAP_INSTALLED == 0 )); then
    trap 'panel_api_finish' EXIT
    PANEL_API_CLEANUP_TRAP_INSTALLED=1
  fi
  command -v curl >/dev/null 2>&1 || { fail "curl не найден."; return 1; }
  command -v python3 >/dev/null 2>&1 || { fail "python3 не найден; нужен стандартный JSON/IP parser."; return 1; }
  command -v flock >/dev/null 2>&1 || { fail "flock не найден."; return 1; }
  install -d -m 0755 /run/lock || return 1
  local previous_umask
  previous_umask="$(umask)"
  umask 077
  if ! exec {PANEL_API_LOCK_FD}>"$PANEL_API_LOCK_PATH"; then
    umask "$previous_umask"
    return 1
  fi
  umask "$previous_umask"
  chmod 0600 "$PANEL_API_LOCK_PATH" || return 1
  flock -x "$PANEL_API_LOCK_FD" || return 1

  if ! panel_api_discover; then
    panel_api_finish
    return 1
  fi

  # The panel CLI rotates only this reserved token name. Plaintext is held in
  # memory and a short-lived root-only curl config; it is never written to disk.
  token_output="$(panel_cli setting -getApiToken=true \
    -tokenName="$PANEL_API_TOKEN_NAME" -tokenScope=admin 2>&1)" || {
    fail "Не удалось выпустить временный admin API token через CLI панели."
    panel_api_finish
    return 1
  }
  # Mark the reserved slot active before parsing stdout. If CLI output changes,
  # cleanup still rotates the slot and invalidates any newly issued token.
  PANEL_API_TOKEN_ACTIVE=1
  token="$(panel_api_token_from_output "$token_output")"
  unset token_output
  [[ "$token" =~ ^[A-Za-z0-9_-]{32,128}$ ]] || {
    unset token
    fail "CLI панели не вернул ожидаемый API token; API-запрос не выполнялся."
    panel_api_finish
    return 1
  }
  PANEL_API_CURL_CONFIG="$(mktemp /run/doh-health-monitor-api.XXXXXX)" || {
    unset token
    fail "Не удалось создать временный curl config в /run."
    panel_api_finish
    return 1
  }
  chmod 0600 "$PANEL_API_CURL_CONFIG"
  printf 'header = "Authorization: Bearer %s"\n' "$token" >"$PANEL_API_CURL_CONFIG"
  unset token
}

panel_api_request() {
  local method="$1" route="$2" body="${3:-}"
  local -a args
  args=(--silent --show-error --fail --noproxy '*' --connect-timeout 3 --max-time 10
        --config "$PANEL_API_CURL_CONFIG" --request "$method"
        --url "$PANEL_API_BASE_URL$route" --header "Accept: application/json")
  if [[ -n "$PANEL_API_HOST_HEADER" ]]; then
    args+=(--header "Host: $PANEL_API_HOST_HEADER:$PANEL_API_PORT")
  fi
  if (( PANEL_API_INSECURE == 1 )); then args+=(--insecure); fi
  if [[ -n "$body" ]]; then
    args+=(--header "Content-Type: application/json" --data-binary "$body")
  fi
  PANEL_API_RESPONSE="$(curl -q "${args[@]}")"
}

panel_api_finish() {
  local token_id
  if (( PANEL_API_TOKEN_ACTIVE == 1 )); then
    if [[ -n "$PANEL_API_CURL_CONFIG" ]] &&
       panel_api_request GET "/setting/apiTokens" &&
       token_id="$(panel_api_token_id_from_response "$PANEL_API_RESPONSE" 2>/dev/null)"; then
      if panel_api_request POST "/setting/apiTokens/delete/$token_id" '{"expectedScope":"admin"}' &&
         panel_api_json_success "$PANEL_API_RESPONSE"; then
        PANEL_API_TOKEN_ACTIVE=0
      fi
    fi
    # If the API could not revoke the one-shot token, rotate the reserved slot
    # locally. This invalidates the token held by the temporary curl config.
    if (( PANEL_API_TOKEN_ACTIVE == 1 )) && [[ -n "$PANEL_CLI" && -x "$PANEL_CLI" ]]; then
      panel_cli setting -getApiToken=true \
        -tokenName="$PANEL_API_TOKEN_NAME" -tokenScope=admin >/dev/null 2>&1 || true
    fi
  fi
  [[ -z "$PANEL_API_CURL_CONFIG" ]] || rm -f -- "$PANEL_API_CURL_CONFIG"
  PANEL_API_CURL_CONFIG=""
  PANEL_API_TOKEN_ACTIVE=0
  if [[ -n "$PANEL_API_LOCK_FD" ]]; then
    flock -u "$PANEL_API_LOCK_FD" >/dev/null 2>&1 || true
    eval "exec ${PANEL_API_LOCK_FD}>&-" || true
    PANEL_API_LOCK_FD=""
  fi
}

panel_api_read_plugin_state() {
  panel_api_request GET "/plugins/$PLUGIN_ID/status" || return 1
  panel_api_json_running "$PANEL_API_RESPONSE"
}

panel_api_wait_plugin_state() {
  local expected="$1" attempts="${2:-20}" state i
  for ((i=0; i<attempts; i++)); do
    if state="$(panel_api_read_plugin_state 2>/dev/null)" && [[ "$state" == "$expected" ]]; then
      return 0
    fi
    sleep 1
  done
  return 1
}

panel_api_action() {
  local action="$1" expected state_before
  case "$action" in
    start|restart) expected="running" ;;
    stop) expected="stopped" ;;
    *) fail "Недопустимое действие API."; return 1 ;;
  esac
  panel_api_begin || return 1
  if ! state_before="$(panel_api_read_plugin_state)"; then
    fail "Не удалось определить текущее состояние плагина через API. Если у панели включён webDomain, настройте Host override в пункте 7."
    panel_api_finish
    return 1
  fi
  if ! remove_legacy_standalone_autostart; then
    panel_api_finish
    return 1
  fi
  if [[ "$state_before" == "stopped" ]] && pid_file_running_for_plugin; then
    fail "Обнаружен процесс плагина вне LucX-UI Plugin Manager. Остановите его через его текущий менеджер перед API-командой."
    panel_api_finish
    return 1
  fi
  if ! panel_api_request POST "/plugins/$PLUGIN_ID/$action" '{}'; then
    fail "LucX-UI API не принял команду $action для $PLUGIN_ID."
    panel_api_finish
    return 1
  fi
  if ! panel_api_json_success "$PANEL_API_RESPONSE"; then
    fail "LucX-UI API вернул success=false для команды $action."
    panel_api_finish
    return 1
  fi
  if ! panel_api_wait_plugin_state "$expected" 20; then
    fail "LucX-UI API принял $action, но ожидаемое состояние $expected не появилось."
    panel_api_finish
    return 1
  fi
  panel_api_finish
  printf '[OK] LucX-UI: %s; plugin %s.\n' "$action" "$expected"
}

configure_panel_api_host() {
  local host tmp state
  printf 'Введите webDomain панели без схемы и порта (пустая строка — убрать override): '
  if ! IFS= read -r host </dev/tty; then
    printf '\nВвод закрыт.\n'
    return 1
  fi
  if [[ -n "$host" ]] && ! panel_api_host_valid "$host"; then
    fail "Некорректный hostname. Разрешены DNS-имена и IPv4 без схемы, порта и пути."
    return 1
  fi

  # Dynamically scoped overrides let us validate the proposed Host header
  # against the live API before persisting it to the private data directory.
  local PANEL_API_HOST_OVERRIDE="$host"
  local PANEL_API_HOST_OVERRIDE_ACTIVE=1
  panel_api_begin || return 1
  if ! state="$(panel_api_read_plugin_state)"; then
    fail "Панель не приняла Host override. Проверьте точное значение webDomain и попробуйте ещё раз."
    panel_api_finish
    return 1
  fi
  panel_api_finish

  install -d -m 0700 "$PLUGIN_DATA_DIR" || return 1
  if [[ -z "$host" ]]; then
    rm -f -- "$PLUGIN_DATA_DIR/panel-api-host"
  else
    tmp="$(mktemp "$PLUGIN_DATA_DIR/.panel-api-host.XXXXXX")" || return 1
    chmod 0600 "$tmp"
    printf '%s\n' "$host" >"$tmp"
    mv -f -- "$tmp" "$PLUGIN_DATA_DIR/panel-api-host"
  fi
  printf '[OK] Host override сохранён; состояние плагина: %s.\n' "$state"
}

panel_api_show_status() {
  local state enabled
  panel_api_begin || return 1
  if ! state="$(panel_api_read_plugin_state)"; then
    fail "Не удалось получить статус плагина через LucX-UI API."
    panel_api_finish
    return 1
  fi
  enabled="$(systemctl is-enabled "$PANEL_AUTOSTART_SERVICE_NAME" 2>/dev/null || true)"
  printf '[INFO] Состояние плагина в LucX-UI: %s\n' "$state"
  printf '[INFO] Автозапуск через API при загрузке: %s\n' "${enabled:-disabled}"
  panel_api_finish
}

remove_legacy_standalone_autostart() {
  command -v systemctl >/dev/null 2>&1 || return 0
  systemctl disable --now "$SYSTEMD_TIMER_NAME" >/dev/null 2>&1 || true
  systemctl disable --now "$SYSTEMD_SERVICE_NAME" >/dev/null 2>&1 || true
  if systemctl is-active --quiet "$SYSTEMD_TIMER_NAME" ||
     systemctl is-active --quiet "$SYSTEMD_SERVICE_NAME"; then
    fail "Не удалось остановить старый standalone systemd manager; API-автозапуск не включён."
    return 1
  fi
  rm -f -- "$SYSTEMD_UNIT_DIR/$SYSTEMD_SERVICE_NAME" \
    "$SYSTEMD_UNIT_DIR/$SYSTEMD_HEALTHCHECK_SERVICE" \
    "$SYSTEMD_UNIT_DIR/$SYSTEMD_TIMER_NAME" \
    "$SYSTEMD_HEALTHCHECK_PATH"
  systemctl daemon-reload
}

install_panel_api_autostart() {
  local state unit_tmp panel_load script_path
  systemd_require_available || return 1
  [[ -x "$PLUGIN_BIN" && -f "$PLUGIN_BIN" ]] || {
    fail "Не найден исполняемый файл плагина: $PLUGIN_BIN"
    return 1
  }
  panel_load="$(systemctl show --property=LoadState --value x-ui.service 2>/dev/null || true)"
  [[ "$panel_load" == "loaded" ]] || {
    fail "Не найдена служба x-ui.service. Не удалось задать правильный порядок запуска API-autostart."
    return 1
  }

  panel_api_begin || return 1
  if ! state="$(panel_api_read_plugin_state)"; then
    fail "LucX-UI API недоступен или плагин не установлен в менеджере панели."
    panel_api_finish
    return 1
  fi
  if ! remove_legacy_standalone_autostart; then
    panel_api_finish
    return 1
  fi
  if [[ "$state" == "stopped" ]] && pid_file_running_for_plugin; then
    fail "Обнаружен работающий экземпляр вне менеджера LucX-UI. Остановите его вручную и повторите включение."
    panel_api_finish
    return 1
  fi

  if [[ "$state" != "running" ]]; then
    if ! panel_api_request POST "/plugins/$PLUGIN_ID/start" '{}' ||
       ! panel_api_json_success "$PANEL_API_RESPONSE" ||
       ! panel_api_wait_plugin_state running 20; then
      fail "Не удалось передать запуск плагина менеджеру LucX-UI."
      panel_api_finish
      return 1
    fi
  fi

  local script_source script_tmp
  script_source="$MANAGEMENT_SCRIPT_PATH"
  [[ -n "$script_source" && -f "$script_source" ]] || script_source="$PLUGIN_ROOT_DIR/scripts/plugin-management.sh"
  [[ -f "$script_source" && ! -L "$script_source" ]] || {
    fail "Не найден безопасный исходник plugin-management.sh для host-level autostart."
    panel_api_finish
    return 1
  }
  install -d -o root -g root -m 0755 "$TELEGRAM_LIBEXEC_DIR" || {
    panel_api_finish
    return 1
  }
  script_path="$TELEGRAM_LIBEXEC_DIR/plugin-management.sh"
  if [[ "$(readlink -f -- "$script_source" 2>/dev/null || true)" != "$(readlink -f -- "$script_path" 2>/dev/null || true)" ]]; then
    script_tmp="$TELEGRAM_LIBEXEC_DIR/.plugin-management.sh.$BASHPID"
    if ! install -o root -g root -m 0755 "$script_source" "$script_tmp" ||
       ! mv -fT -- "$script_tmp" "$script_path"; then
      rm -f -- "$script_tmp"
      fail "Не удалось атомарно опубликовать host-level plugin-management.sh."
      panel_api_finish
      return 1
    fi
    sync
  fi
  install -d -m 0755 "$SYSTEMD_UNIT_DIR"
  unit_tmp="$(mktemp)" || { panel_api_finish; return 1; }
  render_panel_api_autostart "$script_path" "$PLUGIN_DATA_DIR" x-ui.service >"$unit_tmp"
  if ! install -m 0644 "$unit_tmp" "$SYSTEMD_UNIT_DIR/$PANEL_AUTOSTART_SERVICE_NAME"; then
    rm -f "$unit_tmp"
    fail "Не удалось установить API-autostart systemd unit."
    panel_api_finish
    return 1
  fi
  rm -f "$unit_tmp"
  systemctl daemon-reload
  if ! systemctl enable "$PANEL_AUTOSTART_SERVICE_NAME"; then
    fail "Не удалось включить API-autostart unit."
    panel_api_finish
    return 1
  fi
  panel_api_finish
  printf '[OK] Автозапуск включён: при загрузке VPS скрипт вызовет LucX-UI API после x-ui.service.\n'
  printf '[INFO] Сам DNS-процесс остаётся под управлением Plugin Manager; кнопки Start/Stop в панели управляют им напрямую.\n'
}

disable_panel_api_autostart() {
  systemd_require_available || return 1
  systemctl disable --now "$PANEL_AUTOSTART_SERVICE_NAME" >/dev/null 2>&1 || true
  rm -f -- "$SYSTEMD_UNIT_DIR/$PANEL_AUTOSTART_SERVICE_NAME"
  systemctl daemon-reload
  systemctl reset-failed "$PANEL_AUTOSTART_SERVICE_NAME" >/dev/null 2>&1 || true
  printf '[OK] API-автозапуск отключён. Текущий процесс не останавливался; при необходимости нажмите Stop в панели.\n'
}

manage_panel_api_autostart() {
  local choice
  while true; do
    printf '\nLucX-UI API — управление DoH Health Monitor\n'
    printf '%s\n' '  1) Запустить через LucX-UI API'
    printf '%s\n' '  2) Остановить через LucX-UI API'
    printf '%s\n' '  3) Перезапустить через LucX-UI API'
    printf '%s\n' '  4) Включить автозапуск при загрузке VPS'
    printf '%s\n' '  5) Отключить автозапуск'
    printf '%s\n' '  6) Статус плагина и автозапуска'
    printf '%s\n' '  7) Настроить webDomain (Host) для API панели'
    printf '%s\n' '  0) Назад'
    printf 'Выберите действие: '
    if ! IFS= read -r choice </dev/tty; then
      printf '\nУправляющий терминал закрыт.\n'
      return 1
    fi
    case "$choice" in
      1) panel_api_action start || printf '[WARN] Не удалось запустить плагин через API.\n' >&2 ;;
      2) panel_api_action stop || printf '[WARN] Не удалось остановить плагин через API.\n' >&2 ;;
      3) panel_api_action restart || printf '[WARN] Не удалось перезапустить плагин через API.\n' >&2 ;;
      4) install_panel_api_autostart || printf '[WARN] Не удалось включить API-автозапуск.\n' >&2 ;;
      5) disable_panel_api_autostart || printf '[WARN] Не удалось отключить API-автозапуск.\n' >&2 ;;
      6) panel_api_show_status || printf '[WARN] Не удалось получить состояние через API.\n' >&2 ;;
      7) configure_panel_api_host || printf '[WARN] Не удалось настроить Host для API панели.\n' >&2 ;;
      0) return 0 ;;
      *) printf 'Неизвестный пункт меню.\n' ;;
    esac
  done
}

panel_api_start_on_boot() {
  local state i update_status="" update_phase="" recovery_executable=""
  if [[ -e "$PLUGIN_DATA_DIR/update-state.json" ]]; then
    update_status="$(jq -er '.status | strings' "$PLUGIN_DATA_DIR/update-state.json" 2>/dev/null)" || {
      fail "Транзакционное состояние отсутствует или повреждено; обычный Start заблокирован."
      return 1
    }
    update_phase="$(jq -er '.phase | strings' "$PLUGIN_DATA_DIR/update-state.json" 2>/dev/null)" || {
      fail "Фаза транзакции отсутствует или повреждена; обычный Start заблокирован."
      return 1
    }
    case "$update_status" in
      committed|rolled_back) ;;
      rollback_failed)
        fail "Предыдущий rollback завершился ошибкой; требуется ручная диагностика."
        return 1
        ;;
      starting)
        # Keep the one durable readiness retry in startup_gate(). Calling the
        # external helper here would consume the wrong phase and could turn
        # the permitted retry into an immediate rollback.
        if [[ "$update_phase" == "readiness_pending" ]]; then
          :
        else
          recovery_executable="$TELEGRAM_LIBEXEC_DIR/doh-health-monitor-recovery"
          [[ -f "$recovery_executable" && -x "$recovery_executable" ]] || {
            fail "Нет host-level recovery executable; обычный Start заблокирован."
            return 1
          }
          LUCX_PLUGIN_DATA="$PLUGIN_DATA_DIR" "$recovery_executable" --recover-rollback || {
            fail "Внешнее восстановление транзакции не удалось; запуск через Panel API заблокирован."
            return 1
          }
        fi
        ;;
      update_pending|satellites_stopped|satellites_installed|config_backup_created|migration_applied|rollback_pending)
        recovery_executable="$TELEGRAM_LIBEXEC_DIR/doh-health-monitor-recovery"
        [[ -f "$recovery_executable" && -x "$recovery_executable" ]] || {
          fail "Нет host-level recovery executable; обычный Start заблокирован."
          return 1
        }
        LUCX_PLUGIN_DATA="$PLUGIN_DATA_DIR" "$recovery_executable" --recover-rollback || {
          fail "Внешнее восстановление транзакции не удалось; запуск через Panel API заблокирован."
          return 1
        }
        ;;
      *)
        fail "Неизвестное состояние транзакции: $update_status; обычный Start заблокирован."
        return 1
        ;;
    esac
  fi
  if [[ ! -r "$PLUGIN_DATA_DIR/config.json" ]] ||
     ! jq -e '.initialized == true' "$PLUGIN_DATA_DIR/config.json" >/dev/null 2>&1; then
    printf '[INFO] Автозапуск пропущен: плагин ещё не инициализирован через dhm.\n'
    return 0
  fi
  panel_api_begin || return 1
  state=""
  # x-ui.service is ordered before this oneshot; tolerate a delayed listener
  # or DB/API initialization after the unit reaches active.
  for ((i=0; i<60; i++)); do
    if state="$(panel_api_read_plugin_state 2>/dev/null)"; then
      break
    fi
    sleep 2
  done
  if [[ -z "$state" ]]; then
    fail "LucX-UI API не стал доступен в течение 120 секунд; plugin не запускался."
    panel_api_finish
    return 1
  fi
  if [[ "$state" == "stopped" ]]; then
    if ! panel_api_request POST "/plugins/$PLUGIN_ID/start" '{}' ||
       ! panel_api_json_success "$PANEL_API_RESPONSE" ||
       ! panel_api_wait_plugin_state running 20; then
      fail "LucX-UI API не смог запустить $PLUGIN_ID после загрузки VPS."
      panel_api_finish
      return 1
    fi
  fi
  panel_api_finish
  printf '[OK] DoH Health Monitor запущен через LucX-UI Plugin Manager API.\n'
}

close_pipe_fd() {
  local fd="$1"
  if [[ "$fd" =~ ^[0-9]+$ ]]; then
    eval "exec ${fd}>&-" || true
  fi
}

stop_web_ui() {
  if [[ -n "$WEB_WRITE_FD" ]]; then
    close_pipe_fd "$WEB_WRITE_FD"
    WEB_WRITE_FD=""
  fi
  if [[ -n "$WEB_CHILD_PID" ]]; then
    local rc=0
    if wait "$WEB_CHILD_PID"; then
      rc=0
    else
      rc=$?
    fi
    if (( rc != 0 )); then
      printf '[WARN] Процесс Web UI завершился с кодом %d.\n' "$rc" >&2
    fi
    WEB_CHILD_PID=""
  fi
  if [[ -n "$WEB_READ_FD" ]]; then
    close_pipe_fd "$WEB_READ_FD"
    WEB_READ_FD=""
  fi
}

run_web_ui() {
  local ready remote_port bootstrap_token server_address tunnel_user tunnel_command read_status extra
  printf 'Запуск отдельного процесса Web UI...\n'
  coproc WEB_UI { LUCX_PLUGIN_DATA="$PLUGIN_DATA_DIR" "$PLUGIN_BIN" web; }
  WEB_CHILD_PID="$WEB_UI_PID"
  WEB_READ_FD="${WEB_UI[0]}"
  WEB_WRITE_FD="${WEB_UI[1]}"

  if ! IFS= read -r -t 10 ready <&"$WEB_READ_FD"; then
    fail "Web UI не сообщил о готовности за 10 секунд или завершился при запуске."
    stop_web_ui
    return 1
  fi
  if ! remote_port="$(parse_web_ui_ready_port "$ready")" || ! bootstrap_token="$(parse_web_ui_ready_token "$ready")"; then
    fail "Web UI вернул некорректный readiness-ответ: $ready"
    stop_web_ui
    return 1
  fi
  if ! server_address="$(resolve_server_address)"; then
    stop_web_ui
    fail "Не удалось получить адрес SSH-сервера для команды туннеля."
    return 1
  fi
  if ! tunnel_user="$(resolve_ssh_tunnel_user)"; then
    stop_web_ui
    return 1
  fi
  if ! tunnel_command="$(build_ssh_tunnel_command 19876 "$remote_port" "$tunnel_user" "$server_address")"; then
    stop_web_ui
    fail "Не удалось сформировать безопасную SSH-команду туннеля."
    return 1
  fi

  printf '\n[OK] Web UI слушает только 127.0.0.1:%s.\n' "$remote_port"
  printf '\nНа Windows откройте отдельный PowerShell и выполните:\n'
  printf '%s\n' "$tunnel_command"
  printf 'Затем откройте в браузере: http://127.0.0.1:19876/?token=%s\n' "$bootstrap_token"
  printf 'Если локальный порт 19876 занят, замените его в SSH-команде и URL браузера на один и тот же свободный порт. Удалённый порт %s не меняйте.\n' "$remote_port"
  printf 'Оставьте открытыми эту SSH-сессию и отдельную SSH-сессию туннеля.\n'
  printf 'Нажмите Enter здесь, чтобы остановить Web UI и вернуться в меню.\n'

  while true; do
    if IFS= read -r -t 1 extra <&"$WEB_READ_FD"; then
      printf '[WARN] Неожиданный дополнительный вывод Web UI; останавливаю процесс.\n' >&2
      break
    else
      read_status=$?
      if (( read_status != 142 )); then
        printf '[WARN] Процесс Web UI завершился до команды остановки.\n' >&2
        break
      fi
    fi
    if IFS= read -r -t 0.1 _ </dev/tty; then
      break
    else
      read_status=$?
      if (( read_status != 142 )); then
        printf '\nУправляющий терминал закрыт; останавливаю Web UI.\n'
        break
      fi
    fi
  done
  stop_web_ui
  printf 'Web UI остановлен.\n'
}

run_feature_cli() {
  LUCX_PLUGIN_DATA="$PLUGIN_DATA_DIR" "$PLUGIN_BIN" features "$@"
}

manage_smart_features() {
  local choice
  while true; do
    printf '\nSmart Hosts — управление\n'
    printf '%s\n' '  1) Показать статус DNS-подсистемы и Smart Hosts'
    printf '%s\n' '  2) Включить Smart Hosts'
    printf '%s\n' '  3) Отключить Smart Hosts'
    printf '%s\n' '  0) Назад'
    printf 'Выберите действие: '
    if ! IFS= read -r choice </dev/tty; then
      printf '\nУправляющий терминал закрыт.\n'
      return 1
    fi
    case "$choice" in
      1) run_feature_cli status || printf '[WARN] Не удалось получить статус DNS-подсистемы / Smart Hosts.\n' >&2 ;;
      2) run_feature_cli smart-hosts enable || printf '[WARN] Не удалось включить Smart Hosts.\n' >&2 ;;
      3) run_feature_cli smart-hosts disable || printf '[WARN] Не удалось отключить Smart Hosts.\n' >&2 ;;
      0) return 0 ;;
      *) printf 'Неизвестный пункт меню.\n' ;;
    esac
  done
}


telegram_bot_add_package() {
  local package="$1" existing
  for existing in "${TELEGRAM_PACKAGES[@]:-}"; do
    [[ "$existing" == "$package" ]] && return 0
  done
  TELEGRAM_PACKAGES+=("$package")
}

telegram_bot_dependency_preflight() {
  local distro="" package_manager="" missing=0 command_name cert_bundle=""
  local -a TELEGRAM_PACKAGES=()
  TELEGRAM_NEED_CURL=0
  TELEGRAM_NEED_PYTHON=0
  TELEGRAM_NEED_SHADOW=0
  TELEGRAM_NEED_COREUTILS=0
  TELEGRAM_NEED_UTIL_LINUX=0
  TELEGRAM_NEED_CA=0
  TELEGRAM_NEED_AWK=0
  TELEGRAM_NEED_GREP=0
  TELEGRAM_NEED_SED=0
  TELEGRAM_CA_BUNDLE_FOUND=0
  systemd_require_available || return 1
  for command_name in curl python3 getent groupadd useradd usermod userdel groupdel install flock stat mktemp id awk grep sed tail head tr readlink dirname basename mkdir rm chmod chown mv; do
    if ! command -v "$command_name" >/dev/null 2>&1; then
      missing=1
      case "$command_name" in
        curl) TELEGRAM_NEED_CURL=1 ;;
        python3) TELEGRAM_NEED_PYTHON=1 ;;
        getent|groupadd|useradd|usermod|userdel|groupdel) TELEGRAM_NEED_SHADOW=1 ;;
        install|stat|mktemp|id|tail|head|tr|readlink|dirname|basename|mkdir|rm|chmod|chown|mv) TELEGRAM_NEED_COREUTILS=1 ;;
        awk) TELEGRAM_NEED_AWK=1 ;;
        grep) TELEGRAM_NEED_GREP=1 ;;
        sed) TELEGRAM_NEED_SED=1 ;;
        flock) TELEGRAM_NEED_UTIL_LINUX=1 ;;
      esac
    fi
  done
  for cert_bundle in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
    if [[ -s "$cert_bundle" ]]; then TELEGRAM_CA_BUNDLE_FOUND=1; break; fi
  done
  if [[ "${TELEGRAM_CA_BUNDLE_FOUND:-0}" != 1 ]]; then
    missing=1
    TELEGRAM_NEED_CA=1
  fi
  if (( missing == 0 )); then
    printf '[OK] Все системные зависимости Telegram Bot и broker уже установлены.\n'
    return 0
  fi
  [[ -r /etc/os-release ]] || { fail "Не удалось определить дистрибутив; установка зависимостей отменена."; return 1; }
  # shellcheck disable=SC1091
  . /etc/os-release
  distro="${ID:-}"
  case "$distro" in
    debian|ubuntu|linuxmint|pop)
      package_manager="apt-get"
      command -v apt-get >/dev/null 2>&1 || { fail "apt-get не найден."; return 1; }
      [[ "${TELEGRAM_NEED_CURL:-0}" == 1 ]] && telegram_bot_add_package curl
      [[ "${TELEGRAM_NEED_PYTHON:-0}" == 1 ]] && telegram_bot_add_package python3
      [[ "${TELEGRAM_NEED_SHADOW:-0}" == 1 ]] && telegram_bot_add_package passwd
      [[ "${TELEGRAM_NEED_COREUTILS:-0}" == 1 ]] && telegram_bot_add_package coreutils
      [[ "${TELEGRAM_NEED_UTIL_LINUX:-0}" == 1 ]] && telegram_bot_add_package util-linux
      [[ "${TELEGRAM_NEED_CA:-0}" == 1 ]] && telegram_bot_add_package ca-certificates
      [[ "${TELEGRAM_NEED_AWK:-0}" == 1 ]] && telegram_bot_add_package mawk
      [[ "${TELEGRAM_NEED_GREP:-0}" == 1 ]] && telegram_bot_add_package grep
      [[ "${TELEGRAM_NEED_SED:-0}" == 1 ]] && telegram_bot_add_package sed
      ;;
    rhel|fedora|centos|rocky|almalinux|ol)
      if command -v dnf >/dev/null 2>&1; then package_manager="dnf"
      elif command -v yum >/dev/null 2>&1; then package_manager="yum"
      else fail "Не найден dnf/yum."; return 1; fi
      [[ "${TELEGRAM_NEED_CURL:-0}" == 1 ]] && telegram_bot_add_package curl
      [[ "${TELEGRAM_NEED_PYTHON:-0}" == 1 ]] && telegram_bot_add_package python3
      [[ "${TELEGRAM_NEED_SHADOW:-0}" == 1 ]] && telegram_bot_add_package shadow-utils
      [[ "${TELEGRAM_NEED_COREUTILS:-0}" == 1 ]] && telegram_bot_add_package coreutils
      [[ "${TELEGRAM_NEED_UTIL_LINUX:-0}" == 1 ]] && telegram_bot_add_package util-linux
      [[ "${TELEGRAM_NEED_CA:-0}" == 1 ]] && telegram_bot_add_package ca-certificates
      [[ "${TELEGRAM_NEED_AWK:-0}" == 1 ]] && telegram_bot_add_package gawk
      [[ "${TELEGRAM_NEED_GREP:-0}" == 1 ]] && telegram_bot_add_package grep
      [[ "${TELEGRAM_NEED_SED:-0}" == 1 ]] && telegram_bot_add_package sed
      ;;
    alpine)
      package_manager="apk"
      command -v apk >/dev/null 2>&1 || { fail "apk не найден."; return 1; }
      [[ "${TELEGRAM_NEED_CURL:-0}" == 1 ]] && telegram_bot_add_package curl
      [[ "${TELEGRAM_NEED_PYTHON:-0}" == 1 ]] && telegram_bot_add_package python3
      [[ "${TELEGRAM_NEED_SHADOW:-0}" == 1 ]] && telegram_bot_add_package shadow
      [[ "${TELEGRAM_NEED_COREUTILS:-0}" == 1 ]] && telegram_bot_add_package coreutils
      [[ "${TELEGRAM_NEED_UTIL_LINUX:-0}" == 1 ]] && telegram_bot_add_package util-linux
      [[ "${TELEGRAM_NEED_CA:-0}" == 1 ]] && telegram_bot_add_package ca-certificates
      [[ "${TELEGRAM_NEED_AWK:-0}" == 1 ]] && telegram_bot_add_package gawk
      [[ "${TELEGRAM_NEED_GREP:-0}" == 1 ]] && telegram_bot_add_package grep
      [[ "${TELEGRAM_NEED_SED:-0}" == 1 ]] && telegram_bot_add_package sed
      ;; 
    *) fail "Автоматическая установка зависимостей не настроена для '$distro'."; return 1 ;;
  esac
  if (( ${#TELEGRAM_PACKAGES[@]} > 0 )); then
    printf '[INFO] Устанавливаются только недостающие пакеты: %s\n' "${TELEGRAM_PACKAGES[*]}"
    case "$package_manager" in
      apt-get)
        apt-get update || { fail "Не удалось обновить индекс apt."; return 1; }
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${TELEGRAM_PACKAGES[@]}" || {
          fail "Не удалось установить системные зависимости."; return 1; }
        ;;
      dnf|yum) "$package_manager" install -y "${TELEGRAM_PACKAGES[@]}" || { fail "Не удалось установить системные зависимости."; return 1; } ;;
      apk) apk add --no-cache "${TELEGRAM_PACKAGES[@]}" || { fail "Не удалось установить системные зависимости."; return 1; } ;;
    esac
  fi
  for command_name in curl python3 getent groupadd useradd usermod userdel groupdel install flock stat mktemp id awk grep sed tail head tr readlink dirname basename mkdir rm chmod chown mv; do
    command -v "$command_name" >/dev/null 2>&1 || { fail "После установки отсутствует команда $command_name."; return 1; }
  done
  for cert_bundle in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
    [[ -s "$cert_bundle" ]] && return 0
  done
  fail "После установки не найден системный CA bundle для HTTPS."
}

telegram_bot_validate_artifacts() {
  local file
  local -a required=(
    "$PLUGIN_ROOT_DIR/bin/doh-health-monitor-telegram-bot"
    "$PLUGIN_ROOT_DIR/bin/doh-health-monitor-management-broker"
    "$PLUGIN_ROOT_DIR/scripts/telegram-bot-cleanup.sh"
    "$PLUGIN_ROOT_DIR/scripts/plugin-management.sh"
  )
  for file in "${required[@]}"; do
    [[ -f "$file" ]] || { fail "В ZIP отсутствует $file. Переустановите архив с полной поставкой Telegram Bot."; return 1; }
  done
  [[ -x "$PLUGIN_ROOT_DIR/bin/doh-health-monitor-telegram-bot" ]] || { fail "Telegram Bot binary не исполняемый."; return 1; }
  [[ -x "$PLUGIN_ROOT_DIR/bin/doh-health-monitor-management-broker" ]] || { fail "Management broker binary не исполняемый."; return 1; }
  [[ -x "$PLUGIN_ROOT_DIR/scripts/telegram-bot-cleanup.sh" ]] || { fail "Cleanup helper не исполняемый."; return 1; }
}

telegram_bot_detect_plugin_identity() {
  local data_uid data_gid binary_mode data_mode plugin_root_uid plugin_root_mode
  [[ ! -L "$PLUGIN_ROOT_DIR" && -d "$PLUGIN_ROOT_DIR" &&
     ! -L "$PLUGIN_BIN" && ! -L "$PLUGIN_DATA_DIR" && -f "$PLUGIN_BIN" && -d "$PLUGIN_DATA_DIR" ]] || {
    fail "DNS binary и plugin data должны быть обычными файлами/каталогами, не symlink."; return 1; }
  TELEGRAM_PLUGIN_UID="$(stat -c '%u' "$PLUGIN_BIN")" || return 1
  TELEGRAM_PLUGIN_GID="$(stat -c '%g' "$PLUGIN_BIN")" || return 1
  data_uid="$(stat -c '%u' "$PLUGIN_DATA_DIR")" || return 1
  data_gid="$(stat -c '%g' "$PLUGIN_DATA_DIR")" || return 1
  binary_mode="$(stat -c '%a' "$PLUGIN_BIN")" || return 1
  data_mode="$(stat -c '%a' "$PLUGIN_DATA_DIR")" || return 1
  plugin_root_uid="$(stat -c '%u' "$PLUGIN_ROOT_DIR")" || return 1
  plugin_root_mode="$(stat -c '%a' "$PLUGIN_ROOT_DIR")" || return 1
  [[ "$plugin_root_uid" == 0 ]] || {
    fail "Каталог плагина должен принадлежать root, чтобы sidecar не мог подменить telegram-bot.env."; return 1; }
  (( (8#$plugin_root_mode & 0022) == 0 )) || {
    fail "Каталог плагина доступен на запись группе/остальным; защищённый telegram-bot.env создать нельзя."; return 1; }
  [[ "$TELEGRAM_PLUGIN_UID" == 0 && "$TELEGRAM_PLUGIN_GID" == 0 ]] || {
    fail "DNS binary должен принадлежать root:root для root-based plugin runtime."; return 1; }
  [[ "$data_uid" == 0 && "$data_gid" == 0 ]] || {
    fail "Plugin data должен принадлежать root:root для root-based plugin runtime."; return 1; }
  (( (8#$binary_mode & 0022) == 0 && (8#$data_mode & 0022) == 0 )) || {
    fail "DNS binary или plugin data доступны на запись группе/остальным; исправьте права."; return 1; }
}

telegram_bot_ensure_accounts() {
  local passwd_line passwd_gid passwd_home passwd_shell nologin
  if getent group "$TELEGRAM_MANAGEMENT_GROUP" >/dev/null; then
    TELEGRAM_CREATED_MANAGEMENT_GROUP=0
  else
    groupadd --system "$TELEGRAM_MANAGEMENT_GROUP" || { fail "Не удалось создать группу broker."; return 1; }
    TELEGRAM_CREATED_MANAGEMENT_GROUP=1
  fi
  if getent group "$TELEGRAM_BOT_GROUP" >/dev/null; then
    TELEGRAM_CREATED_BOT_GROUP=0
  else
    groupadd --system "$TELEGRAM_BOT_GROUP" || { fail "Не удалось создать группу bot."; return 1; }
    TELEGRAM_CREATED_BOT_GROUP=1
  fi
  TELEGRAM_BOT_GID="$(getent group "$TELEGRAM_BOT_GROUP" | awk -F: '{print $3}')"
  TELEGRAM_MANAGEMENT_GID="$(getent group "$TELEGRAM_MANAGEMENT_GROUP" | awk -F: '{print $3}')"
  [[ "$TELEGRAM_BOT_GID" =~ ^[0-9]+$ && "$TELEGRAM_MANAGEMENT_GID" =~ ^[0-9]+$ ]] || {
    fail "Не удалось определить GID системных групп."; return 1; }
  if passwd_line="$(getent passwd "$TELEGRAM_BOT_USER")"; then
    IFS=: read -r _ _ _ passwd_gid _ passwd_home passwd_shell <<< "$passwd_line"
    [[ "$passwd_gid" == "$TELEGRAM_BOT_GID" && "$passwd_home" == "/nonexistent" &&
       ( "$passwd_shell" == */nologin || "$passwd_shell" == */false ) ]] || {
      fail "Существующий пользователь $TELEGRAM_BOT_USER не соответствует ожидаемой системной учётной записи."; return 1; }
    TELEGRAM_CREATED_BOT_USER=0
  else
    nologin="$(command -v nologin 2>/dev/null || true)"
    [[ -n "$nologin" ]] || nologin="/usr/sbin/nologin"
    useradd --system --no-create-home --gid "$TELEGRAM_BOT_GROUP" --groups "$TELEGRAM_MANAGEMENT_GROUP" \
      --home-dir /nonexistent --shell "$nologin" "$TELEGRAM_BOT_USER" || {
      fail "Не удалось создать системного пользователя Telegram Bot."; return 1; }
    TELEGRAM_CREATED_BOT_USER=1
  fi
  TELEGRAM_BOT_UID="$(id -u "$TELEGRAM_BOT_USER")"
  [[ "$TELEGRAM_BOT_UID" =~ ^[1-9][0-9]*$ && "$TELEGRAM_BOT_UID" != "$TELEGRAM_PLUGIN_UID" ]] || {
    fail "UID Telegram Bot некорректен или совпадает с UID sidecar."; return 1; }
}

telegram_bot_prompt_credentials() {
  local token="" token_confirm="" allowlist="" config_file="$PLUGIN_ROOT_DIR/telegram-bot.env" temp_file=""
  [[ ! -L "$PLUGIN_ROOT_DIR" && ! -L "$config_file" ]] || {
    fail "Telegram bot config не должен находиться по символической ссылке."; return 1; }
  printf 'Введите отдельный Telegram Bot Token (ввод скрыт): ' >/dev/tty
  IFS= read -r -s token </dev/tty || return 1
  printf '\nПовторите Token для проверки (ввод скрыт): ' >/dev/tty
  IFS= read -r -s token_confirm </dev/tty || return 1
  printf '\n' >/dev/tty
  if [[ "$token" != "$token_confirm" || ! "$token" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{10,}$ || ${#token} -gt 200 ]]; then
    unset token token_confirm
    fail "Token пуст, имеет неверный формат или значения не совпадают."
    return 1
  fi
  printf 'Введите разрешённые Telegram user ID через запятую: ' >/dev/tty
  IFS= read -r allowlist </dev/tty || { unset token token_confirm; return 1; }
  if ! python3 - "$allowlist" <<'PY'
import sys
parts = [part.strip() for part in sys.argv[1].split(",")]
if not parts or any(not part.isascii() or not part.isdigit() for part in parts):
    raise SystemExit(1)
values = [int(part) for part in parts]
if any(value <= 0 or value > 2**64 - 1 for value in values):
    raise SystemExit(1)
PY
  then
    unset token token_confirm
    fail "Allowlist должен содержать только положительные числовые Telegram user ID."
    return 1
  fi
  temp_file="$(mktemp "$PLUGIN_ROOT_DIR/.telegram-bot.env.XXXXXX")" || { unset token token_confirm; return 1; }
  if ! printf 'DOH_TELEGRAM_BOT_TOKEN=%s\nDOH_TELEGRAM_ALLOWED_USER_IDS=%s\n' "$token" "$allowlist" >"$temp_file"; then
    rm -f -- "$temp_file"
    unset token token_confirm
    fail "Не удалось записать временную конфигурацию Telegram Bot."
    return 1
  fi
  unset token token_confirm
  chown root:"$TELEGRAM_BOT_GROUP" "$temp_file" &&
    chmod 0640 "$temp_file" &&
    mv -f -- "$temp_file" "$config_file" || {
      rm -f -- "$temp_file"
      fail "Не удалось безопасно установить telegram-bot.env."
      return 1
    }
  printf '[OK] Token и allowlist сохранены в %s с правами root:%s 0640.\n' "$config_file" "$TELEGRAM_BOT_GROUP"
}

telegram_bot_validate_config() {
  local config_file="$PLUGIN_ROOT_DIR/telegram-bot.env"
  [[ ! -L "$PLUGIN_ROOT_DIR" && ! -L "$config_file" && -f "$config_file" ]] || {
    fail "Не найден обычный файл telegram-bot.env в корне плагина; используйте пункт настройки."; return 1; }
  [[ "$(stat -c '%u:%g:%a' "$config_file")" == "0:$TELEGRAM_BOT_GID:640" ]] || {
    fail "telegram-bot.env должен иметь owner/group/mode root:$TELEGRAM_BOT_GROUP 0640."; return 1; }
  if ! python3 - "$config_file" <<'PY'
import re, stat, sys
path = sys.argv[1]
st = __import__("os").lstat(path)
if not stat.S_ISREG(st.st_mode) or st.st_size > 16 * 1024:
    raise SystemExit(1)
values = {}
with open(path, "r", encoding="utf-8") as stream:
    for raw in stream:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise SystemExit(1)
        key, value = (part.strip() for part in line.split("=", 1))
        if key not in ("DOH_TELEGRAM_BOT_TOKEN", "DOH_TELEGRAM_ALLOWED_USER_IDS") or key in values or not value:
            raise SystemExit(1)
        values[key] = value
if not re.fullmatch(r"[0-9]{5,}:[A-Za-z0-9_-]{10,}", values.get("DOH_TELEGRAM_BOT_TOKEN", "")):
    raise SystemExit(1)
parts = [part.strip() for part in values.get("DOH_TELEGRAM_ALLOWED_USER_IDS", "").split(",")]
if not parts or any(not part.isascii() or not part.isdigit() or int(part) <= 0 or int(part) > 2**64-1 for part in parts):
    raise SystemExit(1)
PY
  then
    fail "telegram-bot.env имеет неверный формат или содержит недопустимые параметры."
    return 1
  fi
}

# Generate the four host-level systemd units here; no unit templates are shipped in the ZIP.
telegram_bot_write_unit_files() {
  local libexec="$TELEGRAM_LIBEXEC_DIR"
  local bot_unit="$1" broker_unit="$2" cleanup_unit="$3" cleanup_timer="$4"
  local bot_config="$PLUGIN_ROOT_DIR/telegram-bot.env"

  cat >"$bot_unit" <<EOF
[Unit]
Description=DoH Health Monitor Telegram Bot
Wants=network-online.target
Wants=$TELEGRAM_BROKER_UNIT_NAME
After=network-online.target $TELEGRAM_BROKER_UNIT_NAME

[Service]
Type=simple
User=$TELEGRAM_BOT_USER
Group=$TELEGRAM_BOT_GROUP
SupplementaryGroups=$TELEGRAM_MANAGEMENT_GROUP
RuntimeDirectory=doh-health-monitor-telegram-bot
RuntimeDirectoryMode=0700
StateDirectory=doh-health-monitor-telegram-bot
StateDirectoryMode=0700
Environment=DOH_TELEGRAM_BOT_STATE_FILE=/var/lib/doh-health-monitor-telegram-bot/update-offset
UnsetEnvironment=HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
BindReadOnlyPaths=$(systemd_quote "$bot_config:/run/doh-health-monitor-telegram-bot/bot.env")
Environment=$(systemd_quote "DOH_TELEGRAM_BOT_CONFIG=/run/doh-health-monitor-telegram-bot/bot.env")
Environment=DOH_MANAGEMENT_SOCKET=/run/doh-health-monitor/management.sock
ExecStart=$(systemd_quote "$libexec/doh-health-monitor-telegram-bot")
Restart=on-failure
RestartSec=5s
TimeoutStopSec=15s
LimitCORE=0
UMask=0077

NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
MemoryDenyWriteExecute=true
RemoveIPC=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallArchitectures=native
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
EOF

  cat >"$broker_unit" <<EOF
[Unit]
Description=DoH Health Monitor Management Broker
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=$TELEGRAM_MANAGEMENT_GROUP
RuntimeDirectory=doh-health-monitor
RuntimeDirectoryMode=0750
Environment=$(systemd_quote "LUCX_PLUGIN_DATA=$PLUGIN_DATA_DIR")
ExecStart=$(systemd_quote "$libexec/doh-health-monitor-management-broker") --socket /run/doh-health-monitor/management.sock --plugin-management $(systemd_quote "$libexec/plugin-management.sh") --plugin-binary $(systemd_quote "$PLUGIN_BIN") --plugin-data $(systemd_quote "$PLUGIN_DATA_DIR") --plugin-uid $TELEGRAM_PLUGIN_UID --plugin-gid $TELEGRAM_PLUGIN_GID --allowed-uid $TELEGRAM_BOT_UID --socket-gid $TELEGRAM_MANAGEMENT_GID
Restart=on-failure
RestartSec=3s
TimeoutStopSec=15s
UMask=0007
LimitCORE=0

NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
LockPersonality=true
MemoryDenyWriteExecute=true
RemoveIPC=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallArchitectures=native
CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_CHOWN CAP_SETGID CAP_SETUID
AmbientCapabilities=
ReadWritePaths=$(systemd_quote "$PLUGIN_DATA_DIR") /run/doh-health-monitor /run/lock

[Install]
WantedBy=multi-user.target
EOF

  cat >"$cleanup_unit" <<EOF
[Unit]
Description=Remove DoH Health Monitor Telegram services after plugin uninstall
After=local-fs.target

[Service]
Type=oneshot
ExecStart=$libexec/telegram-bot-cleanup.sh
User=root
Group=root
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictAddressFamilies=AF_UNIX
ReadWritePaths=/var/lib/doh-health-monitor /etc/systemd/system /usr/local/libexec/doh-health-monitor /run /run/lock
EOF

  cat >"$cleanup_timer" <<EOF
[Unit]
Description=Monitor DoH Health Monitor plugin directory for uninstall

[Timer]
OnBootSec=5min
OnUnitActiveSec=5min
AccuracySec=30s
Unit=$TELEGRAM_CLEANUP_SERVICE_NAME

[Install]
WantedBy=timers.target
EOF

  chmod 0644 "$bot_unit" "$broker_unit" "$cleanup_unit" "$cleanup_timer"
}

telegram_bot_read_registration_flags() {
  [[ -s "$TELEGRAM_REGISTRATION_FILE" ]] || return 0
  [[ ! -L "$TELEGRAM_REGISTRATION_FILE" ]] || { fail "Telegram registration не должна быть symlink."; return 1; }
  [[ "$(stat -c '%u:%a' "$TELEGRAM_REGISTRATION_FILE")" == "0:600" ]] || {
    fail "Внешняя Telegram registration имеет небезопасные права."; return 1; }
  local -a flags=()
  mapfile -t flags < <(python3 - "$TELEGRAM_REGISTRATION_FILE" "$PLUGIN_ROOT_DIR" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as stream:
    data = json.load(stream)
if data.get("schema_version") != 1 or data.get("plugin_root") != sys.argv[2]:
    raise SystemExit("registration belongs to a different plugin installation")
for key in ("created_bot_user", "created_bot_group", "created_management_group"):
    if not isinstance(data.get(key), bool):
        raise SystemExit("invalid cleanup registration")
    print("1" if data[key] else "0")
PY
  )
  (( ${#flags[@]} == 3 )) || { fail "Не удалось проверить существующую Telegram registration."; return 1; }
  TELEGRAM_CREATED_BOT_USER="${flags[0]}"
  TELEGRAM_CREATED_BOT_GROUP="${flags[1]}"
  TELEGRAM_CREATED_MANAGEMENT_GROUP="${flags[2]}"
}

telegram_bot_write_registration() {
  [[ ! -L "$TELEGRAM_REGISTRATION_DIR" ]] || { fail "Каталог registration не должен быть symlink."; return 1; }
  install -d -o root -g root -m 0700 "$TELEGRAM_REGISTRATION_DIR" || return 1
  telegram_bot_read_registration_flags || return 1
  local tmp
  tmp="$(mktemp "$TELEGRAM_REGISTRATION_DIR/.registration.XXXXXX")" || return 1
  if ! python3 - "$tmp" "$PLUGIN_ROOT_DIR" "$PLUGIN_DATA_DIR" \
    "$TELEGRAM_CREATED_BOT_USER" "$TELEGRAM_CREATED_BOT_GROUP" "$TELEGRAM_CREATED_MANAGEMENT_GROUP" <<'PY'
import json, os, sys
path, root, data = sys.argv[1:4]
record = {
    "schema_version": 1, "plugin_root": root, "plugin_data_dir": data,
    "missing_checks": 0,
    "created_bot_user": sys.argv[4] == "1",
    "created_bot_group": sys.argv[5] == "1",
    "created_management_group": sys.argv[6] == "1",
    "bot_unit": "doh-health-monitor-telegram-bot.service",
    "broker_unit": "doh-health-monitor-management-broker.service",
    "cleanup_service": "doh-health-monitor-telegram-bot-cleanup.service",
    "cleanup_timer": "doh-health-monitor-telegram-bot-cleanup.timer",
}
with open(path, "w", encoding="utf-8") as stream:
    json.dump(record, stream, sort_keys=True)
    stream.write("\n")
    stream.flush()
    os.fsync(stream.fileno())
PY
  then
    rm -f -- "$tmp"
    return 1
  fi
  chown root:root "$tmp" && chmod 0600 "$tmp" && mv -f -- "$tmp" "$TELEGRAM_REGISTRATION_FILE" || {
    rm -f -- "$tmp"; return 1; }
}

telegram_bot_stage_host_files() {
  local libexec="$TELEGRAM_LIBEXEC_DIR" bot_tmp broker_tmp cleanup_tmp timer_tmp rc
  install -d -o root -g root -m 0755 "$libexec" || return 1
  install -o root -g root -m 0755 "$PLUGIN_ROOT_DIR/bin/doh-health-monitor-telegram-bot" \
    "$libexec/doh-health-monitor-telegram-bot" || return 1
  install -o root -g root -m 0755 "$PLUGIN_ROOT_DIR/bin/doh-health-monitor-management-broker" \
    "$libexec/doh-health-monitor-management-broker" || return 1
  install -o root -g root -m 0755 "$PLUGIN_ROOT_DIR/scripts/plugin-management.sh" \
    "$libexec/plugin-management.sh" || return 1
  install -o root -g root -m 0755 "$PLUGIN_ROOT_DIR/scripts/telegram-bot-cleanup.sh" \
    "$libexec/telegram-bot-cleanup.sh" || return 1

  bot_tmp="$(mktemp)" || return 1
  broker_tmp="$(mktemp)" || { rm -f "$bot_tmp"; return 1; }
  cleanup_tmp="$(mktemp)" || { rm -f "$bot_tmp" "$broker_tmp"; return 1; }
  timer_tmp="$(mktemp)" || { rm -f "$bot_tmp" "$broker_tmp" "$cleanup_tmp"; return 1; }
  if ! telegram_bot_write_unit_files "$bot_tmp" "$broker_tmp" "$cleanup_tmp" "$timer_tmp"; then
    rm -f "$bot_tmp" "$broker_tmp" "$cleanup_tmp" "$timer_tmp"
    return 1
  fi

  install -o root -g root -m 0644 "$bot_tmp" "$SYSTEMD_UNIT_DIR/$TELEGRAM_BOT_UNIT_NAME" &&
    install -o root -g root -m 0644 "$broker_tmp" "$SYSTEMD_UNIT_DIR/$TELEGRAM_BROKER_UNIT_NAME" &&
    install -o root -g root -m 0644 "$cleanup_tmp" "$SYSTEMD_UNIT_DIR/$TELEGRAM_CLEANUP_SERVICE_NAME" &&
    install -o root -g root -m 0644 "$timer_tmp" "$SYSTEMD_UNIT_DIR/$TELEGRAM_CLEANUP_TIMER_NAME" &&
    install -o root -g root -m 0644 "$cleanup_tmp" "$libexec/doh-health-monitor-telegram-bot-cleanup.service" &&
    install -o root -g root -m 0644 "$timer_tmp" "$libexec/doh-health-monitor-telegram-bot-cleanup.timer"
  rc=$?
  rm -f "$bot_tmp" "$broker_tmp" "$cleanup_tmp" "$timer_tmp"
  (( rc == 0 )) || { fail "Не удалось установить systemd units Telegram Bot."; return 1; }
}

telegram_bot_activate() {
  telegram_bot_validate_artifacts || return 1
  telegram_bot_dependency_preflight || return 1
  telegram_bot_detect_plugin_identity || return 1
  telegram_bot_ensure_accounts || return 1
  if [[ ! -e "$PLUGIN_ROOT_DIR/telegram-bot.env" ]]; then
    telegram_bot_prompt_credentials || return 1
  else
    telegram_bot_validate_config || return 1
  fi
  telegram_bot_stage_host_files || return 1
  telegram_bot_write_registration || { fail "Не удалось сохранить внешнюю registration."; return 1; }
  systemctl daemon-reload || return 1
  systemctl enable "$TELEGRAM_CLEANUP_TIMER_NAME" "$TELEGRAM_BROKER_UNIT_NAME" "$TELEGRAM_BOT_UNIT_NAME" || {
    fail "Не удалось включить Telegram units; registration сохранена."; return 1; }
  systemctl start "$TELEGRAM_CLEANUP_TIMER_NAME" || {
    fail "Не удалось запустить cleanup timer; registration сохранена."; return 1; }
  # Re-running activation after a plugin ZIP update must replace the staged
  # host binaries and restart existing processes to load the new versions.
  systemctl restart "$TELEGRAM_BROKER_UNIT_NAME" || {
    fail "Не удалось запустить/перезапустить broker; registration сохранена."; return 1; }
  systemctl restart "$TELEGRAM_BOT_UNIT_NAME" || {
    fail "Не удалось запустить/перезапустить bot; registration сохранена."; return 1; }
  systemctl is-active --quiet "$TELEGRAM_BROKER_UNIT_NAME" &&
    systemctl is-active --quiet "$TELEGRAM_BOT_UNIT_NAME" &&
    systemctl is-active --quiet "$TELEGRAM_CLEANUP_TIMER_NAME" || {
      fail "Одна или несколько Telegram служб не перешли в active."; return 1; }
  printf '[OK] Telegram Bot и management broker обновлены/перезапущены; uninstall cleanup timer активен.\n'
}

telegram_bot_require_registration() {
  [[ -s "$TELEGRAM_REGISTRATION_FILE" ]] || { fail "Telegram Bot ещё не активирован."; return 1; }
  telegram_bot_read_registration_flags || return 1
}

telegram_bot_show_status() {
  local unit state
  printf '\nTelegram Bot integration\n'
  if [[ -s "$TELEGRAM_REGISTRATION_FILE" ]]; then printf '  Registration: установлена\n'
  else printf '  Registration: отсутствует (бот не активировали)\n'; fi
  for unit in "$TELEGRAM_BROKER_UNIT_NAME" "$TELEGRAM_BOT_UNIT_NAME" "$TELEGRAM_CLEANUP_TIMER_NAME"; do
    state="$(systemctl is-active "$unit" 2>/dev/null || true)"
    [[ -n "$state" ]] || state="inactive"
    printf '  %-58s %s\n' "$unit" "$state"
  done
  if [[ -s "$TELEGRAM_REGISTRATION_FILE" ]]; then
    printf '  Config: %s/telegram-bot.env\n' "$PLUGIN_ROOT_DIR"
    printf '  Cleanup registration: %s\n' "$TELEGRAM_REGISTRATION_FILE"
  fi
}

telegram_bot_start_services() {
  telegram_bot_require_registration || return 1
  systemctl start "$TELEGRAM_BROKER_UNIT_NAME" "$TELEGRAM_CLEANUP_TIMER_NAME" "$TELEGRAM_BOT_UNIT_NAME" || return 1
  telegram_bot_show_status
}
telegram_bot_stop_services() {
  telegram_bot_require_registration || return 1
  systemctl stop "$TELEGRAM_BOT_UNIT_NAME" "$TELEGRAM_BROKER_UNIT_NAME" || return 1
  printf '[OK] Bot и broker остановлены; cleanup timer оставлен включённым.\n'
}
telegram_bot_restart_services() {
  telegram_bot_require_registration || return 1
  systemctl restart "$TELEGRAM_BROKER_UNIT_NAME" &&
    systemctl restart "$TELEGRAM_CLEANUP_TIMER_NAME" &&
    systemctl restart "$TELEGRAM_BOT_UNIT_NAME" || return 1
  printf '[OK] Bot и broker перезапущены.\n'
}
telegram_bot_configure() {
  telegram_bot_require_registration || return 1
  telegram_bot_detect_plugin_identity || return 1
  telegram_bot_ensure_accounts || return 1
  telegram_bot_prompt_credentials || return 1
  systemctl restart "$TELEGRAM_BOT_UNIT_NAME" || {
    fail "Конфигурация обновлена, но Telegram Bot не удалось перезапустить."; return 1; }
  printf '[OK] Новая конфигурация применена.\n'
}

manage_telegram_bot() {
  local choice
  while true; do
    printf '\nTelegram Bot — управление\n'
    printf '%s\n' '  1) Установить/обновить и активировать Bot и management broker'
    printf '%s\n' '  2) Изменить Bot Token и allowlist'
    printf '%s\n' '  3) Запустить Bot и broker'
    printf '%s\n' '  4) Остановить Bot и broker'
    printf '%s\n' '  5) Перезапустить Bot и broker'
    printf '%s\n' '  6) Статус служб и cleanup timer'
    printf '%s\n' '  0) Назад'
    printf 'Выберите действие: '
    if ! IFS= read -r choice </dev/tty; then
      printf '\nУправляющий терминал закрыт.\n'
      return 1
    fi
    case "$choice" in
      1) telegram_bot_activate || printf '[WARN] Активация Telegram Bot завершилась ошибкой.\n' >&2 ;;
      2) telegram_bot_configure || printf '[WARN] Не удалось изменить конфигурацию Telegram Bot.\n' >&2 ;;
      3) telegram_bot_start_services || printf '[WARN] Не удалось запустить Telegram Bot.\n' >&2 ;;
      4) telegram_bot_stop_services || printf '[WARN] Не удалось остановить Telegram Bot.\n' >&2 ;;
      5) telegram_bot_restart_services || printf '[WARN] Не удалось перезапустить Telegram Bot.\n' >&2 ;;
      6) telegram_bot_show_status ;;
      0) return 0 ;;
      *) printf 'Неизвестный пункт меню.\n' ;;
    esac
  done
}

show_menu() {
  printf '\nDoH Health Monitor 3.2.0 — управление\n'
  printf '%s\n' '  1) Проверить состояние плагина и Xray DNS policy (read-only; Xray advisory)'
  printf '%s\n' '  2) Инициализация плагина: выбрать DNS порт и перезапустить'
  printf '%s\n' '  3) Web UI через SSH-туннель (SmartDNS / Smart Hosts / Quad DoH)'
  printf '%s\n' '  4) Smart Hosts: включение, отключение и статус'
  printf '%s\n' '  5) Управление через LucX-UI API и автозапуск'
  printf '%s\n' '  6) Telegram Bot — установка, настройки и управление'
  printf '%s\n' '  0) Выход'
  printf '%s\n' '  Примечание: Xray DNS policy и Geosite rules настраиваются вручную; подробности см. в README, разделы 2 и 6.'
  printf 'Выберите действие: '
}

panel_api_cli() {
  local operation="${1:-}" state="" expected="" action=""

  case "$operation" in
    --plugin-api-status)
      panel_api_begin || return 1
      if ! state="$(panel_api_read_plugin_state)"; then
        panel_api_finish
        fail "Не удалось получить состояние плагина через LucX-UI API."
        return 1
      fi
      panel_api_finish
      printf '{"ok":true,"plugin":"%s","state":"%s"}\n' "$PLUGIN_ID" "$state"
      ;;
    --plugin-api-start|--plugin-api-stop|--plugin-api-restart)
      case "$operation" in
        --plugin-api-start) expected="running"; action="start" ;;
        --plugin-api-stop) expected="stopped"; action="stop" ;;
        --plugin-api-restart) expected="running"; action="restart" ;;
      esac
      if ! panel_api_action "$action" >/dev/null 2>&1; then
        fail "Операция Plugin Manager завершилась ошибкой: $action."
        return 1
      fi
      printf '{"ok":true,"plugin":"%s","state":"%s","action":"%s"}\n' "$PLUGIN_ID" "$expected" "$action"
      ;;
    *)
      fail "Неизвестная команда lifecycle CLI."
      return 2
      ;;
  esac
}

main() {
  require_root
  resolve_plugin_paths "${1:-}" || exit 1
  case "${1:-}" in
    --prepare-transactional-update)
      [[ "$#" -eq 1 ]] || { fail "Команда не принимает аргументы."; exit 2; }
      prepare_transactional_update_baseline || exit 1
      exit 0
      ;;
    --panel-api-start-on-boot)
      [[ "$#" -eq 1 ]] || { fail "Команда не принимает аргументы."; exit 2; }
      panel_api_start_on_boot || exit 1
      exit 0
      ;;
    --plugin-api-status|--plugin-api-start|--plugin-api-stop|--plugin-api-restart)
      [[ "$#" -eq 1 ]] || { fail "Команда не принимает аргументы."; exit 2; }
      panel_api_cli "$1" || exit $?
      exit 0
      ;;
    "")
      ;;
    *)
      fail "Неизвестный аргумент."
      exit 2
      ;;
  esac
  ensure_dhm_symlink
  install_daily_backup_timer || printf '[WARN] Не удалось включить ежедневный backup timer.\n' >&2
  trap 'stop_web_ui; exit 130' INT
  trap 'stop_web_ui; exit 129' HUP
  trap 'stop_web_ui; exit 143' TERM

  while true; do
    local choice
    show_menu
    if ! IFS= read -r choice </dev/tty; then
      printf '\nЗавершение: управляющий терминал закрыт.\n'
      break
    fi

    case "$choice" in
      1) run_check || printf '[WARN] Диагностика завершилась с ошибками.\n' >&2 ;;
      2) initialize_plugin || printf '[WARN] Инициализация плагина завершилась с ошибкой.\n' >&2 ;;
      3) run_web_ui || printf '[WARN] Не удалось запустить Web UI.\n' >&2 ;;
      4) manage_smart_features || printf '[WARN] Управление Smart Hosts / SmartDNS завершилось с ошибкой.\n' >&2 ;;
      5) manage_panel_api_autostart || printf '[WARN] Управление LucX-UI API завершилось с ошибкой.\n' >&2 ;;
      6) manage_telegram_bot || printf '[WARN] Управление Telegram Bot завершилось с ошибкой.\n' >&2 ;;
      0) printf 'Выход.\n'; break ;;
      *) printf 'Неизвестный пункт меню.\n' ;;
    esac
  done
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
