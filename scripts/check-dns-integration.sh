#!/usr/bin/env bash
# Read-only structural check for the approved Xray Geosite DNS design.
set -uo pipefail

DOH_SERVICE="${DOH_SERVICE:-lucx-plugin-doh-health-monitor}"
DOH_STATUS_URL="${DOH_STATUS_URL:-http://127.0.0.1:18765/status}"
XRAY_CONFIG="${XRAY_CONFIG:-/usr/local/x-ui/bin/config.json}"
PLUGIN_PORT="${DOH_PLUGIN_PORT:-5355}"

if [[ ! "$PLUGIN_PORT" =~ ^[0-9]{1,5}$ ]] || (( 10#$PLUGIN_PORT < 1 || 10#$PLUGIN_PORT > 65535 )); then
  printf '[FAIL] Некорректный DOH_PLUGIN_PORT: ожидается порт 1..65535.\n' >&2
  exit 2
fi
PLUGIN_PORT=$((10#$PLUGIN_PORT))

ok=0
warn=0
fail=0
pass() { printf '[OK]   %s\n' "$*"; ok=$((ok + 1)); }
warning() { printf '[WARN] %s\n' "$*"; warn=$((warn + 1)); }
error() { printf '[FAIL] %s\n' "$*"; fail=$((fail + 1)); }
status_api_request() {
  local output="$1" token_file token status_port
  if [[ -z "${LUCX_PLUGIN_DATA:-}" ]]; then return 1; fi
  # Never send a bearer token to an endpoint supplied through an untrusted environment.
  if [[ ! "$DOH_STATUS_URL" =~ ^http://(127\.0\.0\.1|\[::1\]):([0-9]{1,5})/status$ ]]; then return 1; fi
  status_port="${BASH_REMATCH[2]}"
  if (( 10#$status_port < 1 || 10#$status_port > 65535 )); then return 1; fi
  token_file="$LUCX_PLUGIN_DATA/status-api.token"
  [[ -f "$token_file" && ! -L "$token_file" ]] || return 1
  IFS= read -r token < "$token_file" || return 1
  [[ "$token" =~ ^[a-f0-9]{64}$ ]] || return 1
  printf 'header = "Authorization: Bearer %s"\n' "$token" | curl --config - --fail --silent --show-error --max-time 3 "$DOH_STATUS_URL" -o "$output" 2>/dev/null
}

if ! command -v jq >/dev/null 2>&1; then
  error "jq не установлен; проверка JSON невозможна"
  printf '\nИтог: %d OK, %d WARN, %d FAIL\n' "$ok" "$warn" "$fail"
  exit 2
fi

if [[ "${DOH_SKIP_PLUGIN_HEALTH_CHECK:-0}" != "1" ]]; then
  if systemctl is-active --quiet "$DOH_SERVICE"; then
    pass "Сервис $DOH_SERVICE запущен"
  else
    error "Сервис $DOH_SERVICE не активен"
  fi

  if command -v ss >/dev/null 2>&1; then
    for proto in tcp udp; do
      flag="-t"
      [[ "$proto" == "udp" ]] && flag="-u"
      if ss -H -l "$flag" 2>/dev/null | grep -Eq "127\\.0\\.0\\.1:${PLUGIN_PORT}([[:space:]]|$)"; then
        pass "Порт ${PLUGIN_PORT}/${proto} слушается на loopback"
      else
        error "Порт ${PLUGIN_PORT}/${proto} не слушается на 127.0.0.1"
      fi
    done
  else
    warning "Команда ss отсутствует; проверка сокетов пропущена"
  fi

  status_file="$(mktemp)"
  if status_api_request "$status_file" &&
     jq -e . "$status_file" >/dev/null 2>&1; then
    version="$(jq -r '.version // "unknown"' "$status_file")"
    pass "Status API отвечает корректным JSON (version: $version)"
  else
    error "Status API недоступен или вернул некорректный JSON: $DOH_STATUS_URL"
  fi
  rm -f "$status_file"
fi

# Report the current subsystem contract. ActiveDoH is an internal SmartDNS
# upstream selector; it is not a separate DNS mode or a user-managed feature.
status_file="$(mktemp)"
if status_api_request "$status_file" &&
   jq -e . "$status_file" >/dev/null 2>&1; then
  if jq -e '.smartdns | type == "object"' "$status_file" >/dev/null 2>&1; then
    smartdns_health="$(jq -r '.smartdns.endpoint_health // "unknown"' "$status_file")"
    smartdns_active="$(jq -r '.smartdns.active // false' "$status_file")"
    smartdns_ipv4="$(jq -r '.smartdns.ipv4 // "нет"' "$status_file")"
    smartdns_lkg="$(jq -r '.smartdns.last_known_good // false' "$status_file")"
    case "$smartdns_health" in
      healthy)
        pass "SmartDNS/ActiveDoH: endpoint проверен; клиентский IPv4 endpoint=$smartdns_ipv4"
        ;;
      degraded)
        warning "SmartDNS/ActiveDoH: используется Last Known Good; IPv4=$smartdns_ipv4"
        ;;
      unavailable)
        warning "SmartDNS/ActiveDoH: проверенный endpoint недоступен; SRC member A-запросы не могут быть обслужены"
        ;;
      *)
        warning "SmartDNS/ActiveDoH: неизвестное состояние endpoint_health=$smartdns_health"
        ;;
    esac
    if [[ "$smartdns_active" != "true" && "$smartdns_health" != "unavailable" ]]; then
      warning "SmartDNS/ActiveDoH: адрес endpoint-а не опубликован"
    fi
  else
    warning "SmartDNS status отсутствует в ответе Status API"
  fi

  if jq -e '.src_updater | type == "object"' "$status_file" >/dev/null 2>&1; then
    src_state="$(jq -r '.src_updater.state // "unknown"' "$status_file")"
    src_domains="$(jq -r '.src_updater.domain_count // 0' "$status_file")"
    src_generation="$(jq -r '.src_updater.generation // "нет"' "$status_file")"
    src_errors="$(jq -r '.src_updater.source_errors // 0' "$status_file")"
    case "$src_state" in
      healthy) pass "SRC updater: healthy; доменов=$src_domains; ошибок источников=$src_errors" ;;
      degraded) warning "SRC updater: degraded; доменов=$src_domains; ошибок источников=$src_errors" ;;
      pending) warning "SRC updater: ожидает первой публикации; доменов=$src_domains" ;;
      *) warning "SRC updater: неизвестное состояние=$src_state" ;;
    esac
    printf '  SRC generation: %s\n' "$src_generation"
  else
    warning "SRC updater status отсутствует в ответе Status API"
  fi

  if jq -e '.smartdns_prewarmer | type == "object"' "$status_file" >/dev/null 2>&1; then
    prewarmer_state="$(jq -r '.smartdns_prewarmer.state // "unknown"' "$status_file")"
    prewarmer_domains="$(jq -r '.smartdns_prewarmer.domain_count // 0' "$status_file")"
    prewarmer_candidates="$(jq -r '.smartdns_prewarmer.candidate_domains // 0' "$status_file")"
    prewarmer_sentinels="$(jq -r '.smartdns_prewarmer.sentinel_domains // 0' "$status_file")"
    case "$prewarmer_state" in
      ready) pass "SmartDNS Prewarmer: ready; доменов=$prewarmer_domains; с кандидатами=$prewarmer_candidates" ;;
      partial) warning "SmartDNS Prewarmer: partial; доменов=$prewarmer_domains; sentinel=$prewarmer_sentinels" ;;
      degraded) warning "SmartDNS Prewarmer: degraded; sentinel=$prewarmer_sentinels" ;;
      pending) warning "SmartDNS Prewarmer: ожидает первого подогрева" ;;
      disabled) pass "SmartDNS Prewarmer: выключен вместе со Smart Hosts" ;;
      *) warning "SmartDNS Prewarmer: неизвестное состояние=$prewarmer_state" ;;
    esac
  else
    warning "SmartDNS Prewarmer status отсутствует в ответе Status API"
  fi

  if jq -e '.quad_doh | type == "object"' "$status_file" >/dev/null 2>&1; then
    quad_available="$(jq -r '.quad_doh.available // false' "$status_file")"
    quad_host="$(jq -r '.quad_doh.hostname // "unknown"' "$status_file")"
    quad_requests="$(jq -r '.quad_doh.requests // 0' "$status_file")"
    quad_successes="$(jq -r '.quad_doh.successes // 0' "$status_file")"
    quad_failures="$(jq -r '.quad_doh.failures // 0' "$status_file")"
    if [[ "$quad_available" == "true" ]]; then
      pass "Quad DoH: доступен ($quad_host); запросы/успехи/ошибки=$quad_requests/$quad_successes/$quad_failures"
    else
      warning "Quad DoH: пока нет подтверждённого успешного ответа ($quad_host)"
    fi
  else
    warning "Quad DoH status отсутствует в ответе Status API"
  fi

  if jq -e '.smart_hosts | type == "object"' "$status_file" >/dev/null 2>&1; then
    smart_hosts_enabled="$(jq -r '.smart_hosts.enabled // false' "$status_file")"
    if [[ "$smart_hosts_enabled" == "true" ]]; then
      source_domains="$(jq -r '.smart_hosts.source_domains // 0' "$status_file")"
      source_candidates="$(jq -r '.smart_hosts.source_ipv4_candidates // 0' "$status_file")"
      cache_domains="$(jq -r '.smart_hosts.cache_domains // 0' "$status_file")"
      cache_ipv4="$(jq -r '.smart_hosts.cache_ipv4 // 0' "$status_file")"
      probe_successes="$(jq -r '.smart_hosts.probe_successes // 0' "$status_file")"
      probe_failures="$(jq -r '.smart_hosts.probe_failures // 0' "$status_file")"
      active_operations="$(jq -r '.smart_hosts.active_operations // 0' "$status_file")"
      active_probes="$(jq -r '.smart_hosts.active_probes // 0' "$status_file")"
      last_error="$(jq -r '.smart_hosts.last_error // empty' "$status_file")"
      pass "Smart Hosts: включён; source=${source_domains} доменов/${source_candidates} IPv4-кандидатов; verified cache=${cache_domains} доменов/${cache_ipv4} IPv4"
      printf '  Smart Hosts probes: success=%s failure=%s active_operations=%s active_probes=%s\\n' "$probe_successes" "$probe_failures" "$active_operations" "$active_probes"
      [[ -z "$last_error" ]] || warning "Последняя ошибка Smart Hosts: $last_error"
    else
      pass "Smart Hosts: выключен (SRC updater продолжает работать независимо)"
    fi
  else
    warning "Smart Hosts status отсутствует в ответе Status API"
  fi
else
  warning "Не удалось получить актуальные статусы DNS-подсистем из Status API"
fi

rm -f "$status_file"



if [[ ! -r "$XRAY_CONFIG" ]]; then
  error "Не найден доступный для чтения Xray config: $XRAY_CONFIG"
else
  pass "Xray config доступен: $XRAY_CONFIG"

  route_count="$(jq -r '
    [
      .routing.rules[]? |
      select(
        .type == "field" and
        .enabled != false and
        .port == "53" and
        .network == "tcp,udp" and
        ((.outboundTag | type) == "string") and
        (.outboundTag | length) > 0
      )
    ] | length
  ' "$XRAY_CONFIG" 2>/dev/null || printf '0')"

  if [[ "$route_count" != "1" ]]; then
    error "Ожидается ровно одно глобальное routing-правило type=field, network=tcp,udp, port=53; найдено: $route_count"
    dns_tag=""
  else
    dns_tag="$(jq -r '
      first(
        .routing.rules[]? |
        select(
          .type == "field" and
          .enabled != false and
          .port == "53" and
          .network == "tcp,udp" and
          ((.outboundTag | type) == "string") and
          (.outboundTag | length) > 0
        ) |
        .outboundTag
      ) // empty
    ' "$XRAY_CONFIG" 2>/dev/null)"
    if jq -e --arg tag "$dns_tag" '
      [.routing.rules[]? |
        select(
          .type == "field" and
          .enabled != false and
          .port == "53" and
          .network == "tcp,udp" and
          .outboundTag == $tag
        )] as $routes |
      ($routes | length) == 1 and
      (($routes[0] | keys) - ["type", "enabled", "port", "network", "outboundTag", "ruleTag", "remarks", "comment"] | length) == 0
    ' "$XRAY_CONFIG" >/dev/null; then
      pass "Найдено одно глобальное правило TCP/UDP port 53 → $dns_tag"
    else
      error "Port-53 routing rule содержит дополнительные selectors или некорректные параметры"
    fi
  fi

  if [[ -n "$dns_tag" ]]; then
    if jq -e --arg tag "$dns_tag" --arg port "$PLUGIN_PORT" '
      [.outbounds[]? | select(.tag == $tag and .protocol == "dns")] as $outbounds |
      ($outbounds | length) == 1 and
      $outbounds[0].settings.rewriteAddress == "127.0.0.1" and
      (($outbounds[0].settings.rewritePort | tostring) == $port) and
      $outbounds[0].settings.rewriteNetwork == "udp"
    ' "$XRAY_CONFIG" >/dev/null; then
      pass "DNS outbound $dns_tag использует UDP rewrite на 127.0.0.1:$PLUGIN_PORT"
    else
      error "DNS outbound $dns_tag должен быть уникальным и использовать UDP rewrite на 127.0.0.1:$PLUGIN_PORT"
    fi

    direct_domains="$(jq -r --arg tag "$dns_tag" '
      [
        .outbounds[]? |
        select(.tag == $tag and .protocol == "dns") |
        .settings.rules[]? |
        select(.action == "direct" and (.domain | type) == "array") |
        .domain[]
      ] | unique | join(", ")
    ' "$XRAY_CONFIG" 2>/dev/null || true)"
    if jq -e --arg tag "$dns_tag" '
      [
        .outbounds[]? |
        select(.tag == $tag and .protocol == "dns") |
        .settings.rules[]? |
        select(
          .action == "direct" and
          (.domain | type) == "array" and
          (.domain | length) > 0
        )
      ] | length > 0
    ' "$XRAY_CONFIG" >/dev/null; then
      pass "DNS policy содержит direct rule с domain: ${direct_domains}"
    else
      error "dns-out.settings.rules должен содержать хотя бы одно правило action=direct с непустым массивом domain"
    fi

    if jq -e --arg tag "$dns_tag" '
      .routing.rules as $rules |
      [$rules | to_entries[] |
        select(
          .value.type == "field" and
          .value.enabled != false and
          .value.outboundTag == $tag and
          .value.port == "53" and
          .value.network == "tcp,udp"
        ) | .key] as $dns_routes |
      [$rules | to_entries[] |
        select(
          ((.value.ip // []) | index("geoip:private")) != null
        ) | .key] as $private_blocks |
      ($dns_routes | length) == 1 and
      (($private_blocks | length) == 0 or
       ($dns_routes[0] < ($private_blocks | min)))
    ' "$XRAY_CONFIG" >/dev/null; then
      pass "Port-53 route расположен до geoip:private block (если он есть)"
    else
      error "Port-53 route отсутствует или расположен после geoip:private block"
    fi
  fi

  if jq -e '(.dns.servers | type) == "array" and (.dns.servers | length) > 0' "$XRAY_CONFIG" >/dev/null; then
    pass "Для встроенного DNS Xray задан upstream в dns.servers"
  else
    error "Для catch-all hijack не задан upstream в dns.servers"
  fi

  if jq -e --arg port "$PLUGIN_PORT" '
    any(.dns.servers[]?;
      if type == "string" then
        . == ("127.0.0.1:" + $port)
      elif type == "object" then
        .address == "127.0.0.1" and ((.port // 53 | tostring) == $port)
      else
        false
      end
    )
  ' "$XRAY_CONFIG" >/dev/null; then
    error "Plugin listener не должен добавляться в dns.servers: он вызывается через dns-out rewrite target"
  else
    pass "Plugin listener не прописан в dns.servers (DNS path использует rewrite target)"
  fi
fi

printf '\nИтог: %d OK, %d WARN, %d FAIL\n' "$ok" "$warn" "$fail"
(( fail == 0 )) || exit 1
exit 0
