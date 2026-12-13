#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
BIN="${1:-$ROOT/rust-core/target/x86_64-unknown-linux-musl/release/doh-health-monitor}"
[[ -x "$BIN" ]] || { echo "Rust daemon binary is not executable: $BIN" >&2; exit 1; }
command -v python3 >/dev/null
command -v curl >/dev/null
command -v sudo >/dev/null
sudo -n true

"$BIN" --version | grep -Eq '^doh-health-monitor [0-9]+\.[0-9]+\.[0-9]+$'
"$BIN" --self-check | grep -q 'ui=index.html:.*app.js:'

TMP="$(mktemp -d)"
DATA="$TMP/data"
LOG="$TMP/daemon.log"
mkdir -m 700 "$DATA"
cp "$ROOT/defaults/config.json" "$DATA/config.json"
printf 'smoke.test;192.0.2.123;\n' > "$DATA/local-hosts.txt"

read -r DNS_PORT HTTP_PORT < <(python3 - <<'PY'
import socket

for _ in range(100):
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    http = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        tcp.bind(("127.0.0.1", 0))
        port = tcp.getsockname()[1]
        udp.bind(("127.0.0.1", port))
        http.bind(("127.0.0.1", 0))
        print(port, http.getsockname()[1])
        break
    except OSError:
        pass
    finally:
        tcp.close()
        udp.close()
        http.close()
else:
    raise SystemExit("could not reserve temporary loopback ports")
PY
)

python3 - "$DATA/config.json" "$DNS_PORT" "$HTTP_PORT" <<'PY'
import json
import sys

path, dns_port, http_port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
with open(path, encoding="utf-8") as stream:
    config = json.load(stream)
config["dns_listen_udp"] = f"127.0.0.1:{dns_port}"
config["dns_listen_tcp"] = f"127.0.0.1:{dns_port}"
config["http_listen"] = f"127.0.0.1:{http_port}"
config["upstreams"] = [
    {"id": "valid", "name": "Valid bootstrap endpoint"},
    {"id": "truncated", "name": "Truncated bootstrap endpoint"},
]
config["groups"] = [{"id": "google", "upstreams": ["valid", "truncated"]}]
config["bootstrap_resolvers"] = ["127.0.0.1"]
config["smartdns_enabled"] = False
config["smart_hosts_enabled"] = False
config["gemini_api"]["enabled"] = False
with open(path, "w", encoding="utf-8") as stream:
    json.dump(config, stream)
    stream.write("\n")
PY
printf 'valid;https://valid.bootstrap-audit.invalid/dns-query\ntruncated;https://truncated.bootstrap-audit.invalid/dns-query\n' > "$DATA/doh-servers.txt"
printf 'smoke.test;A;0;;;0\n' > "$DATA/tst-domen.txt"

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
BOOTSTRAP_LAUNCH_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]]; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
    elif [[ -n "$BOOTSTRAP_LAUNCH_PID" ]]; then
        sudo -n kill -TERM "$BOOTSTRAP_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_LAUNCH_PID" ]]; then
        wait "$BOOTSTRAP_LAUNCH_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

sudo -n env BOOTSTRAP_PID_FILE="$TMP/bootstrap-dns.pid" python3 "$ROOT/scripts/rust-core-bootstrap-dns-emulator.py" >"$TMP/bootstrap-dns.log" 2>&1 &
BOOTSTRAP_LAUNCH_PID=$!
for _ in $(seq 1 50); do
    if [[ -s "$TMP/bootstrap-dns.pid" ]]; then
        BOOTSTRAP_PID="$(cat "$TMP/bootstrap-dns.pid")"
    fi
    if grep -Fq 'BOOTSTRAP_DNS_EMULATOR_READY' "$TMP/bootstrap-dns.log" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$BOOTSTRAP_LAUNCH_PID" 2>/dev/null; then
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    fi
    sleep 0.1
done
grep -Fq 'BOOTSTRAP_DNS_EMULATOR_READY' "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# Verify the real Rust bootstrap resolver performed UDP-TC -> TCP fallback.
# The valid endpoint must resolve; the endpoint whose TCP response still has
# TC=1 (despite carrying an A record) must be rejected.
BOOTSTRAP_OK=0
for _ in $(seq 1 200); do
    if grep -Fq 'TCP valid.bootstrap-audit.invalid qtype=1 response=complete' "$TMP/bootstrap-dns.log" \
        && grep -Fq 'TCP truncated.bootstrap-audit.invalid qtype=1 response=TC' "$TMP/bootstrap-dns.log" \
        && grep -F 'ACTIVE_DOH bootstrap refresh completed configured=2' "$LOG" | grep -Fq 'resolved=1' \
        && grep -F 'ACTIVE_DOH bootstrap refresh completed configured=2' "$LOG" | grep -Fq 'resolution_failed=1'; then
        BOOTSTRAP_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$BOOTSTRAP_OK" != "1" ]]; then
    cat "$TMP/bootstrap-dns.log" >&2
    cat "$LOG" >&2
    echo "Rust bootstrap DNS UDP/TCP fallback or TC rejection was not observed" >&2
    exit 1
fi

for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" \
        && grep -q '^TCP truncated.bootstrap-audit.invalid qtype=1 response=TC
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" \
        && grep -q 'ACTIVE_DOH bootstrap refresh completed configured=2 .*resolved=1 .*resolution_failed=1' "$LOG"; then
        BOOTSTRAP_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$BOOTSTRAP_OK" != "1" ]]; then
    cat "$TMP/bootstrap-dns.log" >&2
    cat "$LOG" >&2
    echo "Rust bootstrap DNS UDP/TCP fallback or TC rejection was not observed" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    if ! kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    fi
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# Verify the real Rust bootstrap resolver performed UDP-TC -> TCP fallback.
# The valid endpoint must resolve; the endpoint whose TCP response still has
# TC=1 (despite carrying an A record) must be rejected.
BOOTSTRAP_OK=0
for _ in $(seq 1 200); do
    if grep -q '^TCP valid.bootstrap-audit.invalid qtype=1 response=complete
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" \
        && grep -q '^TCP truncated.bootstrap-audit.invalid qtype=1 response=TC
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" \
        && grep -q 'ACTIVE_DOH bootstrap refresh completed configured=2 .*resolved=1 .*resolution_failed=1' "$LOG"; then
        BOOTSTRAP_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$BOOTSTRAP_OK" != "1" ]]; then
    cat "$TMP/bootstrap-dns.log" >&2
    cat "$LOG" >&2
    echo "Rust bootstrap DNS UDP/TCP fallback or TC rejection was not observed" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# Verify the real Rust bootstrap resolver performed UDP-TC -> TCP fallback.
# The valid endpoint must resolve; the endpoint whose TCP response still has
# TC=1 (despite carrying an A record) must be rejected.
BOOTSTRAP_OK=0
for _ in $(seq 1 200); do
    if grep -q '^TCP valid.bootstrap-audit.invalid qtype=1 response=complete
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" \
        && grep -q '^TCP truncated.bootstrap-audit.invalid qtype=1 response=TC
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" \
        && grep -q 'ACTIVE_DOH bootstrap refresh completed configured=2 .*resolved=1 .*resolution_failed=1' "$LOG"; then
        BOOTSTRAP_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$BOOTSTRAP_OK" != "1" ]]; then
    cat "$TMP/bootstrap-dns.log" >&2
    cat "$LOG" >&2
    echo "Rust bootstrap DNS UDP/TCP fallback or TC rejection was not observed" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$BOOTSTRAP_LAUNCH_PID" 2>/dev/null; then
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    fi
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY$' "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# Verify the real Rust bootstrap resolver performed UDP-TC -> TCP fallback.
# The valid endpoint must resolve; the endpoint whose TCP response still has
# TC=1 (despite carrying an A record) must be rejected.
BOOTSTRAP_OK=0
for _ in $(seq 1 200); do
    if grep -q '^TCP valid.bootstrap-audit.invalid qtype=1 response=complete$' "$TMP/bootstrap-dns.log" \
        && grep -q '^TCP truncated.bootstrap-audit.invalid qtype=1 response=TC$' "$TMP/bootstrap-dns.log" \
        && grep -q 'ACTIVE_DOH bootstrap refresh completed configured=2 .*resolved=1 .*resolution_failed=1' "$LOG"; then
        BOOTSTRAP_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$BOOTSTRAP_OK" != "1" ]]; then
    cat "$TMP/bootstrap-dns.log" >&2
    cat "$LOG" >&2
    echo "Rust bootstrap DNS UDP/TCP fallback or TC rejection was not observed" >&2
    exit 1
fi

for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" \
        && grep -q '^TCP truncated.bootstrap-audit.invalid qtype=1 response=TC
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" \
        && grep -q 'ACTIVE_DOH bootstrap refresh completed configured=2 .*resolved=1 .*resolution_failed=1' "$LOG"; then
        BOOTSTRAP_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$BOOTSTRAP_OK" != "1" ]]; then
    cat "$TMP/bootstrap-dns.log" >&2
    cat "$LOG" >&2
    echo "Rust bootstrap DNS UDP/TCP fallback or TC rejection was not observed" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    if ! kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    fi
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# Verify the real Rust bootstrap resolver performed UDP-TC -> TCP fallback.
# The valid endpoint must resolve; the endpoint whose TCP response still has
# TC=1 (despite carrying an A record) must be rejected.
BOOTSTRAP_OK=0
for _ in $(seq 1 200); do
    if grep -q '^TCP valid.bootstrap-audit.invalid qtype=1 response=complete
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" \
        && grep -q '^TCP truncated.bootstrap-audit.invalid qtype=1 response=TC
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" \
        && grep -q 'ACTIVE_DOH bootstrap refresh completed configured=2 .*resolved=1 .*resolution_failed=1' "$LOG"; then
        BOOTSTRAP_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$BOOTSTRAP_OK" != "1" ]]; then
    cat "$TMP/bootstrap-dns.log" >&2
    cat "$LOG" >&2
    echo "Rust bootstrap DNS UDP/TCP fallback or TC rejection was not observed" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# Verify the real Rust bootstrap resolver performed UDP-TC -> TCP fallback.
# The valid endpoint must resolve; the endpoint whose TCP response still has
# TC=1 (despite carrying an A record) must be rejected.
BOOTSTRAP_OK=0
for _ in $(seq 1 200); do
    if grep -q '^TCP valid.bootstrap-audit.invalid qtype=1 response=complete
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" \
        && grep -q '^TCP truncated.bootstrap-audit.invalid qtype=1 response=TC
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" \
        && grep -q 'ACTIVE_DOH bootstrap refresh completed configured=2 .*resolved=1 .*resolution_failed=1' "$LOG"; then
        BOOTSTRAP_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$BOOTSTRAP_OK" != "1" ]]; then
    cat "$TMP/bootstrap-dns.log" >&2
    cat "$LOG" >&2
    echo "Rust bootstrap DNS UDP/TCP fallback or TC rejection was not observed" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" 2>/dev/null && break
    kill -0 "$BOOTSTRAP_PID" 2>/dev/null || {
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    }
    sleep 0.1
done
grep -q '^BOOTSTRAP_DNS_EMULATOR_READY

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
 "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready" >&2
    exit 1
}

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
cleanup() {
    local status=$?
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 100); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$PID" 2>/dev/null; then
            kill -KILL "$PID" 2>/dev/null || true
        fi
        wait "$PID" 2>/dev/null || true
    fi
    if [[ -n "$WEB_PID" ]] && kill -0 "$WEB_PID" 2>/dev/null; then
        kill -TERM "$WEB_PID" 2>/dev/null || true
        wait "$WEB_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]] && kill -0 "$BOOTSTRAP_PID" 2>/dev/null; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
        wait "$BOOTSTRAP_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup EXIT INT TERM

# No arguments is the real Plugin Manager entrypoint contract (same as Go main()).
LUCX_PLUGIN_DATA="$DATA" LUCX_PLUGIN_SOCKET="$TMP/events.sock" "$BIN" >"$LOG" 2>&1 &
PID=$!

HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$PID" 2>/dev/null; then
        cat "$LOG" >&2
        echo "Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/health" -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/health")" == "ok" ]]; then
        HEALTH_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$HEALTH_OK" != "1" ]]; then
    cat "$LOG" >&2
    echo "Rust daemon did not return HTTP 200 /healthz" >&2
    exit 1
fi

# The daemon listener must not expose any interactive Web UI route.
for endpoint in / /app.js /api/v1/status /api/v1/config; do
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
        "http://127.0.0.1:$HTTP_PORT$endpoint" 2>/dev/null || true)"
    [[ "$CODE" == "404" ]] || {
        echo "daemon unexpectedly exposed Web UI route $endpoint (HTTP $CODE)" >&2
        exit 1
    }
done
! grep -q 'WEB_UI_READY' "$LOG" || {
    echo "daemon unexpectedly logged a Web UI readiness token" >&2
    exit 1
}
STATUS_TOKEN="$(cat "$DATA/status-api.token")"
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT"
NO_TOKEN_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$NO_TOKEN_CODE" == "401" ]] || { echo "daemon /status without bearer token returned $NO_TOKEN_CODE" >&2; exit 1; }
STATUS_CODE="$(curl --connect-timeout 1 --max-time 2 -sS -H "Authorization: Bearer $STATUS_TOKEN" \
    -o "$TMP/daemon-status.json" -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/status" 2>/dev/null || true)"
[[ "$STATUS_CODE" == "200" ]] || { echo "daemon /status with bearer token returned $STATUS_CODE" >&2; exit 1; }

for _ in $(seq 1 100); do
    [[ -S "$TMP/events.sock" ]] && break
    sleep 0.05
done
[[ -S "$TMP/events.sock" ]] || { cat "$LOG" >&2; echo "LucX event socket was not created" >&2; exit 1; }
python3 - "$TMP/events.sock" <<'PY'
import socket
import sys

path = sys.argv[1]
body = b'{"id":"smoke-event","type":"xray.crash","source":"runtime-smoke"}'
request = (
    b"POST /_lucx/events HTTP/1.1\r\n"
    b"Host: localhost\r\n"
    + f"Content-Length: {len(body)}\r\n".encode()
    + b"Connection: close\r\n\r\n"
    + body
)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3)
sock.connect(path)
sock.sendall(request)
response = sock.recv(512)
sock.close()
assert response.startswith(b"HTTP/1.1 204 "), response
PY

# The Web UI is a temporary process, separate from the DNS daemon.
coproc WEB_UI { LUCX_PLUGIN_DATA="$DATA" "$BIN" web 2>"$TMP/web.log"; }
WEB_PID=$WEB_UI_PID
WEB_READ_FD="${WEB_UI[0]}"
WEB_WRITE_FD="${WEB_UI[1]}"
if ! IFS= read -r -t 10 READY <&"$WEB_READ_FD"; then
    cat "$LOG" >&2
    echo "temporary Web UI did not report readiness" >&2
    exit 1
fi
REMOTE_PORT="$(sed -n 's/^WEB_UI_READY port=\([0-9][0-9]*\) token=.*/\1/p' <<<"$READY")"
TOKEN="${READY##* token=}"
[[ -n "$REMOTE_PORT" && -n "$TOKEN" ]] || { echo "invalid temporary Web UI readiness line: $READY" >&2; exit 1; }

BOOTSTRAP_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -D "$TMP/bootstrap.headers" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_CODE" == "303" ]] || { cat "$TMP/bootstrap.headers" >&2; echo "bootstrap exchange returned $BOOTSTRAP_CODE" >&2; exit 1; }

COOKIE="$(sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p' "$TMP/bootstrap.headers" | head -n1 | tr -d '\r')"
[[ "$COOKIE" == doh_web_session=* ]] || { echo "bootstrap did not issue the expected session cookie" >&2; exit 1; }

STATUS_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/status.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$STATUS_CODE" == "200" ]] || { cat "$TMP/status.json" >&2; echo "authenticated status returned $STATUS_CODE" >&2; exit 1; }

CONFIG_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o "$TMP/config.json" -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/config")"
[[ "$CONFIG_CODE" == "200" ]] || { cat "$TMP/config.json" >&2; echo "authenticated config returned $CONFIG_CODE" >&2; exit 1; }
grep -q '"dns_listen_udp"' "$TMP/config.json"

cp "$DATA/config.json" "$TMP/config.before-features.json"
FEATURE_STATUS="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status)"
grep -q 'Конфигурация config.json:' <<<"$FEATURE_STATUS"
grep -q 'Фактическое состояние демона:' <<<"$FEATURE_STATUS"
grep -q '"smartdns"' <<<"$FEATURE_STATUS"

# SmartDNS must not be enabled without at least one required health check.
if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns enable >"$TMP/smartdns-enable.out" 2>&1; then
    echo "features smartdns enable unexpectedly accepted a config without required checks" >&2
    exit 1
fi
grep -q 'requires at least one required health check' "$TMP/smartdns-enable.out"
cmp "$DATA/config.json" "$TMP/config.before-features.json"
[[ ! -e "$DATA/config.json.bak" ]]

LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable
cmp "$DATA/config.json.bak" "$TMP/config.before-features.json"
cp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts enable >"$TMP/smart-hosts-idempotent.out"
grep -q 'already' "$TMP/smart-hosts-idempotent.out" || grep -q 'уже включён' "$TMP/smart-hosts-idempotent.out"
cmp "$DATA/config.json" "$TMP/config.smart-hosts-enabled.json"
LUCX_PLUGIN_DATA="$DATA" "$BIN" features smart-hosts disable
cmp "$DATA/config.json.bak" "$TMP/config.smart-hosts-enabled.json"
# The full read-only Plugin Manager preflight requires root plus a real
# systemd unit and PID-owned TCP/UDP sockets. Exercise the exact entrypoint's
# privilege guard here; parser, unit, listener and HTTP contract cases are
# covered by plugin_check unit tests.
if [[ "$(id -u)" -ne 0 ]]; then
    if "$BIN" check --plugin-service lucx-plugin-doh-health-monitor >"$TMP/check.out" 2>&1; then
        echo "check unexpectedly bypassed its root-only preflight" >&2
        exit 1
    fi
    grep -q 'Run check as root on the LucX-UI VPS' "$TMP/check.out"
fi
if "$BIN" web unexpected >"$TMP/web-extra.out" 2>&1; then
    echo "web unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'WEB_UI does not accept additional arguments' "$TMP/web-extra.out"

LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck
if LUCX_PLUGIN_DATA="$DATA" "$BIN" healthcheck unexpected >"$TMP/healthcheck.out" 2>&1; then
    echo "healthcheck unexpectedly accepted an extra argument" >&2
    exit 1
fi
grep -q 'HEALTHCHECK does not accept additional arguments' "$TMP/healthcheck.out"

python3 - "$DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
question = b"\x05smoke\x04test\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
response, _ = udp.recvfrom(4096)
udp.close()
assert response[:2] == b"\x12\x34", "UDP response transaction ID mismatch"
assert response[2] & 0x80, "UDP response QR bit is not set"
assert expected in response, f"UDP response did not contain the local-host A record: {response.hex()}"

tcp = socket.create_connection(("127.0.0.1", port), timeout=3)
tcp.settimeout(3)
tcp.sendall(struct.pack("!H", len(query)) + query)
prefix = tcp.recv(2)
assert len(prefix) == 2, "short DNS TCP response length"
length = struct.unpack("!H", prefix)[0]
chunks = []
remaining = length
while remaining:
    chunk = tcp.recv(remaining)
    if not chunk:
        raise AssertionError("DNS TCP response closed early")
    chunks.append(chunk)
    remaining -= len(chunk)
tcp.close()
response = b"".join(chunks)
assert response[:2] == b"\x12\x34", "TCP response transaction ID mismatch"
assert response[2] & 0x80, "TCP response QR bit is not set"
assert expected in response, f"TCP response did not contain the local-host A record: {response.hex()}"
PY

LOGOUT_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -X POST -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/logout")"
[[ "$LOGOUT_CODE" == "204" ]] || { echo "logout returned $LOGOUT_CODE" >&2; exit 1; }
REVOKED_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -H "Cookie: $COOKIE" -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/api/v1/status")"
[[ "$REVOKED_CODE" == "401" ]] || { echo "revoked session still returned $REVOKED_CODE" >&2; exit 1; }
BOOTSTRAP_REPLAY_CODE="$(curl --connect-timeout 2 --max-time 5 -sS -o /dev/null -w '%{http_code}' \
    "http://127.0.0.1:$REMOTE_PORT/?token=$TOKEN")"
[[ "$BOOTSTRAP_REPLAY_CODE" == "401" ]] || { echo "bootstrap token was reusable after logout: $BOOTSTRAP_REPLAY_CODE" >&2; exit 1; }

# Closing the Plugin Manager control pipe is the documented stop protocol.
eval "exec ${WEB_WRITE_FD}>&-"
WEB_WRITE_FD=""
for _ in $(seq 1 100); do
    kill -0 "$WEB_PID" 2>/dev/null || break
    sleep 0.05
done
if kill -0 "$WEB_PID" 2>/dev/null; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not stop after supervisor pipe EOF" >&2
    exit 1
fi
if ! wait "$WEB_PID"; then
    cat "$TMP/web.log" >&2
    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
    exit 1
fi
WEB_PID=""
eval "exec ${WEB_READ_FD}<&-"
WEB_READ_FD=""
grep -q 'WEB_UI supervisor control pipe closed' "$TMP/web.log" || {
    cat "$TMP/web.log" >&2
    echo "temporary Web UI did not handle supervisor pipe EOF" >&2
    exit 1
}
kill -TERM "$PID"
wait "$PID"
PID=""
echo "Rust runtime smoke passed: daemon health, temporary Web UI process/session, DNS UDP/TCP and SIGTERM shutdown."
