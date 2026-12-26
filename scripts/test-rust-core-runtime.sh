#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$ROOT/scripts/rust-core-runtime-ci-guard.sh"
rust_core_runtime_require_github_hosted_runner "$ROOT"
BIN="${1:-$ROOT/rust-core/target/x86_64-unknown-linux-musl/release/doh-health-monitor}"
[[ -x "$BIN" ]] || { echo "Rust daemon binary is not executable: $BIN" >&2; exit 1; }
command -v python3 >/dev/null
if [[ "${RUST_CORE_RUNTIME_HOST_STATE_ONLY:-0}" != "1" ]]; then
    python3 "$ROOT/scripts/test-rust-core-emulators.py"
fi
command -v curl >/dev/null
command -v sudo >/dev/null
command -v openssl >/dev/null
command -v ip >/dev/null
command -v update-ca-certificates >/dev/null
sudo -n true

"$BIN" --version | grep -Eq '^doh-health-monitor [0-9]+\.[0-9]+\.[0-9]+$'
"$BIN" --self-check | grep 'ui=index.html:.*app.js:' >/dev/null

# The emulator uses fixed host resources (1.1.1.1/32 and a system CA path).
# Serialize before allocating test state so a rejected parallel run leaks nothing.
command -v flock >/dev/null
exec 9>/tmp/rust-core-runtime-audit.lock
flock -n 9 || { echo "another Rust Core runtime audit is already running" >&2; exit 1; }

TMP="$(mktemp -d)"
# Exercise the production root:root plugin-root contract with a binary installed
# into an isolated package-shaped tree. The CI caller runs this harness as root.
PLUGIN_ROOT="$TMP/plugin"
PACKAGE_ID="$(jq -r '.id' "$ROOT/manifest.json")"
PACKAGE_VERSION="$(jq -r '.version' "$ROOT/manifest.json")"
PACKAGE="$ROOT/dist/$PACKAGE_ID-v$PACKAGE_VERSION.zip"
[[ -f "$PACKAGE" ]] || { echo "Built plugin package is missing: $PACKAGE" >&2; exit 1; }
install -d -o root -g root -m 0755 "$PLUGIN_ROOT"
unzip -q "$PACKAGE" -d "$PLUGIN_ROOT"
chown -R root:root "$PLUGIN_ROOT"
BIN="$PLUGIN_ROOT/bin/$PACKAGE_ID"
[[ -x "$BIN" ]] || { echo "Packaged Rust daemon is not executable: $BIN" >&2; exit 1; }
CERT_PATH="/usr/local/share/ca-certificates/rust-core-audit-ca.crt"
CERT_BACKUP="$TMP/original-rust-core-audit-ca.crt"
CERT_PREEXISTING=0
CERT_INSTALL_ATTEMPTED=0
LOOPBACK_ADD_ATTEMPTED=0
LOOPBACK_LABEL="lo:ra-${BASHPID}"
SECONDARY_LOOPBACK_LABEL="lo:sa-${BASHPID}"
QUAD_LOOPBACK_LABEL="lo:qa-${BASHPID}"
IPV6_ADDRESS="2606:4700:4700::1111"
IPV6_ADDR_ADD_ATTEMPTED=0
SECONDARY_ADDR_ADD_ATTEMPTED=0
QUAD_ADDR_ADD_ATTEMPTED=0
DATA="$TMP/data"
LOG="$TMP/daemon.log"
mkdir -m 700 "$DATA"
cp "$ROOT/defaults/config.json" "$DATA/config.json"
printf 'smoke.com;192.0.2.123;\n' > "$DATA/local-hosts.txt"
# Publish a valid non-empty SRC generation so all audit A names are known
# non-members and must take the Quad DoH route (unknown membership fails closed).
printf 'src-member.audit.com\n' > "$DATA/smart-hosts-src.txt"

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
config["initialized"] = True
config["dns_listen_udp"] = f"127.0.0.1:{dns_port}"
config["dns_listen_tcp"] = f"127.0.0.1:{dns_port}"
config["http_listen"] = f"127.0.0.1:{http_port}"
# Keep the fixture stable during this smoke test. It deliberately rewrites
# tst-domen.txt after the initial DoH probe; a short reload interval could
# race the feature CLI assertions by normalizing config.json mid-test.
config["reload_interval_seconds"] = 300
# Permit the one-second stale-cache fixture used by the live DoH emulator.
config["cache"]["min_ttl_seconds"] = 0
# Keep deliberately slow HTTP responses above the client timeout while the
# overall DNS deadline still bounds the test query.
config["doh_timeout_seconds"] = 3
config["dns_query_timeout_seconds"] = 4
# Keep the stress phase deterministic: a 32-request gate and a 64-entry FIFO cache.
config["dns_max_concurrent"] = 32
config["cache"]["max_entries"] = 64
config["cache"]["max_bytes"] = 65536
config["upstreams"] = [
    {"id": "valid", "name": "Valid bootstrap endpoint"},
    {"id": "truncated", "name": "Truncated bootstrap endpoint"},
    {"id": "badcert", "name": "Wrong certificate hostname"},
    {"id": "malformed", "name": "Malformed bootstrap authority section"},
    {"id": "extended", "name": "EDNS extended RCODE bootstrap response"},
    {"id": "loss", "name": "Dropped bootstrap UDP response"},
    {"id": "delay", "name": "Delayed bootstrap UDP response"},
    {"id": "duplicate", "name": "Duplicated bootstrap UDP response"},
    {"id": "untrusted", "name": "Untrusted TLS certificate"},
    {"id": "expired", "name": "Expired TLS certificate"},
]
config["groups"] = [{"id": "google", "upstreams": ["valid", "truncated", "badcert", "malformed", "extended", "loss", "delay", "duplicate", "untrusted", "expired"]}]
config["bootstrap_resolvers"] = ["::1", "127.0.0.1"]
config["quad_doh_url"] = "https://quad.bootstrap-audit.invalid/dns-query"
config["quad_doh_timeout_seconds"] = 3
config["quad_doh_bootstrap_resolvers"] = ["::1", "127.0.0.1"]
config["smart_hosts_enabled"] = False
config["gemini_api"]["enabled"] = False
with open(path, "w", encoding="utf-8") as stream:
    json.dump(config, stream)
    stream.write("\n")
PY
printf 'valid;https://valid.bootstrap-audit.invalid/dns-query\ntruncated;https://truncated.bootstrap-audit.invalid/dns-query\nbadcert;https://badcert.bootstrap-audit.invalid/dns-query\nmalformed;https://malformed.bootstrap-audit.invalid/dns-query\nextended;https://extended.bootstrap-audit.invalid/dns-query\nloss;https://loss.bootstrap-audit.invalid/dns-query\ndelay;https://delay.bootstrap-audit.invalid/dns-query\nduplicate;https://duplicate.bootstrap-audit.invalid/dns-query\nuntrusted;https://untrusted.bootstrap-audit.invalid:444/dns-query\nexpired;https://expired.bootstrap-audit.invalid:445/dns-query\n' > "$DATA/doh-servers.txt"
printf 'probe.bootstrap-audit.invalid;A;1;https://probe.bootstrap-audit.invalid/;200;0\n' > "$DATA/tst-domen.txt"

PID=""
WEB_PID=""
WEB_READ_FD=""
WEB_WRITE_FD=""
BOOTSTRAP_PID=""
BOOTSTRAP_LAUNCH_PID=""
HTTPS_PID=""
HTTPS_LAUNCH_PID=""
UNTRUSTED_HTTPS_PID=""
UNTRUSTED_HTTPS_LAUNCH_PID=""
EXPIRED_HTTPS_PID=""
EXPIRED_HTTPS_LAUNCH_PID=""
IPV6_HTTPS_PID=""
IPV6_HTTPS_LAUNCH_PID=""
IPV6_DAEMON_PID=""
SECONDARY_HTTPS_PID=""
SECONDARY_HTTPS_LAUNCH_PID=""
QUAD_HTTPS_PID=""
QUAD_HTTPS_LAUNCH_PID=""
XRAY_PID=""
STAGE7_PID=""
SLOW_QUERY_PID=""
cleanup() {
    local status=$?
    trap - EXIT INT TERM
    if [[ -n "$WEB_WRITE_FD" ]]; then
        eval "exec ${WEB_WRITE_FD}>&-" || true
        WEB_WRITE_FD=""
    fi
    if [[ -n "$SLOW_QUERY_PID" ]]; then
        kill -TERM "$SLOW_QUERY_PID" 2>/dev/null || true
        wait "$SLOW_QUERY_PID" 2>/dev/null || true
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
    if [[ -n "$IPV6_DAEMON_PID" ]] && kill -0 "$IPV6_DAEMON_PID" 2>/dev/null; then
        kill -TERM "$IPV6_DAEMON_PID" 2>/dev/null || true
        wait "$IPV6_DAEMON_PID" 2>/dev/null || true
    fi
    if [[ -n "$XRAY_PID" ]] && kill -0 "$XRAY_PID" 2>/dev/null; then
        kill -TERM "$XRAY_PID" 2>/dev/null || true
        wait "$XRAY_PID" 2>/dev/null || true
    fi
    if [[ -n "$STAGE7_PID" ]] && kill -0 "$STAGE7_PID" 2>/dev/null; then
        kill -TERM "$STAGE7_PID" 2>/dev/null || true
        wait "$STAGE7_PID" 2>/dev/null || true
    fi
    if [[ -n "$SECONDARY_HTTPS_PID" ]]; then
        sudo -n kill -TERM "$SECONDARY_HTTPS_PID" 2>/dev/null || true
    elif [[ -n "$SECONDARY_HTTPS_LAUNCH_PID" ]]; then
        sudo -n kill -TERM "$SECONDARY_HTTPS_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$SECONDARY_HTTPS_LAUNCH_PID" ]]; then
        wait "$SECONDARY_HTTPS_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$QUAD_HTTPS_PID" ]]; then
        sudo -n kill -TERM "$QUAD_HTTPS_PID" 2>/dev/null || true
    elif [[ -n "$QUAD_HTTPS_LAUNCH_PID" ]]; then
        sudo -n kill -TERM "$QUAD_HTTPS_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$QUAD_HTTPS_LAUNCH_PID" ]]; then
        wait "$QUAD_HTTPS_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$HTTPS_PID" ]]; then
        sudo -n kill -TERM "$HTTPS_PID" 2>/dev/null || true
    elif [[ -n "$HTTPS_LAUNCH_PID" ]]; then
        sudo -n kill -TERM "$HTTPS_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$HTTPS_LAUNCH_PID" ]]; then
        wait "$HTTPS_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$UNTRUSTED_HTTPS_PID" ]]; then
        sudo -n kill -TERM "$UNTRUSTED_HTTPS_PID" 2>/dev/null || true
    elif [[ -n "$UNTRUSTED_HTTPS_LAUNCH_PID" ]]; then
        sudo -n kill -TERM "$UNTRUSTED_HTTPS_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$UNTRUSTED_HTTPS_LAUNCH_PID" ]]; then
        wait "$UNTRUSTED_HTTPS_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$EXPIRED_HTTPS_PID" ]]; then
        sudo -n kill -TERM "$EXPIRED_HTTPS_PID" 2>/dev/null || true
    elif [[ -n "$EXPIRED_HTTPS_LAUNCH_PID" ]]; then
        sudo -n kill -TERM "$EXPIRED_HTTPS_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$EXPIRED_HTTPS_LAUNCH_PID" ]]; then
        wait "$EXPIRED_HTTPS_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$IPV6_HTTPS_PID" ]]; then
        sudo -n kill -TERM "$IPV6_HTTPS_PID" 2>/dev/null || true
    elif [[ -n "$IPV6_HTTPS_LAUNCH_PID" ]]; then
        sudo -n kill -TERM "$IPV6_HTTPS_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$IPV6_HTTPS_LAUNCH_PID" ]]; then
        wait "$IPV6_HTTPS_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_PID" ]]; then
        sudo -n kill -TERM "$BOOTSTRAP_PID" 2>/dev/null || true
    elif [[ -n "$BOOTSTRAP_LAUNCH_PID" ]]; then
        sudo -n kill -TERM "$BOOTSTRAP_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ -n "$BOOTSTRAP_LAUNCH_PID" ]]; then
        wait "$BOOTSTRAP_LAUNCH_PID" 2>/dev/null || true
    fi
    if [[ "$IPV6_ADDR_ADD_ATTEMPTED" == "1" ]] \
        && sudo -n ip -o -6 addr show dev lo | grep -F "$IPV6_ADDRESS/128" >/dev/null; then
        if ! sudo -n ip -6 addr del "$IPV6_ADDRESS/128" dev lo; then
            echo "failed to remove audit-owned IPv6 loopback address $IPV6_ADDRESS" >&2
            [[ "$status" != "0" ]] || status=1
        elif sudo -n ip -o -6 addr show dev lo | grep -F "$IPV6_ADDRESS/128" >/dev/null; then
            echo "audit-owned IPv6 loopback address remains after cleanup: $IPV6_ADDRESS" >&2
            [[ "$status" != "0" ]] || status=1
        fi
    fi
    if [[ "$SECONDARY_ADDR_ADD_ATTEMPTED" == "1" ]] \
        && sudo -n ip -o -4 addr show dev lo | grep -F " $SECONDARY_LOOPBACK_LABEL" >/dev/null; then
        if ! sudo -n ip addr del 1.0.0.1/32 dev lo label "$SECONDARY_LOOPBACK_LABEL"; then
            echo "failed to remove audit-owned secondary loopback address $SECONDARY_LOOPBACK_LABEL" >&2
            [[ "$status" != "0" ]] || status=1
        fi
    fi
    if [[ "$QUAD_ADDR_ADD_ATTEMPTED" == "1" ]] \
        && sudo -n ip -o -4 addr show dev lo | grep -F " $QUAD_LOOPBACK_LABEL" >/dev/null; then
        if ! sudo -n ip addr del 1.0.0.2/32 dev lo label "$QUAD_LOOPBACK_LABEL"; then
            echo "failed to remove audit-owned Quad loopback address $QUAD_LOOPBACK_LABEL" >&2
            [[ "$status" != "0" ]] || status=1
        fi
    fi
    if [[ "$LOOPBACK_ADD_ATTEMPTED" == "1" ]] \
        && sudo -n ip -o -4 addr show dev lo | grep -F " $LOOPBACK_LABEL" >/dev/null; then
        if ! sudo -n ip addr del 1.1.1.1/32 dev lo label "$LOOPBACK_LABEL"; then
            echo "failed to remove audit-owned loopback address $LOOPBACK_LABEL" >&2
            [[ "$status" != "0" ]] || status=1
        elif sudo -n ip -o -4 addr show dev lo | grep -F " $LOOPBACK_LABEL" >/dev/null; then
            echo "audit-owned loopback address remains after cleanup: $LOOPBACK_LABEL" >&2
            [[ "$status" != "0" ]] || status=1
        fi
    fi
    if [[ "$CERT_INSTALL_ATTEMPTED" == "1" ]]; then
        if [[ "$CERT_PREEXISTING" == "1" ]]; then
            if ! sudo -n cp -a "$CERT_BACKUP" "$CERT_PATH"; then
                echo "failed to restore pre-existing audit CA file" >&2
                [[ "$status" != "0" ]] || status=1
            elif ! sudo -n cmp -s "$CERT_BACKUP" "$CERT_PATH"; then
                echo "pre-existing audit CA file differs after restoration" >&2
                [[ "$status" != "0" ]] || status=1
            fi
        else
            if ! sudo -n rm -f "$CERT_PATH"; then
                echo "failed to remove audit-created CA file" >&2
                [[ "$status" != "0" ]] || status=1
            elif sudo -n test -e "$CERT_PATH"; then                echo "audit-created CA file remains after cleanup" >&2
                [[ "$status" != "0" ]] || status=1
            fi
        fi
        if ! sudo -n update-ca-certificates >/dev/null; then
            echo "failed to refresh CA trust store after cleanup" >&2
            [[ "$status" != "0" ]] || status=1
        fi
    fi
    if ! rm -rf "$TMP"; then
        echo "failed to remove runtime audit temporary directory" >&2
        [[ "$status" != "0" ]] || status=1
    fi
    exit "$status"
}
# Install EXIT cleanup before inspecting host state so even a failed
# snapshot/check cannot leave the temporary directory behind. Signal handlers
# exit with conventional statuses; EXIT then performs cleanup exactly once.
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if sudo -n test -e "$CERT_PATH"; then
    CERT_PREEXISTING=1
    sudo -n cp -a "$CERT_PATH" "$CERT_BACKUP"
fi
if sudo -n ip -o -4 addr show dev lo | grep -Eq ' inet 1[.]1[.]1[.]1/32([[:space:]]|$)'; then
    LOOPBACK_PREEXISTING=1
else
    LOOPBACK_PREEXISTING=0
fi

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$TMP/audit-ca.key" -out "$TMP/audit-ca.crt" \
    -subj "/CN=Rust Core Audit CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
openssl req -new -newkey rsa:2048 -nodes \
    -keyout "$TMP/doh-server.key" -out "$TMP/doh-server.csr" \
    -subj "/CN=valid.bootstrap-audit.invalid"
cat > "$TMP/doh-server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:valid.bootstrap-audit.invalid,DNS:secondary.bootstrap-audit.invalid,DNS:quad.bootstrap-audit.invalid,DNS:probe.bootstrap-audit.invalid,DNS:ipv6.bootstrap-audit.invalid,DNS:site.audit.com
EOF
openssl x509 -req -in "$TMP/doh-server.csr" \
    -CA "$TMP/audit-ca.crt" -CAkey "$TMP/audit-ca.key" -CAcreateserial \
    -out "$TMP/doh-server.crt" -days 1 -sha256 -extfile "$TMP/doh-server.ext"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$TMP/untrusted-server.key" -out "$TMP/untrusted-server.crt" \
    -subj "/CN=untrusted.bootstrap-audit.invalid" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
    -addext "extendedKeyUsage=serverAuth" \
    -addext "subjectAltName=DNS:untrusted.bootstrap-audit.invalid"
openssl req -new -newkey rsa:2048 -nodes \
    -keyout "$TMP/expired-server.key" -out "$TMP/expired-server.csr" \
    -subj "/CN=expired.bootstrap-audit.invalid"
mkdir "$TMP/ca-newcerts"
: > "$TMP/ca-index.txt"
printf '1000\n' > "$TMP/ca-serial"
cat > "$TMP/expired-ca.cnf" <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = $TMP
database = \$dir/ca-index.txt
new_certs_dir = \$dir/ca-newcerts
certificate = \$dir/audit-ca.crt
private_key = \$dir/audit-ca.key
serial = \$dir/ca-serial
default_md = sha256
policy = policy_any
unique_subject = no
[ policy_any ]
commonName = supplied
[ expired_server ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:expired.bootstrap-audit.invalid
EOF
openssl ca -batch -config "$TMP/expired-ca.cnf" -extensions expired_server \
    -in "$TMP/expired-server.csr" -out "$TMP/expired-server.crt" \
    -startdate 20200101000000Z -enddate 20200102000000Z
openssl verify -CAfile "$TMP/audit-ca.crt" "$TMP/expired-server.crt" \
    >"$TMP/expired-cert-verify.log" 2>&1 && {
        echo "expired TLS certificate unexpectedly verified successfully" >&2
        exit 1
    }
grep -Fq 'certificate has expired' "$TMP/expired-cert-verify.log" || {
    cat "$TMP/expired-cert-verify.log" >&2
    echo "expired TLS certificate did not fail for expiry" >&2
    exit 1
}
CERT_INSTALL_ATTEMPTED=1
sudo -n install -m 0644 "$TMP/audit-ca.crt" "$CERT_PATH"
sudo -n update-ca-certificates >/dev/null
if [[ "$LOOPBACK_PREEXISTING" != "1" ]]; then
    # Label the test-owned address so cleanup can identify it even if the
    # process is interrupted between ip addr add and recording completion.
    LOOPBACK_ADD_ATTEMPTED=1
    sudo -n ip addr add 1.1.1.1/32 dev lo label "$LOOPBACK_LABEL"
fi
if ! sudo -n ip -o -4 addr show dev lo | grep -Eq ' inet 1[.]0[.]0[.]2/32([[:space:]]|$)'; then
    QUAD_ADDR_ADD_ATTEMPTED=1
    sudo -n ip addr add 1.0.0.2/32 dev lo label "$QUAD_LOOPBACK_LABEL"
fi

# The preservation harness exercises the exact production host-resource setup and
# EXIT cleanup, but intentionally skips all daemon/DNS/Xray runtime scenarios.
if [[ "${RUST_CORE_RUNTIME_HOST_STATE_ONLY:-0}" == "1" ]]; then
    echo "Rust runtime host-state setup complete; exiting through production cleanup."
    exit 0
fi

sudo -n env DOH_HTTPS_PID_FILE="$TMP/doh-https.pid" DOH_HTTPS_SITE_HOST="site.audit.com" python3 "$ROOT/scripts/rust-core-doh-https-emulator.py" \
    "$TMP/doh-server.crt" "$TMP/doh-server.key" 443 >"$TMP/doh-https.log" 2>&1 &
HTTPS_LAUNCH_PID=$!
for _ in $(seq 1 50); do
    if [[ -s "$TMP/doh-https.pid" ]]; then
        HTTPS_PID="$(cat "$TMP/doh-https.pid")"
    fi
    if grep -Fq 'DOH_HTTPS_EMULATOR_READY' "$TMP/doh-https.log" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$HTTPS_LAUNCH_PID" 2>/dev/null; then
        cat "$TMP/doh-https.log" >&2
        echo "Python TLS DoH emulator failed to start" >&2
        exit 1
    fi
    sleep 0.1
done
grep -Fq 'DOH_HTTPS_EMULATOR_READY' "$TMP/doh-https.log" || {
    cat "$TMP/doh-https.log" >&2
    echo "Python TLS DoH emulator did not become ready" >&2
    exit 1
}

sudo -n env DOH_HTTPS_PID_FILE="$TMP/untrusted-doh-https.pid" python3 "$ROOT/scripts/rust-core-doh-https-emulator.py" \
    "$TMP/untrusted-server.crt" "$TMP/untrusted-server.key" 444 >"$TMP/untrusted-doh-https.log" 2>&1 &
UNTRUSTED_HTTPS_LAUNCH_PID=$!
for _ in $(seq 1 50); do
    if [[ -s "$TMP/untrusted-doh-https.pid" ]]; then
        UNTRUSTED_HTTPS_PID="$(cat "$TMP/untrusted-doh-https.pid")"
    fi
    if grep -Fq "DOH_HTTPS_EMULATOR_READY" "$TMP/untrusted-doh-https.log" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$UNTRUSTED_HTTPS_LAUNCH_PID" 2>/dev/null; then
        cat "$TMP/untrusted-doh-https.log" >&2
        echo "Untrusted TLS DoH emulator failed to start" >&2
        exit 1
    fi
    sleep 0.1
done
grep -Fq "DOH_HTTPS_EMULATOR_READY" "$TMP/untrusted-doh-https.log" || {
    cat "$TMP/untrusted-doh-https.log" >&2
    echo "Untrusted TLS DoH emulator did not become ready" >&2
    exit 1
}

sudo -n env DOH_HTTPS_PID_FILE="$TMP/expired-doh-https.pid" python3 "$ROOT/scripts/rust-core-doh-https-emulator.py" \
    "$TMP/expired-server.crt" "$TMP/expired-server.key" 445 >"$TMP/expired-doh-https.log" 2>&1 &
EXPIRED_HTTPS_LAUNCH_PID=$!
for _ in $(seq 1 50); do
    if [[ -s "$TMP/expired-doh-https.pid" ]]; then
        EXPIRED_HTTPS_PID="$(cat "$TMP/expired-doh-https.pid")"
    fi
    if grep -Fq "DOH_HTTPS_EMULATOR_READY" "$TMP/expired-doh-https.log" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$EXPIRED_HTTPS_LAUNCH_PID" 2>/dev/null; then
        cat "$TMP/expired-doh-https.log" >&2
        echo "Expired TLS DoH emulator failed to start" >&2
        exit 1
    fi
    sleep 0.1
done
grep -Fq "DOH_HTTPS_EMULATOR_READY" "$TMP/expired-doh-https.log" || {
    cat "$TMP/expired-doh-https.log" >&2
    echo "Expired TLS DoH emulator did not become ready" >&2
    exit 1
}

sudo -n env BOOTSTRAP_IPV6=1 BOOTSTRAP_PID_FILE="$TMP/bootstrap-dns.pid" python3 "$ROOT/scripts/rust-core-bootstrap-dns-emulator.py" >"$TMP/bootstrap-dns.log" 2>&1 &
BOOTSTRAP_LAUNCH_PID=$!
for _ in $(seq 1 50); do
    if [[ -s "$TMP/bootstrap-dns.pid" ]]; then
        BOOTSTRAP_PID="$(cat "$TMP/bootstrap-dns.pid")"
    fi
    if grep -Fq 'BOOTSTRAP_DNS_EMULATOR_READY' "$TMP/bootstrap-dns.log" 2>/dev/null && grep -Fq 'BOOTSTRAP_DNS_EMULATOR_IPV6_READY' "$TMP/bootstrap-dns.log" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$BOOTSTRAP_LAUNCH_PID" 2>/dev/null; then
        cat "$TMP/bootstrap-dns.log" >&2
        echo "Python bootstrap DNS emulator failed to start" >&2
        exit 1
    fi
    sleep 0.1
done
grep -Fq 'BOOTSTRAP_DNS_EMULATOR_READY' "$TMP/bootstrap-dns.log" && grep -Fq 'BOOTSTRAP_DNS_EMULATOR_IPV6_READY' "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "Python bootstrap DNS emulator did not become ready on IPv4 and IPv6 loopback" >&2
    exit 1
}

# All non-SRC A queries in this runtime audit must use the independent Quad
# DoH branch. ActiveDoH also retains the existing forwarding path for non-A types.
sudo -n env DOH_HTTPS_PID_FILE="$TMP/runtime-quad-doh-https.pid" \
    DOH_HTTPS_VALID_HOST="quad.bootstrap-audit.invalid" \
    DOH_HTTPS_SITE_HOST="site.audit.com" \
    DOH_HTTPS_A_RECORD="192.0.2.123" \
    python3 "$ROOT/scripts/rust-core-doh-https-emulator.py" \
    "$TMP/doh-server.crt" "$TMP/doh-server.key" 443 "1.0.0.2" \
    >"$TMP/runtime-quad-doh-https.log" 2>&1 &
QUAD_HTTPS_LAUNCH_PID=$!
for _ in $(seq 1 50); do
    if [[ -s "$TMP/runtime-quad-doh-https.pid" ]]; then
        QUAD_HTTPS_PID="$(cat "$TMP/runtime-quad-doh-https.pid")"
    fi
    grep -Fq 'DOH_HTTPS_EMULATOR_READY' "$TMP/runtime-quad-doh-https.log" 2>/dev/null && break
    kill -0 "$QUAD_HTTPS_LAUNCH_PID" 2>/dev/null || { cat "$TMP/runtime-quad-doh-https.log" >&2; exit 1; }
    sleep 0.1
done
grep -Fq 'DOH_HTTPS_EMULATOR_READY' "$TMP/runtime-quad-doh-https.log" || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "independent Quad DoH emulator did not become ready" >&2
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
        && grep -Fq 'TCP badcert.bootstrap-audit.invalid qtype=1 response=complete' "$TMP/bootstrap-dns.log" \
        && grep -Fq 'TCP malformed.bootstrap-audit.invalid qtype=1 response=malformed-authority' "$TMP/bootstrap-dns.log" \
        && grep -Fq 'TCP extended.bootstrap-audit.invalid qtype=1 response=extended-rcode' "$TMP/bootstrap-dns.log" \
        && grep -Fq 'UDP loss.bootstrap-audit.invalid qtype=1 response=dropped' "$TMP/bootstrap-dns.log" \
        && grep -Fq 'UDP delay.bootstrap-audit.invalid qtype=1 response=scheduled' "$TMP/bootstrap-dns.log" \
        && grep -Fq 'UDP delay.bootstrap-audit.invalid qtype=1 response=delayed-TC' "$TMP/bootstrap-dns.log" \
        && grep -Fq 'TCP delay.bootstrap-audit.invalid qtype=1 response=complete' "$TMP/bootstrap-dns.log" \
        && grep -Fq 'UDP duplicate.bootstrap-audit.invalid qtype=1 response=TC' "$TMP/bootstrap-dns.log" \
        && grep -Fq 'UDP duplicate.bootstrap-audit.invalid qtype=1 response=duplicate-TC' "$TMP/bootstrap-dns.log" \
        && grep -Fq 'TCP duplicate.bootstrap-audit.invalid qtype=1 response=complete' "$TMP/bootstrap-dns.log" \
        && grep -Fq "TCP untrusted.bootstrap-audit.invalid qtype=1 response=complete" "$TMP/bootstrap-dns.log" \
        && grep -Fq "DOH_HTTPS_EMULATOR_READY" "$TMP/untrusted-doh-https.log" \
        && ! grep -Eq "^(GET|POST) host=untrusted.bootstrap-audit.invalid" "$TMP/untrusted-doh-https.log" \
        && grep -Fq "TCP expired.bootstrap-audit.invalid qtype=1 response=complete" "$TMP/bootstrap-dns.log" \
        && grep -Fq "DOH_HTTPS_EMULATOR_READY" "$TMP/expired-doh-https.log" \
        && ! grep -Eq "^(GET|POST) host=expired.bootstrap-audit.invalid" "$TMP/expired-doh-https.log" \
        && grep -Fq "certificate has expired" "$TMP/expired-cert-verify.log" \
        && awk '/UDP duplicate.bootstrap-audit.invalid qtype=1 response=TC/ { first=NR } /UDP duplicate.bootstrap-audit.invalid qtype=1 response=duplicate-TC/ { duplicate=NR } END { exit !(first > 0 && duplicate > first) }' "$TMP/bootstrap-dns.log" \
        && awk '/UDP valid.bootstrap-audit.invalid qtype=1 response=TC/ { fast=NR } /UDP delay.bootstrap-audit.invalid qtype=1 response=delayed-TC/ { delayed=NR } END { exit !(fast > 0 && delayed > fast) }' "$TMP/bootstrap-dns.log" \
        && grep -F 'ACTIVE_DOH bootstrap refresh completed configured=10' "$LOG" | grep -F 'resolved=6' >/dev/null \
        && grep -F 'ACTIVE_DOH bootstrap refresh completed configured=10' "$LOG" | grep -F 'resolution_failed=4' >/dev/null \
        && grep -F 'ACTIVE_DOH bootstrap refresh completed configured=10' "$LOG" | grep -F 'endpoint_probe_successes=1' >/dev/null \
        && grep -F 'ACTIVE_DOH bootstrap refresh completed configured=10' "$LOG" | grep -F 'endpoint_probe_failures=5' >/dev/null \
        && grep -Fq 'ACTIVE_DOH selected server=valid' "$LOG" \
        && grep -Fq 'POST host=valid.bootstrap-audit.invalid qname=example.com qtype=1 status=200' "$TMP/doh-https.log" \
        && grep -Fq 'POST host=valid.bootstrap-audit.invalid qname=probe.bootstrap-audit.invalid qtype=1 status=200' "$TMP/doh-https.log" \
        && grep -Fq 'GET host=probe.bootstrap-audit.invalid path=/ status=200' "$TMP/doh-https.log"; then
        BOOTSTRAP_OK=1
        break
    fi
    sleep 0.1
done
if [[ "$BOOTSTRAP_OK" != "1" ]]; then
    cat "$TMP/bootstrap-dns.log" >&2
    cat "$LOG" >&2
    echo "Rust IPv6 bootstrap DNS UDP/TCP fallback or TC rejection was not observed" >&2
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
python3 "$ROOT/scripts/rust-core-audit-emulator.py" "$DNS_PORT" "$HTTP_PORT" "$TMP/runtime-quad-doh-https.log"
for spec in "nxdomain.audit.com:1" "nodata.audit.com:1" "negative-no-soa.audit.com:2"; do
    name="${spec%%:*}"
    expected="${spec##*:}"
    actual="$(grep -Fc "POST host=quad.bootstrap-audit.invalid qname=$name qtype=1 status=200" "$TMP/runtime-quad-doh-https.log" || true)"
    [[ "$actual" == "$expected" ]] || {
        cat "$TMP/runtime-quad-doh-https.log" >&2
        echo "negative DNS cache forwarding count for $name was $actual, expected $expected" >&2
        exit 1
    }
done
STALE_FORWARDS="$(grep -Ec 'POST host=quad.bootstrap-audit.invalid qname=stale.audit.com qtype=1 status=(200|503)' "$TMP/runtime-quad-doh-https.log" || true)"
[[ "$STALE_FORWARDS" == "2" ]] || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "Quad DoH must not serve stale DNS data; expected one initial success and one failed upstream attempt followed by short-lived cached SERVFAILs (forwarded=$STALE_FORWARDS)" >&2
    exit 1
}
COALESCED_FORWARDS="$(grep -Fc 'POST host=quad.bootstrap-audit.invalid qname=coalesce.audit.com qtype=1 status=200' "$TMP/runtime-quad-doh-https.log" || true)"
[[ "$COALESCED_FORWARDS" == "1" ]] || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "32 same-key DNS requests were not coalesced into exactly one DoH transaction (forwarded=$COALESCED_FORWARDS)" >&2
    exit 1
}
grep -Fq 'POST host=quad.bootstrap-audit.invalid qname=upstream.audit.com qtype=1 status=200' "$TMP/runtime-quad-doh-https.log" || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "non-member A query did not use the independent Quad DoH endpoint" >&2
    exit 1
}
BAD_RESPONSE_FORWARDS="$(grep -Fc 'POST host=quad.bootstrap-audit.invalid qname=bad-response.audit.com qtype=1 status=200' "$TMP/runtime-quad-doh-https.log" || true)"
[[ "$BAD_RESPONSE_FORWARDS" == "1" ]] || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "Invalid Quad DoH response must be rejected once, with the repeated request served as a short-lived cached SERVFAIL (forwarded=$BAD_RESPONSE_FORWARDS)" >&2
    exit 1
}
MALFORMED_RESPONSE_FORWARDS="$(grep -Fc 'POST host=quad.bootstrap-audit.invalid qname=malformed-record.audit.com qtype=1 status=200' "$TMP/runtime-quad-doh-https.log" || true)"
[[ "$MALFORMED_RESPONSE_FORWARDS" == "1" ]] || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "Malformed DoH answer was not exercised exactly once (forwarded=$MALFORMED_RESPONSE_FORWARDS)" >&2
    exit 1
}
BAD_RDATA_FORWARDS="$(grep -Fc 'POST host=quad.bootstrap-audit.invalid qname=malformed-rdata.audit.com qtype=1 status=200' "$TMP/runtime-quad-doh-https.log" || true)"
[[ "$BAD_RDATA_FORWARDS" == "1" ]] || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "Invalid A-record RDATA was not exercised exactly once (forwarded=$BAD_RDATA_FORWARDS)" >&2
    exit 1
}

for spec in \
    "http-404.audit.com:404:1" \
    "http-503.audit.com:503:1" \
    "http-content-type.audit.com:200:1" \
    "http-short-body.audit.com:200:1" \
    "http-oversize-body.audit.com:200:1"; do
    IFS=: read -r name expected_status expected_count <<< "$spec"
    actual="$(grep -Fc "POST host=quad.bootstrap-audit.invalid qname=$name qtype=1 status=$expected_status" "$TMP/runtime-quad-doh-https.log" || true)"
    [[ "$actual" == "$expected_count" ]] || {
        cat "$TMP/runtime-quad-doh-https.log" >&2
        echo "DoH HTTP fault $name forwarding count was $actual, expected $expected_count" >&2
        exit 1
    }
done
grep -Fq 'POST host=quad.bootstrap-audit.invalid qname=slow-headers.audit.com qtype=1 status=slow-headers-start' "$TMP/runtime-quad-doh-https.log" || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "slow DoH response headers were not exercised" >&2
    exit 1
}
grep -Fq 'POST host=quad.bootstrap-audit.invalid qname=slow-body.audit.com qtype=1 status=slow-body-start' "$TMP/runtime-quad-doh-https.log" || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "slow DoH response body was not exercised" >&2
    exit 1
}
grep -Fq 'POST host=quad.bootstrap-audit.invalid qname=request-reset.audit.com qtype=1 status=request-reset' "$TMP/runtime-quad-doh-https.log" || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "DoH request-stage TCP reset was not exercised" >&2
    exit 1
}
grep -Fq 'POST host=quad.bootstrap-audit.invalid qname=response-reset.audit.com qtype=1 status=response-reset' "$TMP/runtime-quad-doh-https.log" || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "DoH response-stage TCP reset was not exercised" >&2
    exit 1
}
grep -Fq 'POST host=quad.bootstrap-audit.invalid qname=arm-handshake-reset.audit.com qtype=1 status=handshake-reset-armed' "$TMP/runtime-quad-doh-https.log" || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "TLS handshake reset fixture was not armed" >&2
    exit 1
}
grep -Fq 'TLS_HANDSHAKE_RESET' "$TMP/runtime-quad-doh-https.log" || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "DoH TLS handshake TCP reset was not exercised" >&2
    exit 1
}
# Restore the deliberately check-free fixture used to verify that the retired
# SmartDNS toggle CLI commands are rejected; the DoH probe fixture above is only for this integration test.
printf 'smoke.com;A;0;;;0\n' > "$DATA/tst-domen.txt"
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
response = bytearray()
while b"\r\n\r\n" not in response:
    chunk = sock.recv(512)
    if not chunk:
        break
    response.extend(chunk)
sock.close()
assert bytes(response).startswith(b"HTTP/1.1 204 "), bytes(response)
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

FEATURE_STATUS_JSON="$(LUCX_PLUGIN_DATA="$DATA" "$BIN" features status --json)"
jq -e '
  .ok == true and
  .initialized == true and
  .dns_subsystem == "active" and
  .runtime_status_available == true and
  (.smartdns_endpoint_health | IN("healthy", "degraded", "unavailable")) and
  (.smartdns_active | type == "boolean") and
  (.src_updater_state | IN("pending", "healthy", "degraded")) and
  (.smartdns_prewarmer_state | IN("disabled", "pending", "ready", "partial", "degraded")) and
  (.quad_doh_available | type == "boolean") and
  (.quad_doh_hostname | type == "string" and length > 0)
' <<<"$FEATURE_STATUS_JSON" >/dev/null || {
  echo "features status --json did not expose the current authenticated runtime subsystem status" >&2
  exit 1
}

# ActiveDoH + SmartDNS is mandatory and has no independent enable/disable CLI.
for action in enable disable; do
    if LUCX_PLUGIN_DATA="$DATA" "$BIN" features smartdns "$action" >"$TMP/smartdns-$action.out" 2>&1; then
        echo "features smartdns $action unexpectedly accepted a retired toggle" >&2
        exit 1
    fi
    grep -q 'features status \[--json\]' "$TMP/smartdns-$action.out"
done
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
question = b"\x05smoke\x03com\x00" + struct.pack("!HH", 1, 1)
query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + question
expected = b"\xc0\x00\x02\x7b"

udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(15)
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
    cat "$TMP/web.log" >&2    echo "temporary Web UI exited unsuccessfully after supervisor pipe EOF" >&2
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
# Start an uncached DNS query whose DoH upstream deliberately stalls.
# SIGTERM must cancel the in-flight request instead of waiting for the HTTP timeout.
python3 - "$DNS_PORT" >"$TMP/slow-query.log" 2>&1 <<'PY' &
import socket
import struct
import sys

port = int(sys.argv[1])
labels = ("slow-shutdown", "audit", "com")
qname = b"".join(bytes((len(label),)) + label.encode("ascii") for label in labels) + b"\x00"
query = struct.pack("!HHHHHH", 0xD055, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.settimeout(3)
udp.sendto(query, ("127.0.0.1", port))
try:
    response, _ = udp.recvfrom(4096)
    print("SLOW_QUERY_RESPONSE", response.hex(), flush=True)
except socket.timeout:
    print("SLOW_QUERY_TIMEOUT", flush=True)
finally:
    udp.close()
PY
SLOW_QUERY_PID=$!
for _ in $(seq 1 100); do
    if grep -Fq 'qname=slow-shutdown.audit.com qtype=1 status=slow-start' "$TMP/runtime-quad-doh-https.log"; then
        break
    fi
    if ! kill -0 "$SLOW_QUERY_PID" 2>/dev/null; then
        cat "$TMP/slow-query.log" >&2
        echo "slow DNS client exited before reaching the DoH emulator" >&2
        exit 1
    fi
    sleep 0.05
done
grep -Fq 'qname=slow-shutdown.audit.com qtype=1 status=slow-start' "$TMP/runtime-quad-doh-https.log" || {
    cat "$TMP/runtime-quad-doh-https.log" >&2
    echo "slow DNS query never reached the deliberately stalled DoH upstream" >&2
    exit 1
}

SHUTDOWN_STARTED_MS="$(date +%s%3N)"
if ! kill -0 "$PID" 2>/dev/null; then
    cat "$LOG" >&2
    echo "Rust daemon exited before SIGTERM was sent during the stalled DoH request" >&2
    wait "$PID" 2>/dev/null || true
    PID=""
    exit 1
fi
if ! kill -TERM "$PID"; then
    cat "$LOG" >&2
    echo "Could not deliver SIGTERM to Rust daemon during the stalled DoH request" >&2
    exit 1
fi
for _ in $(seq 1 60); do
    PROCESS_STATE="$(ps -o stat= -p "$PID" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ -z "$PROCESS_STATE" || "$PROCESS_STATE" == Z* ]]; then
        break
    fi
    sleep 0.05
done
PROCESS_STATE="$(ps -o stat= -p "$PID" 2>/dev/null | tr -d '[:space:]' || true)"
if [[ -n "$PROCESS_STATE" && "$PROCESS_STATE" != Z* ]]; then
    cat "$LOG" >&2
    kill -KILL "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
    PID=""
    echo "Rust daemon did not cancel its in-flight DoH query promptly on SIGTERM" >&2
    exit 1
fi
if wait "$PID"; then
    DAEMON_EXIT_CODE=0
else
    DAEMON_EXIT_CODE=$?
    cat "$LOG" >&2
    echo "Rust daemon exited with status $DAEMON_EXIT_CODE during SIGTERM shutdown" >&2
    PID=""
    exit 1
fi
PID=""
SHUTDOWN_ELAPSED_MS=$(( $(date +%s%3N) - SHUTDOWN_STARTED_MS ))
[[ "$SHUTDOWN_ELAPSED_MS" -lt 2000 ]] || {
    echo "Rust daemon shutdown took ${SHUTDOWN_ELAPSED_MS}ms with a stalled DoH request" >&2
    exit 1
}

for _ in $(seq 1 70); do
    SLOW_STATE="$(ps -o stat= -p "$SLOW_QUERY_PID" 2>/dev/null | tr -d '[:space:]' || true)"
    if [[ -z "$SLOW_STATE" || "$SLOW_STATE" == Z* ]]; then
        break
    fi
    sleep 0.05
done
SLOW_STATE="$(ps -o stat= -p "$SLOW_QUERY_PID" 2>/dev/null | tr -d '[:space:]' || true)"
if [[ -n "$SLOW_STATE" && "$SLOW_STATE" != Z* ]]; then
    kill -KILL "$SLOW_QUERY_PID" 2>/dev/null || true
    wait "$SLOW_QUERY_PID" 2>/dev/null || true
    SLOW_QUERY_PID=""
    echo "Python slow DNS client did not finish after daemon shutdown" >&2
    exit 1
fi
wait "$SLOW_QUERY_PID" 2>/dev/null || true
SLOW_QUERY_PID=""

# Stop the first-phase Quad emulator before Stage 7 starts its isolated
# endpoint instance on the same loopback IP and port.
if [[ -n "$QUAD_HTTPS_PID" ]]; then
    sudo -n kill -TERM "$QUAD_HTTPS_PID" 2>/dev/null || true
fi
if [[ -n "$QUAD_HTTPS_LAUNCH_PID" ]]; then
    wait "$QUAD_HTTPS_LAUNCH_PID" 2>/dev/null || true
fi
QUAD_HTTPS_PID=""
QUAD_HTTPS_LAUNCH_PID=""

# Exercise an AAAA-only DoH endpoint through the real bootstrap resolver and
# a TLS server bound exclusively to a globally-routable IPv6 loopback address.
if ! sudo -n ip -o -6 addr show dev lo | grep -F "$IPV6_ADDRESS/128" >/dev/null; then
    IPV6_ADDR_ADD_ATTEMPTED=1
    if ! sudo -n ip -6 addr add "$IPV6_ADDRESS/128" dev lo nodad; then
        IPV6_ADDR_ADD_ATTEMPTED=0
        echo "could not add IPv6 loopback address $IPV6_ADDRESS" >&2
        exit 1
    fi
fi

IPV6_DATA="$TMP/ipv6-data"
mkdir -m 700 "$IPV6_DATA"
cp "$ROOT/defaults/config.json" "$IPV6_DATA/config.json"
read -r IPV6_DNS_PORT IPV6_HTTP_PORT < <(python3 - <<'PY'
import socket

for _ in range(100):
    tcp = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    udp = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    http = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        tcp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        tcp.bind(("::1", 0))
        port = tcp.getsockname()[1]
        udp.bind(("::1", port))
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
    raise SystemExit("could not reserve IPv6 smoke daemon ports")
PY
)
python3 - "$IPV6_DATA/config.json" "$IPV6_DNS_PORT" "$IPV6_HTTP_PORT" <<'PY'
import json
import sys

path, dns_port, http_port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
with open(path, encoding="utf-8") as stream:
    config = json.load(stream)
config["initialized"] = True
config["dns_listen_udp"] = f"[::1]:{dns_port}"
config["dns_listen_tcp"] = f"[::1]:{dns_port}"
config["http_listen"] = f"127.0.0.1:{http_port}"
config["bootstrap_resolvers"] = ["::1"]
config["ipv6_enabled"] = True
config["smart_hosts_enabled"] = False
config["doh_timeout_seconds"] = 3
config["dns_query_timeout_seconds"] = 4
config["reload_interval_seconds"] = 300
config["cache"]["min_ttl_seconds"] = 0
config["health"]["interval_seconds"] = 1500
config["gemini_api"]["enabled"] = False
config["upstreams"] = [{"id": "ipv6", "name": "IPv6 DoH endpoint"}]
config["groups"] = [{"id": "google", "upstreams": ["ipv6"]}]
with open(path, "w", encoding="utf-8") as stream:
    json.dump(config, stream)
with open(path.rsplit("/", 1)[0] + "/doh-servers.txt", "w", encoding="utf-8") as stream:
    stream.write("ipv6;https://ipv6.bootstrap-audit.invalid:446/dns-query\n")
with open(path.rsplit("/", 1)[0] + "/tst-domen.txt", "w", encoding="utf-8") as stream:
    stream.write(
        "ipv6.bootstrap-audit.invalid;AAAA;1;"
        "https://ipv6.bootstrap-audit.invalid:446/;200;0\n"
    )
with open(path.rsplit("/", 1)[0] + "/local-hosts.txt", "w", encoding="utf-8") as stream:
    stream.write("")
PY

sudo -n env DOH_HTTPS_PID_FILE="$TMP/ipv6-doh-https.pid" \
    DOH_HTTPS_VALID_HOST="ipv6.bootstrap-audit.invalid" \
    python3 "$ROOT/scripts/rust-core-doh-https-emulator.py" \
    "$TMP/doh-server.crt" "$TMP/doh-server.key" 446 "$IPV6_ADDRESS" \
    >"$TMP/ipv6-doh-https.log" 2>&1 &
IPV6_HTTPS_LAUNCH_PID=$!
for _ in $(seq 1 50); do
    if [[ -s "$TMP/ipv6-doh-https.pid" ]]; then
        IPV6_HTTPS_PID="$(cat "$TMP/ipv6-doh-https.pid")"
    fi
    if grep -Fq 'DOH_HTTPS_EMULATOR_READY' "$TMP/ipv6-doh-https.log" 2>/dev/null; then
        break
    fi
    if ! kill -0 "$IPV6_HTTPS_LAUNCH_PID" 2>/dev/null; then
        cat "$TMP/ipv6-doh-https.log" >&2
        echo "IPv6 TLS DoH emulator failed to start" >&2
        exit 1
    fi
    sleep 0.1
done
grep -Fq 'DOH_HTTPS_EMULATOR_READY' "$TMP/ipv6-doh-https.log" || {
    cat "$TMP/ipv6-doh-https.log" >&2
    echo "IPv6 TLS DoH emulator did not become ready" >&2
    exit 1
}

LUCX_PLUGIN_DATA="$IPV6_DATA" LUCX_PLUGIN_SOCKET="$TMP/ipv6-events.sock" \
    "$BIN" >"$TMP/ipv6-daemon.log" 2>&1 &
IPV6_DAEMON_PID=$!
IPV6_HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$IPV6_DAEMON_PID" 2>/dev/null; then
        cat "$TMP/ipv6-daemon.log" >&2
        echo "IPv6 Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/ipv6-health" -w '%{http_code}' \
        "http://127.0.0.1:$IPV6_HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/ipv6-health")" == "ok" ]]; then
        IPV6_HEALTH_OK=1
        break
    fi
    sleep 0.1
done
[[ "$IPV6_HEALTH_OK" == "1" ]] || {
    cat "$TMP/ipv6-daemon.log" >&2
    echo "IPv6 Rust daemon did not become healthy" >&2
    exit 1
}
for _ in $(seq 1 100); do
    if grep -Fq 'DNS upstream selection changed group=google old=none new=ipv6' "$TMP/ipv6-daemon.log"; then
        break
    fi
    sleep 0.1
done
grep -Fq 'DNS upstream selection changed group=google old=none new=ipv6' "$TMP/ipv6-daemon.log" || {
    cat "$TMP/ipv6-daemon.log" >&2
    echo "Rust daemon did not select the IPv6-only DoH endpoint" >&2
    exit 1
}

python3 - "$IPV6_DNS_PORT" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
labels = ("ipv6-connect", "audit", "com")
qname = b"".join(bytes((len(label),)) + label.encode("ascii") for label in labels) + b"\x00"


def make_query(identifier):
    # Client AAAA is deliberately local NODATA; the internal bootstrap resolver must still resolve the IPv6 DoH endpoint.
    return struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 28, 1)


def check_response(response, identifier):
    assert response[:2] == struct.pack("!H", identifier), "IPv6 DNS transaction ID mismatch"
    flags, qdcount, ancount = struct.unpack_from("!HHH", response, 2)
    assert flags & 0x8000 and (flags & 0x000F) == 0, response.hex()
    assert qdcount == 1 and ancount == 0, response.hex()


udp_query = make_query(0xD066)
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as udp:
    udp.settimeout(6)
    udp.sendto(udp_query, ("::1", port))
    udp_response, _ = udp.recvfrom(4096)
check_response(udp_response, 0xD066)

tcp_query = make_query(0xD067)
with socket.create_connection(("::1", port), timeout=6) as tcp:
    tcp.sendall(struct.pack("!H", len(tcp_query)) + tcp_query)
    prefix = tcp.recv(2)
    assert len(prefix) == 2, "IPv6 DNS/TCP response omitted frame length"
    length = struct.unpack("!H", prefix)[0]
    response = bytearray()
    while len(response) < length:
        chunk = tcp.recv(length - len(response))
        assert chunk, "IPv6 DNS/TCP response ended mid-frame"
        response.extend(chunk)
check_response(bytes(response), 0xD067)
PY

grep -Fq 'UDP ipv6.bootstrap-audit.invalid qtype=28 response=complete' "$TMP/bootstrap-dns.log" || {
    cat "$TMP/bootstrap-dns.log" >&2
    echo "bootstrap AAAA response for IPv6 DoH endpoint was not observed" >&2
    exit 1
}
grep -Fq 'GET host=ipv6.bootstrap-audit.invalid path=/ status=200' "$TMP/ipv6-doh-https.log" || {
    cat "$TMP/ipv6-doh-https.log" >&2
    echo "pinned HTTPS health probe did not reach the IPv6 DoH emulator" >&2
    exit 1
}
if grep -Fq 'POST host=ipv6.bootstrap-audit.invalid qname=ipv6-connect.audit.com qtype=28' "$TMP/ipv6-doh-https.log"; then
    cat "$TMP/ipv6-doh-https.log" >&2
    echo "client AAAA query was forwarded instead of receiving local NODATA" >&2
    exit 1
fi
if ! kill -TERM "$IPV6_DAEMON_PID"; then
    cat "$TMP/ipv6-daemon.log" >&2
    echo "could not stop IPv6 Rust daemon after smoke test" >&2
    exit 1
fi
wait "$IPV6_DAEMON_PID" || {
    cat "$TMP/ipv6-daemon.log" >&2
    echo "IPv6 Rust daemon did not stop cleanly" >&2
    exit 1
}
IPV6_DAEMON_PID=""

# Stage 7: exercise the real Xray DNS outbound -> Rust Runtime -> SmartDNS/Quad
# DoH path, then verify client TLS/SNI against the returned SmartDNS endpoint IP.
if ! sudo -n ip -o -4 addr show dev lo | grep -Eq ' inet 1[.]0[.]0[.]1/32([[:space:]]|$)'; then
    SECONDARY_ADDR_ADD_ATTEMPTED=1
    sudo -n ip addr add 1.0.0.1/32 dev lo label "$SECONDARY_LOOPBACK_LABEL"
fi
if ! sudo -n ip -o -4 addr show dev lo | grep -Eq ' inet 1[.]0[.]0[.]2/32([[:space:]]|$)'; then
    QUAD_ADDR_ADD_ATTEMPTED=1
    sudo -n ip addr add 1.0.0.2/32 dev lo label "$QUAD_LOOPBACK_LABEL"
fi

sudo -n env DOH_HTTPS_PID_FILE="$TMP/secondary-doh-https.pid" \
    DOH_HTTPS_VALID_HOST="secondary.bootstrap-audit.invalid" \
    DOH_HTTPS_SITE_HOST="site.audit.com" \
    python3 "$ROOT/scripts/rust-core-doh-https-emulator.py" \
    "$TMP/doh-server.crt" "$TMP/doh-server.key" 443 "1.0.0.1" \
    >"$TMP/secondary-doh-https.log" 2>&1 &
SECONDARY_HTTPS_LAUNCH_PID=$!
for _ in $(seq 1 50); do
    if [[ -s "$TMP/secondary-doh-https.pid" ]]; then
        SECONDARY_HTTPS_PID="$(cat "$TMP/secondary-doh-https.pid")"
    fi
    grep -Fq 'DOH_HTTPS_EMULATOR_READY' "$TMP/secondary-doh-https.log" 2>/dev/null && break
    kill -0 "$SECONDARY_HTTPS_LAUNCH_PID" 2>/dev/null || { cat "$TMP/secondary-doh-https.log" >&2; exit 1; }
    sleep 0.1
done
grep -Fq 'DOH_HTTPS_EMULATOR_READY' "$TMP/secondary-doh-https.log" || {
    cat "$TMP/secondary-doh-https.log" >&2
    echo "secondary HTTPS endpoint emulator did not become ready" >&2
    exit 1
}

sudo -n env DOH_HTTPS_PID_FILE="$TMP/quad-doh-https.pid" \
    DOH_HTTPS_VALID_HOST="quad.bootstrap-audit.invalid" \
    DOH_HTTPS_SITE_HOST="site.audit.com" \
    DOH_HTTPS_A_RECORD="203.0.113.42" \
    python3 "$ROOT/scripts/rust-core-doh-https-emulator.py" \
    "$TMP/doh-server.crt" "$TMP/doh-server.key" 443 "1.0.0.2" \
    >"$TMP/quad-doh-https.log" 2>&1 &
QUAD_HTTPS_LAUNCH_PID=$!
for _ in $(seq 1 50); do
    if [[ -s "$TMP/quad-doh-https.pid" ]]; then
        QUAD_HTTPS_PID="$(cat "$TMP/quad-doh-https.pid")"
    fi
    grep -Fq 'DOH_HTTPS_EMULATOR_READY' "$TMP/quad-doh-https.log" 2>/dev/null && break
    kill -0 "$QUAD_HTTPS_LAUNCH_PID" 2>/dev/null || { cat "$TMP/quad-doh-https.log" >&2; exit 1; }
    sleep 0.1
done
grep -Fq 'DOH_HTTPS_EMULATOR_READY' "$TMP/quad-doh-https.log" || {
    cat "$TMP/quad-doh-https.log" >&2
    echo "Quad DoH endpoint emulator did not become ready" >&2
    exit 1
}

STAGE7_DATA="$TMP/stage7-data"
STAGE7_LOG="$TMP/stage7-daemon.log"
mkdir -m 700 "$STAGE7_DATA"
cp "$ROOT/defaults/config.json" "$STAGE7_DATA/config.json"
read -r STAGE7_DNS_PORT STAGE7_HTTP_PORT XRAY_PORT XRAY_SOCKS_PORT < <(python3 - <<'PY'
import socket

for _ in range(100):
    dns_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    dns_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    http = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    xray_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    xray_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    socks_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        dns_tcp.bind(("127.0.0.1", 0))
        dns_port = dns_tcp.getsockname()[1]
        dns_udp.bind(("127.0.0.1", dns_port))
        http.bind(("127.0.0.1", 0))
        xray_tcp.bind(("127.0.0.1", 0))
        xray_port = xray_tcp.getsockname()[1]
        xray_udp.bind(("127.0.0.1", xray_port))
        socks_tcp.bind(("127.0.0.1", 0))
        socks_port = socks_tcp.getsockname()[1]
        print(dns_port, http.getsockname()[1], xray_port, socks_port)
        break
    except OSError:
        pass
    finally:
        dns_tcp.close()
        dns_udp.close()
        http.close()
        xray_tcp.close()
        xray_udp.close()
        socks_tcp.close()
else:
    raise SystemExit("could not reserve Stage 7 DNS, HTTP and Xray ports")
PY
)
python3 - "$STAGE7_DATA/config.json" "$STAGE7_DNS_PORT" "$STAGE7_HTTP_PORT" <<'PY'
import json
import sys

path, dns_port, http_port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
with open(path, encoding="utf-8") as stream:
    config = json.load(stream)
config["initialized"] = True
config["dns_listen_udp"] = f"127.0.0.1:{dns_port}"
config["dns_listen_tcp"] = f"127.0.0.1:{dns_port}"
config["http_listen"] = f"127.0.0.1:{http_port}"
config["reload_interval_seconds"] = 300
config["doh_timeout_seconds"] = 3
config["dns_query_timeout_seconds"] = 5
config["dns_max_concurrent"] = 32
config["bootstrap_resolvers"] = ["::1", "127.0.0.1"]
config["quad_doh_url"] = "https://quad.bootstrap-audit.invalid/dns-query"
config["quad_doh_timeout_seconds"] = 3
config["quad_doh_bootstrap_resolvers"] = ["::1", "127.0.0.1"]
config["smart_hosts_enabled"] = False
config["ipv6_enabled"] = False
config["gemini_api"]["enabled"] = False
config["health"]["interval_seconds"] = 1500
config["health"]["timeout_seconds"] = 3
config["health"]["failure_threshold"] = 1
config["health"]["success_threshold"] = 1
config["upstreams"] = [
    {"id": "valid", "name": "Primary SmartDNS endpoint"},
    {"id": "secondary", "name": "Secondary SmartDNS endpoint"},
]
config["groups"] = [{"id": "google", "upstreams": ["valid", "secondary"]}]
config["cache"]["enabled"] = False
with open(path, "w", encoding="utf-8") as stream:
    json.dump(config, stream)
    stream.write("\n")
PY
printf 'valid;https://valid.bootstrap-audit.invalid/dns-query\nsecondary;https://secondary.bootstrap-audit.invalid/dns-query\n' > "$STAGE7_DATA/doh-servers.txt"
printf 'probe.bootstrap-audit.invalid;A;1;https://probe.bootstrap-audit.invalid/;200;0\n' > "$STAGE7_DATA/tst-domen.txt"
printf 'site.audit.com\n' > "$STAGE7_DATA/smart-hosts-src.txt"

LUCX_PLUGIN_DATA="$STAGE7_DATA" LUCX_PLUGIN_SOCKET="$TMP/stage7-events.sock" \
    "$BIN" >"$STAGE7_LOG" 2>&1 &
STAGE7_PID=$!
STAGE7_HEALTH_OK=0
for _ in $(seq 1 200); do
    if ! kill -0 "$STAGE7_PID" 2>/dev/null; then
        cat "$STAGE7_LOG" >&2
        echo "Stage 7 Rust daemon exited before becoming healthy" >&2
        exit 1
    fi
    CODE="$(curl --connect-timeout 1 --max-time 2 -sS -o "$TMP/stage7-health" -w '%{http_code}' \
        "http://127.0.0.1:$STAGE7_HTTP_PORT/healthz" 2>/dev/null || true)"
    if [[ "$CODE" == "200" ]] && [[ "$(cat "$TMP/stage7-health")" == "ok" ]]; then
        STAGE7_HEALTH_OK=1
        break
    fi
    sleep 0.1
done
[[ "$STAGE7_HEALTH_OK" == "1" ]] || {
    cat "$STAGE7_LOG" >&2
    echo "Stage 7 Rust daemon did not become healthy" >&2
    exit 1
}

STAGE7_STATUS="$TMP/stage7-status.json"
STAGE7_ACTIVE=0
for _ in $(seq 1 200); do
    TOKEN="$(cat "$STAGE7_DATA/status-api.token" 2>/dev/null || true)"
    if [[ "$TOKEN" =~ ^[a-f0-9]{64}$ ]] && \
        curl --connect-timeout 1 --max-time 2 -fsS \
            -H "Authorization: Bearer $TOKEN" \
            "http://127.0.0.1:$STAGE7_HTTP_PORT/status" -o "$STAGE7_STATUS" 2>/dev/null; then
        if jq -e '.smartdns.enabled == true and .smartdns.active == true and (.smartdns.ipv4 == "1.1.1.1" or .smartdns.ipv4 == "1.0.0.1") and .smart_hosts.source_domains == 1' "$STAGE7_STATUS" >/dev/null 2>&1; then
            STAGE7_ACTIVE=1
            break
        fi
    fi
    sleep 0.1
done
[[ "$STAGE7_ACTIVE" == "1" ]] || {
    cat "$STAGE7_LOG" >&2
    cat "$STAGE7_STATUS" >&2 2>/dev/null || true
    echo "Stage 7 SmartDNS did not publish an active SRC-member endpoint IP" >&2
    exit 1
}

XRAY_VERSION="v26.11.9"
XRAY_ARCHIVE="$TMP/Xray-linux-64.zip"
XRAY_DIR="$TMP/xray-dist"
mkdir -m 700 "$XRAY_DIR"
curl --connect-timeout 10 --max-time 120 --retry 3 --fail --location --silent --show-error \
    "https://github.com/XTLS/Xray-core/releases/download/$XRAY_VERSION/Xray-linux-64.zip" \
    -o "$XRAY_ARCHIVE"
printf '%s  %s\n' "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82" "$XRAY_ARCHIVE" | sha256sum --check
unzip -q "$XRAY_ARCHIVE" -d "$XRAY_DIR"
XRAY_BIN="$XRAY_DIR/xray"
[[ -x "$XRAY_BIN" ]] || { echo "Pinned Xray binary was not found in release archive" >&2; exit 1; }

XRAY_CONFIG="$TMP/xray-dns-config.json"
python3 - "$XRAY_CONFIG" "$XRAY_PORT" "$STAGE7_DNS_PORT" "$XRAY_SOCKS_PORT" <<'PY'
import json
import sys

path, xray_port, dns_port, socks_port = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
config = {
    "log": {"loglevel": "warning"},
    "inbounds": [{
        "listen": "127.0.0.1",
        "port": xray_port,
        "protocol": "dokodemo-door",
        "settings": {
            "network": "tcp,udp",
            "address": "8.8.8.8",
            "port": 53,
            "followRedirect": False,
        },
    }, {
        "listen": "127.0.0.1",
        "port": socks_port,
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": False},
    }],
    "outbounds": [
        {"tag": "direct", "protocol": "freedom", "settings": {}},
        {"tag": "blocked", "protocol": "blackhole", "settings": {}},
        {"tag": "dns-out", "protocol": "dns", "settings": {
            "rewriteNetwork": "udp",
            "rewriteAddress": "127.0.0.1",
            "rewritePort": dns_port,
            "rules": [
                {"action": "direct", "domain": ["site.audit.com", "quad-only.audit.com"]},
                {"action": "hijack"},
            ],
        }},
    ],
    "routing": {
        "domainStrategy": "AsIs",
        "rules": [
            {"type": "field", "port": "53", "network": "tcp,udp", "outboundTag": "dns-out"},
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"},
        ],
    },
    "dns": {"servers": ["9.9.9.9"]},
}
with open(path, "w", encoding="utf-8") as stream:
    json.dump(config, stream)
    stream.write("\n")
PY

DOH_SKIP_PLUGIN_HEALTH_CHECK=1 \
DOH_STATUS_URL="http://127.0.0.1:$STAGE7_HTTP_PORT/status" \
XRAY_CONFIG="$XRAY_CONFIG" \
DOH_PLUGIN_PORT="$STAGE7_DNS_PORT" \
LUCX_PLUGIN_DATA="$STAGE7_DATA" \
    bash "$ROOT/scripts/check-dns-integration.sh"

"$XRAY_BIN" run -c "$XRAY_CONFIG" >"$TMP/xray.log" 2>&1 &
XRAY_PID=$!
XRAY_READY=0
for _ in $(seq 1 100); do
    if ! kill -0 "$XRAY_PID" 2>/dev/null; then
        cat "$TMP/xray.log" >&2
        echo "Xray DNS test process exited during startup" >&2
        exit 1
    fi
    if ss -H -l -t -u 2>/dev/null | grep -Eq "127[.]0[.]0[.]1:$XRAY_PORT([[:space:]]|$)"; then
        XRAY_READY=1
        break
    fi
    sleep 0.1
done
[[ "$XRAY_READY" == "1" ]] || {
    cat "$TMP/xray.log" >&2
    echo "Xray DNS test inbound did not become ready" >&2
    exit 1
}
python3 - "$XRAY_PORT" "$TMP/stage7-member-ip.txt" <<'PY'
import socket
import struct
import sys

port = int(sys.argv[1])
selected_ip_path = sys.argv[2]
selected_member_ip = None


def make_query(name, identifier, qtype=1):
    qname = b"".join(bytes((len(label),)) + label.encode("ascii") for label in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", qtype, 1)


def skip_name(packet, offset):
    while True:
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            return offset + 2
        if length == 0:
            return offset + 1
        offset += length + 1


def parse_records(packet, identifier, qtype):
    assert packet[:2] == struct.pack("!H", identifier), packet.hex()
    flags, qdcount, ancount = struct.unpack_from("!HHH", packet, 2)
    assert flags & 0x8000 and flags & 0x000F == 0, packet.hex()
    assert qdcount == 1, packet.hex()
    if qtype != 1:
        assert ancount == 0, f"non-A IN qtype={qtype} returned answer records: {packet.hex()}"
    offset = skip_name(packet, 12) + 4
    addresses = []
    for _ in range(ancount):
        offset = skip_name(packet, offset)
        rtype, rclass, _ttl, rdlength = struct.unpack_from("!HHIH", packet, offset)
        offset += 10
        rdata = packet[offset:offset + rdlength]
        offset += rdlength
        expected_length = 4 if qtype == 1 else 16
        if rtype == qtype and rclass == 1 and rdlength == expected_length:
            addresses.append(socket.inet_ntop(socket.AF_INET if qtype == 1 else socket.AF_INET6, rdata))
    return addresses


def query_udp(name, identifier, qtype=1):
    query = make_query(name, identifier, qtype)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(8)
        client.sendto(query, ("127.0.0.1", port))
        response, _ = client.recvfrom(65535)
    return parse_records(response, identifier, qtype)


def query_tcp(name, identifier, qtype=1):
    query = make_query(name, identifier, qtype)
    with socket.create_connection(("127.0.0.1", port), timeout=8) as client:
        client.sendall(struct.pack("!H", len(query)) + query)
        prefix = client.recv(2)
        assert len(prefix) == 2, "Xray DNS/TCP response omitted frame length"
        length = struct.unpack("!H", prefix)[0]
        response = bytearray()
        while len(response) < length:
            chunk = client.recv(length - len(response))
            assert chunk, "Xray DNS/TCP response ended mid-frame"
            response.extend(chunk)
    return parse_records(bytes(response), identifier, qtype)


for transport, query in (("UDP", query_udp), ("TCP", query_tcp)):
    suffix = 0 if transport == "UDP" else 1
    member = query("site.audit.com", 0xA700 + suffix)
    assert len(member) == 1 and member[0] in {"1.1.1.1", "1.0.0.1"}, (transport, member)
    selected_member_ip = member[0]
    non_member = query("quad-only.audit.com", 0xA710 + suffix)
    assert non_member == ["203.0.113.42"], (transport, non_member)
    assert "1.0.0.2" not in non_member, (transport, non_member)

    # A is the only supported client IN QTYPE. Every other type must receive
    # local NOERROR/NODATA for both membership classes, independent of SRC.
    for qtype in (2, 5, 15, 16, 28, 33, 64, 65, 255):
        member_disabled = query("site.audit.com", 0xA720 + suffix + qtype, qtype=qtype)
        non_member_disabled = query("quad-only.audit.com", 0xA730 + suffix + qtype, qtype=qtype)
        assert member_disabled == [], (transport, qtype, member_disabled)
        assert non_member_disabled == [], (transport, qtype, non_member_disabled)
    print(
        f"Xray DNS/{transport}: SRC member -> SmartDNS {member[0]}; "
        f"non-member -> Quad DoH {non_member[0]}; every non-A IN QTYPE -> local NODATA"
    )

with open(selected_ip_path, "w", encoding="ascii") as stream:
    stream.write(selected_member_ip + "\n")
PY

# Route the client HTTPS connection through Xray's SOCKS inbound. --resolve pins
# the TCP peer to the IP actually returned by the Xray DNS query above, while the
# URL keeps the original hostname for TLS SNI, SAN verification, and HTTP Host.
STAGE7_MEMBER_IP="$(cat "$TMP/stage7-member-ip.txt")"
curl --silent --show-error --fail --connect-timeout 3 --max-time 8 \
    --proxy "socks5://127.0.0.1:$XRAY_SOCKS_PORT" \
    --resolve "site.audit.com:443:$STAGE7_MEMBER_IP" \
    --cacert "$TMP/audit-ca.crt" "https://site.audit.com/" \
    -o "$TMP/xray-tls-$STAGE7_MEMBER_IP.out" || {
        echo "Xray-routed TLS/SNI validation failed for DNS-selected SmartDNS endpoint $STAGE7_MEMBER_IP" >&2
        exit 1
    }
grep -Fq "SNI host=site.audit.com" "$TMP/doh-https.log" "$TMP/secondary-doh-https.log"

for endpoint_ip in 1.1.1.1 1.0.0.1; do
    printf 'GET / HTTP/1.1\r\nHost: site.audit.com\r\nConnection: close\r\n\r\n' | \
        timeout 8 openssl s_client -connect "$endpoint_ip:443" -servername site.audit.com \
            -verify_hostname site.audit.com -CAfile "$TMP/audit-ca.crt" -verify_return_error \
            -ignore_unexpected_eof -quiet \
            >"$TMP/tls-$endpoint_ip.out" 2>"$TMP/tls-$endpoint_ip.err" || {
                cat "$TMP/tls-$endpoint_ip.err" >&2
                cat "$TMP/tls-$endpoint_ip.out" >&2
                echo "TLS/SNI validation failed for SmartDNS endpoint candidate $endpoint_ip" >&2
                exit 1
            }
    grep -q '^HTTP/1[.]1 200 OK' "$TMP/tls-$endpoint_ip.out" || {
        cat "$TMP/tls-$endpoint_ip.out" >&2
        echo "SmartDNS endpoint candidate $endpoint_ip did not serve site.audit.com over HTTPS" >&2
        exit 1
    }
done
grep -Fq 'SNI host=site.audit.com' "$TMP/doh-https.log"
grep -Fq 'SNI host=site.audit.com' "$TMP/secondary-doh-https.log"
if printf '' | timeout 5 openssl s_client -connect 1.1.1.1:443 -servername wrong.audit.com \
    -verify_hostname wrong.audit.com -CAfile "$TMP/audit-ca.crt" -verify_return_error \
    >"$TMP/wrong-sni.out" 2>&1; then
    echo "TLS unexpectedly accepted a certificate for a different hostname" >&2
    exit 1
fi

grep -Fq 'POST host=quad.bootstrap-audit.invalid qname=quad-only.audit.com qtype=1 status=200' "$TMP/quad-doh-https.log" || {
    cat "$TMP/quad-doh-https.log" >&2
    echo "non-member DNS query did not reach the independent Quad DoH endpoint" >&2
    exit 1
}
if grep -Fq 'qname=quad-only.audit.com qtype=1 status=' "$TMP/doh-https.log" "$TMP/secondary-doh-https.log"; then
    echo "non-member A query leaked into the ActiveDoH upstream path" >&2
    exit 1
fi
# Every non-A IN client query must remain local: no records may reach the
# client, and no such query may leak to ActiveDoH or Quad DoH.
for name in site.audit.com quad-only.audit.com; do
    for qtype in 2 5 15 16 28 33 64 65 255; do
        if grep -Fq "qname=$name qtype=$qtype" "$TMP/doh-https.log" "$TMP/secondary-doh-https.log" "$TMP/quad-doh-https.log"; then
            cat "$TMP/doh-https.log" "$TMP/secondary-doh-https.log" "$TMP/quad-doh-https.log" >&2
            echo "non-A IN qtype=$qtype query for $name leaked to an upstream" >&2
            exit 1
        fi
    done
done

echo "Xray end-to-end passed: UDP/TCP port-53 interception, SRC A routing, local NODATA for every non-A IN QTYPE, Xray SOCKS-routed TCP/TLS with original SNI and SAN verification, isolated Quad DoH for non-members."

echo "Rust runtime smoke passed: DNS/HTTP stress, DoH validation, bootstrap fallback, TLS verification, IPv6 AAAA bootstrap and pinned HTTPS, prompt SIGTERM cancellation, and Xray DNS/SmartDNS/Quad end-to-end."