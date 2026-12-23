#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
BIN="${1:-$ROOT/rust-core/target/x86_64-unknown-linux-musl/release/doh-health-monitor}"
CERT_PATH="/usr/local/share/ca-certificates/rust-core-audit-ca.crt"
TMP="$(mktemp -d)"
PREEXISTING_LABEL="lo:pre-${BASHPID}"
CERT_CLEANUP_NEEDED=0
IP_ADD_ATTEMPTED=0

command -v sudo >/dev/null
command -v ip >/dev/null
command -v openssl >/dev/null
sudo -n true

cleanup_fixture() {
    local status=$?
    trap - EXIT INT TERM
    if [[ "$IP_ADD_ATTEMPTED" == "1" ]] \
        && sudo -n ip -o -4 addr show dev lo | grep -F " $PREEXISTING_LABEL" >/dev/null; then
        if ! sudo -n ip addr del 1.1.1.1/32 dev lo label "$PREEXISTING_LABEL"; then
            echo "failed to remove pre-existing-address fixture" >&2
            [[ "$status" != "0" ]] || status=1
        fi
    fi
    if [[ "$CERT_CLEANUP_NEEDED" == "1" ]]; then
        if ! sudo -n rm -f "$CERT_PATH"; then
            echo "failed to remove pre-existing-CA fixture" >&2
            [[ "$status" != "0" ]] || status=1
        fi
        if ! sudo -n update-ca-certificates >/dev/null; then
            echo "failed to refresh trust store after fixture cleanup" >&2
            [[ "$status" != "0" ]] || status=1
        fi
    fi
    rm -rf "$TMP"
    exit "$status"
}
trap cleanup_fixture EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if sudo -n test -e "$CERT_PATH"; then
    echo "refusing to overwrite an unexpected pre-existing audit CA fixture" >&2
    exit 1
fi
if sudo -n ip -o -4 addr show dev lo | grep -Eq ' inet 1[.]1[.]1[.]1/32([[:space:]]|$)'; then
    echo "refusing to overwrite an unexpected pre-existing loopback address" >&2
    exit 1
fi
CERT_CLEANUP_NEEDED=1

# First pass: the smoke script must create and then remove its own CA/address.
bash "$ROOT/scripts/test-rust-core-runtime.sh" "$BIN"
if sudo -n test -e "$CERT_PATH"; then
    echo "audit CA file leaked after clean-state runtime smoke" >&2
    exit 1
fi
if sudo -n ip -o -4 addr show dev lo | grep -F ' lo:ra-' >/dev/null; then
    echo "audit-owned loopback address leaked after clean-state runtime smoke" >&2
    exit 1
fi

# Second pass: install known pre-existing resources. The smoke script must use
# them without deleting/replacing them and restore the original CA byte-for-byte.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$TMP/preexisting-ca.key" -out "$TMP/preexisting-ca.crt" \
    -subj "/CN=Pre-existing Rust Core Audit Fixture" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
sudo -n install -m 0644 "$TMP/preexisting-ca.crt" "$CERT_PATH"
sudo -n update-ca-certificates >/dev/null
IP_ADD_ATTEMPTED=1
sudo -n ip addr add 1.1.1.1/32 dev lo label "$PREEXISTING_LABEL"

bash "$ROOT/scripts/test-rust-core-runtime.sh" "$BIN"

if ! sudo -n cmp -s "$TMP/preexisting-ca.crt" "$CERT_PATH"; then
    echo "pre-existing CA fixture was not restored byte-for-byte" >&2
    exit 1
fi
if ! sudo -n ip -o -4 addr show dev lo | grep -F " $PREEXISTING_LABEL" >/dev/null; then
    echo "pre-existing loopback address was removed by runtime smoke" >&2
    exit 1
fi
if sudo -n ip -o -4 addr show dev lo | grep -F ' lo:ra-' >/dev/null; then
    echo "runtime smoke leaked its own loopback alias during pre-existing-state pass" >&2
    exit 1
fi
echo "Rust runtime host-state preservation passed: clean-state cleanup and pre-existing CA/loopback restoration."
