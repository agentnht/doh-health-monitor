#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$ROOT"

[[ "$(uname -s)" == "Linux" ]] || { echo "Rust sidecar release must be built on Linux" >&2; exit 1; }
[[ "$(uname -m)" == "x86_64" ]] || { echo "Rust sidecar release target is Linux x86_64 only" >&2; exit 1; }
for tool in cargo rustup musl-gcc readelf file zip unzip jq sha256sum; do
    command -v "$tool" >/dev/null || { echo "Required release tool is missing: $tool" >&2; exit 1; }
done

ID="$(jq -r .id manifest.json)"
VERSION="$(jq -r .version manifest.json)"
CARGO_VERSION="$(cargo metadata --manifest-path rust-core/Cargo.toml --no-deps --format-version 1 \
    | jq -r '.packages[] | select(.name == "doh-health-monitor") | .version')"
README_VERSION="$(sed -n 's/^\*\*Версия:\*\* \([0-9.]*\).*/\1/p' README.md | head -n1)"
MENU_VERSION="$(sed -n 's/.*DoH Health Monitor \([0-9.]*\) — управление.*/\1/p' scripts/plugin-management.sh | head -n1)"
for entry in "Cargo.toml:$CARGO_VERSION" "README.md:$README_VERSION" "plugin-management.sh:$MENU_VERSION"; do
    name="${entry%%:*}"
    value="${entry#*:}"
    [[ "$value" == "$VERSION" ]] || { echo "Version mismatch: manifest=$VERSION $name=$value" >&2; exit 1; }
done

rustup target add x86_64-unknown-linux-musl
cargo fmt --manifest-path rust-core/Cargo.toml -- --check
cargo test --manifest-path rust-core/Cargo.toml --locked
cargo clippy --manifest-path rust-core/Cargo.toml --locked -- -D warnings
cargo fmt --manifest-path telegram-bot/Cargo.toml -- --check
cargo test --manifest-path telegram-bot/Cargo.toml --locked
cargo clippy --manifest-path telegram-bot/Cargo.toml --locked -- -D warnings
cargo test --manifest-path telegram-bot/Cargo.toml --locked --features integration-test
cargo build --manifest-path telegram-bot/Cargo.toml --locked --features integration-test --release

export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C target-cpu=x86-64"
export CC_x86_64_unknown_linux_musl="${CC_x86_64_unknown_linux_musl:-musl-gcc}"
export CFLAGS_x86_64_unknown_linux_musl="${CFLAGS_x86_64_unknown_linux_musl:--march=x86-64 -mtune=generic}"
cargo build --manifest-path rust-core/Cargo.toml --locked --release --target x86_64-unknown-linux-musl --bin doh-health-monitor
cargo build --manifest-path rust-core/Cargo.toml --locked --release --target x86_64-unknown-linux-musl --bin doh-health-monitor-management-broker
cargo build --manifest-path telegram-bot/Cargo.toml --locked --release --target x86_64-unknown-linux-musl

BIN="$ROOT/rust-core/target/x86_64-unknown-linux-musl/release/doh-health-monitor"
BROKER_BIN="$ROOT/rust-core/target/x86_64-unknown-linux-musl/release/doh-health-monitor-management-broker"
BOT_BIN="$ROOT/telegram-bot/target/x86_64-unknown-linux-musl/release/doh-health-monitor-telegram-bot"
for binary in "$BROKER_BIN" "$BOT_BIN"; do
    [[ -x "$binary" ]] || { echo "Expected executable is missing: $binary" >&2; exit 1; }
    file "$binary"
    if readelf -l "$binary" | grep INTERP >/dev/null; then
        echo "Expected a statically linked Linux executable: $binary" >&2
        exit 1
    fi
done
"$BIN" --version | grep -Fx "doh-health-monitor $VERSION"
"$BIN" --self-check | grep 'ui=index.html:.*app.js:' >/dev/null
file "$BIN"
if readelf -l "$BIN" | grep INTERP >/dev/null; then
    echo "Expected a statically linked Linux x86_64 executable" >&2
    exit 1
fi
# The redirection target must exist before the shell opens it.
DIST="$ROOT/dist"
mkdir -p "$DIST"
readelf -n "$BIN" > "$DIST/elf-notes.txt"
if grep -Eiq 'x86-64-v[2-9]|x86 ISA needed:.*v[2-9]' "$DIST/elf-notes.txt"; then
    echo "The sidecar requires a non-baseline x86-64 CPU feature set" >&2
    cat "$DIST/elf-notes.txt" >&2
    exit 1
fi
# Runtime host/emulator smoke tests are intentionally excluded during Quad DoH integration.
# This also excludes the Python DNS emulator harness reached through the preservation wrapper.
# Restore both runtime smoke and preservation checks after integration is complete.

STAGE="$(mktemp -d "$DIST/.rust-release-stage.XXXXXX")"
cleanup() {
    rm -rf "$STAGE"
}
trap cleanup EXIT

mkdir -p "$STAGE/bin" "$STAGE/scripts"
install -m 0755 "$BIN" "$STAGE/bin/$ID"
install -m 0755 "$BROKER_BIN" "$STAGE/bin/doh-health-monitor-management-broker"
install -m 0755 "$BOT_BIN" "$STAGE/bin/doh-health-monitor-telegram-bot"
install -m 0644 manifest.json "$STAGE/manifest.json"
install -m 0644 config-schema.json "$STAGE/config-schema.json"
install -m 0755 scripts/plugin-management.sh scripts/check-dns-integration.sh scripts/telegram-bot-cleanup.sh scripts/plugin-backup.sh "$STAGE/scripts/"

GIT_ID="$(git rev-parse --short=12 HEAD 2>/dev/null || printf 'source')"
BUILD_NONCE="${GITHUB_RUN_ID:-$(date -u +%Y%m%dT%H%M%S%N)}"
BUILD_ATTEMPT="${GITHUB_RUN_ATTEMPT:-1}"
BUILD_ID="git-${GIT_ID}-build-${BUILD_NONCE}-${BUILD_ATTEMPT}"
CONFIG_GENERATION="1.1"
sha256_of() { sha256sum "$1" | awk '{print $1}'; }
jq -n \
  --arg build_id "$BUILD_ID" \
  --arg release_id "$VERSION" \
  --arg config_generation "$CONFIG_GENERATION" \
  --arg bot_sha "$(sha256_of "$BOT_BIN")" \
  --arg broker_sha "$(sha256_of "$BROKER_BIN")" \
  --arg management_sha "$(sha256_of scripts/plugin-management.sh)" \
  --arg cleanup_sha "$(sha256_of scripts/telegram-bot-cleanup.sh)" \
  --arg backup_sha "$(sha256_of scripts/plugin-backup.sh)" \
  '{format_version:1, build_id:$build_id, release_id:$release_id, config_generation:$config_generation, satellites:[
    {name:"telegram-bot", scope:"telegram", source:"bin/doh-health-monitor-telegram-bot", target:"/usr/local/libexec/doh-health-monitor/doh-health-monitor-telegram-bot", sha256:$bot_sha, mode:493},
    {name:"management-broker", scope:"telegram", source:"bin/doh-health-monitor-management-broker", target:"/usr/local/libexec/doh-health-monitor/doh-health-monitor-management-broker", sha256:$broker_sha, mode:493},
    {name:"plugin-management", scope:"telegram", source:"scripts/plugin-management.sh", target:"/usr/local/libexec/doh-health-monitor/plugin-management.sh", sha256:$management_sha, mode:493},
    {name:"telegram-cleanup", scope:"telegram", source:"scripts/telegram-bot-cleanup.sh", target:"/usr/local/libexec/doh-health-monitor/telegram-bot-cleanup.sh", sha256:$cleanup_sha, mode:493},
    {name:"plugin-backup", scope:"always", source:"scripts/plugin-backup.sh", target:"/usr/local/libexec/doh-health-monitor/plugin-backup.sh", sha256:$backup_sha, mode:493}
  ]}' > "$STAGE/build-manifest.json"
jq -e --arg version "$VERSION" --arg generation "$CONFIG_GENERATION" \
  '.release_id == $version and .config_generation == $generation and (.build_id | length > 0) and (.satellites | length == 5)' \
  "$STAGE/build-manifest.json" >/dev/null

PACKAGE="$DIST/$ID-v$VERSION.zip"
rm -f "$PACKAGE" "$PACKAGE.sha256"
[[ "$(find "$STAGE/bin" -maxdepth 1 -type f | wc -l)" -eq 3 ]] || {
    echo "Expected exactly three executables (sidecar, bot and broker) in bin/" >&2
    exit 1
}
(
    cd "$STAGE"
    zip -qr "$PACKAGE" .
)
unzip -t "$PACKAGE"
if [[ "$EUID" -eq 0 ]]; then
    bash scripts/test-plugin-backup.sh "$STAGE/scripts/plugin-backup.sh"
else
    sudo -n bash scripts/test-plugin-backup.sh "$STAGE/scripts/plugin-backup.sh"
fi
for required in \
    "bin/$ID" \
    "bin/doh-health-monitor-management-broker" \
    "bin/doh-health-monitor-telegram-bot" \
    "manifest.json" \
    "config-schema.json" \
    "build-manifest.json" \
    "scripts/plugin-management.sh" \
    "scripts/check-dns-integration.sh" \
    "scripts/telegram-bot-cleanup.sh" \
    "scripts/plugin-backup.sh"; do
    unzip -Z1 "$PACKAGE" | grep -Fx "$required" >/dev/null || {
        echo "Package is missing required file: $required" >&2
        exit 1
    }
done
DOH_TELEGRAM_BOT_TEST_BINARY="$ROOT/telegram-bot/target/release/doh-health-monitor-telegram-bot" \
    bash scripts/test-telegram-bot-venv.sh "$PACKAGE"
unzip -p "$PACKAGE" manifest.json \
    | jq -e --arg id "$ID" --arg version "$VERSION" \
        '.id == $id and .version == $version and .entrypoint == ("bin/" + $id) and .architectures == ["amd64"]' >/dev/null
(cd "$DIST" && sha256sum "$(basename "$PACKAGE")" > "$(basename "$PACKAGE").sha256" && sha256sum -c "$(basename "$PACKAGE").sha256")
echo "Built Rust Linux x86_64 sidecar package: $PACKAGE"
cat "$PACKAGE.sha256"
