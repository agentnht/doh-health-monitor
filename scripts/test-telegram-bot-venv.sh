#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
: "${DOH_TELEGRAM_BOT_TEST_BINARY:?set DOH_TELEGRAM_BOT_TEST_BINARY to the integration-test bot executable}"
if [[ "$#" -gt 1 ]]; then
    echo "usage: test-telegram-bot-venv.sh [plugin.zip]" >&2
    exit 2
fi

TMP="$(mktemp -d)"
cleanup() {
    rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

python3 -m venv "$TMP/venv"
PYTHON="$TMP/venv/bin/python"
"$PYTHON" --version
"$PYTHON" -m py_compile \
    "$ROOT/scripts/test-telegram-bot-integration.py" \
    "$ROOT/scripts/test-telegram-package.py"
DOH_TELEGRAM_BOT_TEST_BINARY="$DOH_TELEGRAM_BOT_TEST_BINARY" \
    "$PYTHON" "$ROOT/scripts/test-telegram-bot-integration.py"

if [[ "$#" -eq 1 ]]; then
    "$PYTHON" "$ROOT/scripts/test-telegram-package.py" "$1"
fi

echo "Telegram Bot Python virtual test environment passed."
