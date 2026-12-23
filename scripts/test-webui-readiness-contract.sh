#!/usr/bin/env bash
# End-to-end contract check for Rust's 256-bit hex bootstrap token and SSH launcher.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
# shellcheck source=scripts/plugin-management.sh
source "$ROOT/scripts/plugin-management.sh"

token="$(printf 'a%.0s' {1..64})"
ready="WEB_UI_READY port=40303 token=$token"

[[ "$(parse_web_ui_ready_port "$ready")" == "40303" ]]
[[ "$(parse_web_ui_ready_token "$ready")" == "$token" ]]

legacy_token="$(printf 'A%.0s' {1..43})"
if parse_web_ui_ready_port "WEB_UI_READY port=40303 token=$legacy_token" >/dev/null 2>&1; then
  printf '[FAIL] obsolete 43-character token was accepted\n' >&2
  exit 1
fi

invalid_token="${token%a}g"
if parse_web_ui_ready_port "WEB_UI_READY port=40303 token=$invalid_token" >/dev/null 2>&1; then
  printf '[FAIL] port parser accepted a non-hex bootstrap token\\n' >&2
  exit 1
fi

if parse_web_ui_ready_token "WEB_UI_READY port=40303 token=$invalid_token" >/dev/null 2>&1; then
  printf '[FAIL] non-hex bootstrap token was accepted\n' >&2
  exit 1
fi

if parse_web_ui_ready_port "WEB_UI_READY port=65536 token=$token" >/dev/null 2>&1; then
  printf '[FAIL] out-of-range readiness port was accepted\n' >&2
  exit 1
fi

printf 'Web UI readiness contract checks passed.\n'
