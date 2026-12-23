#!/usr/bin/env bash
# Fast negative/positive tests for the pre-side-effect runtime CI guard.
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
source "$ROOT/scripts/rust-core-runtime-ci-guard.sh"
declare -F rust_core_runtime_guard_fail >/dev/null || {
    echo "runtime guard diagnostic helper is missing" >&2
    exit 1
}

# Sourcing and invoking the guard must not replace a caller's generic fail().
# SC2024 is excluded in CI because test logs are intentionally opened by this shell.
fail() {
    printf 'caller fail sentinel'
}
caller_fail_definition="$(declare -f fail)"
unset RUST_CORE_RUNTIME_AUDIT
if rust_core_runtime_require_github_hosted_runner "$ROOT" >/dev/null 2>&1; then
    echo "runtime guard unexpectedly accepted a call without opt-in" >&2
    exit 1
fi
[[ "$(declare -f fail)" == "$caller_fail_definition" ]] || {
    echo "runtime guard replaced the caller's fail() function" >&2
    exit 1
}
[[ "$(fail)" == "caller fail sentinel" ]] || {
    echo "caller fail() no longer behaves as before" >&2
    exit 1
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
WORK="$TMP/work"
WORKSPACE="$WORK/repo/repo"
RUNNER_TEMP="$WORK/_temp"
mkdir -p "$WORKSPACE" "$RUNNER_TEMP"

base_env=(
    "RUST_CORE_RUNTIME_AUDIT=1"
    "GITHUB_ACTIONS=true"
    "RUNNER_ENVIRONMENT=github-hosted"
    "GITHUB_RUN_ID=123456"
    "GITHUB_WORKSPACE=$WORKSPACE"
    "RUNNER_TEMP=$RUNNER_TEMP"
)

if env -i PATH="$PATH" GITHUB_WORKSPACE="$WORKSPACE" RUNNER_TEMP="$RUNNER_TEMP" \
    bash -c 'source "$1"; rust_core_runtime_require_github_hosted_runner "$2"' _ \
    "$ROOT/scripts/rust-core-runtime-ci-guard.sh" "$WORKSPACE" >/dev/null 2>&1; then
    echo "runtime guard unexpectedly accepted an invocation without explicit opt-in" >&2
    exit 1
fi

if env -i PATH="$PATH" "${base_env[@]/RUNNER_ENVIRONMENT=github-hosted/RUNNER_ENVIRONMENT=self-hosted}" \
    bash -c 'source "$1"; rust_core_runtime_require_github_hosted_runner "$2"' _ \
    "$ROOT/scripts/rust-core-runtime-ci-guard.sh" "$WORKSPACE" >/dev/null 2>&1; then
    echo "runtime guard unexpectedly accepted a self-hosted runner" >&2
    exit 1
fi

if env -i PATH="$PATH" "${base_env[@]/GITHUB_WORKSPACE=$WORKSPACE/GITHUB_WORKSPACE=$WORK}" \
    bash -c 'source "$1"; rust_core_runtime_require_github_hosted_runner "$2"' _ \
    "$ROOT/scripts/rust-core-runtime-ci-guard.sh" "$WORKSPACE" >/dev/null 2>&1; then
    echo "runtime guard unexpectedly accepted a mismatched workspace" >&2
    exit 1
fi

env -i PATH="$PATH" "${base_env[@]}" \
    bash -c 'source "$1"; rust_core_runtime_require_github_hosted_runner "$2"' _ \
    "$ROOT/scripts/rust-core-runtime-ci-guard.sh" "$WORKSPACE"

echo "Rust Core runtime CI isolation guard tests passed."
