#!/usr/bin/env bash
# Refuse to run the host-mutating Rust runtime audit outside a GitHub-hosted
# Actions runner. This is an accidental-execution safety guard, not an
# adversarial security boundary: runner environment variables are not signed.
rust_core_runtime_guard_fail() {
    echo "Rust Core runtime audit refused: $*" >&2
    return 1
}

rust_core_runtime_require_github_hosted_runner() {
    local expected_workspace="${1:?expected workspace path is required}"
    local workspace temp_dir workspace_parent temp_parent


    [[ "${RUST_CORE_RUNTIME_AUDIT:-}" == "1" ]] ||
        { rust_core_runtime_guard_fail "explicit RUST_CORE_RUNTIME_AUDIT=1 opt-in is required"; return 1; }
    [[ "${GITHUB_ACTIONS:-}" == "true" ]] ||
        { rust_core_runtime_guard_fail "GITHUB_ACTIONS=true is required"; return 1; }
    [[ "${RUNNER_ENVIRONMENT:-}" == "github-hosted" ]] ||
        { rust_core_runtime_guard_fail "only GitHub-hosted runners are permitted (self-hosted runners are unsafe)"; return 1; }
    [[ "${GITHUB_RUN_ID:-}" =~ ^[0-9]+$ ]] ||
        { rust_core_runtime_guard_fail "a valid GitHub Actions run ID is required"; return 1; }
    [[ -n "${GITHUB_WORKSPACE:-}" && -d "${GITHUB_WORKSPACE:-}" ]] ||
        { rust_core_runtime_guard_fail "GITHUB_WORKSPACE must name an existing checkout"; return 1; }
    [[ -n "${RUNNER_TEMP:-}" && -d "${RUNNER_TEMP:-}" ]] ||
        { rust_core_runtime_guard_fail "RUNNER_TEMP must name the runner temporary directory"; return 1; }

    workspace="$(cd -- "$GITHUB_WORKSPACE" && pwd -P)" ||
        { rust_core_runtime_guard_fail "cannot resolve GITHUB_WORKSPACE"; return 1; }
    temp_dir="$(cd -- "$RUNNER_TEMP" && pwd -P)" ||
        { rust_core_runtime_guard_fail "cannot resolve RUNNER_TEMP"; return 1; }
    [[ "$workspace" == "$expected_workspace" ]] ||
        { rust_core_runtime_guard_fail "GITHUB_WORKSPACE does not match the harness checkout"; return 1; }

    # GitHub-hosted runner layout: <work>/<repo>/<repo> and <work>/_temp.
    workspace_parent="$(dirname -- "$(dirname -- "$workspace")")"
    temp_parent="$(dirname -- "$temp_dir")"
    [[ "$workspace_parent" == "$temp_parent" && "$(basename -- "$temp_dir")" == "_temp" ]] ||
        { rust_core_runtime_guard_fail "workspace and runner temp do not share the expected ephemeral runner layout"; return 1; }

    return 0
}
