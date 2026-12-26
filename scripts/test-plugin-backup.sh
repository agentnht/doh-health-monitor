#!/usr/bin/env bash
set -Eeuo pipefail

HELPER="${1:?usage: test-plugin-backup.sh /path/to/plugin-backup.sh}"
[[ -f "$HELPER" && ! -L "$HELPER" ]] || { echo "backup helper must be a regular file" >&2; exit 1; }
[[ "$(id -u)" == 0 ]] || { echo "backup helper test must run as root" >&2; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq is required for backup helper tests" >&2; exit 1; }

ROOT="$(mktemp -d "${TMPDIR:-/tmp}/dhm-backup-test.XXXXXX")"
cleanup() { rm -rf -- "$ROOT"; }
trap cleanup EXIT
PLUGIN="$ROOT/plugin"
install -d -o root -g root -m 0755 "$PLUGIN/bin" "$PLUGIN/data" "$PLUGIN/backup"
printf '{"config_generation":"1.1"}\n' > "$PLUGIN/build-manifest.json"
printf 'release marker one\n' > "$PLUGIN/VERSION"
printf 'runtime secret must not be archived\n' > "$PLUGIN/data/runtime-secret"
printf 'old log must not be archived\n' > "$PLUGIN/plugin.log"
chmod 0644 "$PLUGIN/build-manifest.json" "$PLUGIN/VERSION"

bash "$HELPER" "$PLUGIN"
ARCHIVE="$PLUGIN/backup/dhm.gen-1.1.tar.gz"
[[ -f "$ARCHIVE" ]] || { echo "archive was not created" >&2; exit 1; }
[[ "$(stat -c '%a' "$ARCHIVE")" == 600 ]] || { echo "archive mode is not 0600" >&2; exit 1; }
[[ "$(stat -c '%u:%g' "$ARCHIVE")" == 0:0 ]] || { echo "archive is not root-owned" >&2; exit 1; }
LIST="$ROOT/archive.list"
tar -tzf "$ARCHIVE" > "$LIST"
grep -Fx './build-manifest.json' "$LIST" >/dev/null
grep -Fx './VERSION' "$LIST" >/dev/null
if grep -Eq '^\./(data|backup|plugin\.log)(/|$)' "$LIST"; then
  echo "archive contains excluded runtime content" >&2
  exit 1
fi

# A second successful run replaces the generation archive and prunes old generations.
printf 'release marker two\n' > "$PLUGIN/VERSION"
bash "$HELPER" "$PLUGIN"
[[ "$(find "$PLUGIN/backup" -maxdepth 1 -type f -name 'dhm.gen-*.tar.gz' | wc -l)" -eq 1 ]]
tar -xOzf "$ARCHIVE" ./VERSION | grep -Fx 'release marker two' >/dev/null

# Invalid manifest must fail without deleting the last known-good archive.
printf '{"config_generation":"not-a-generation"}\n' > "$PLUGIN/build-manifest.json"
if bash "$HELPER" "$PLUGIN" >/dev/null 2>&1; then
  echo "invalid generation unexpectedly succeeded" >&2
  exit 1
fi
tar -xOzf "$ARCHIVE" ./VERSION | grep -Fx 'release marker two' >/dev/null

# Relative and symlink roots must be rejected.
if bash "$HELPER" relative-path >/dev/null 2>&1; then
  echo "relative plugin root unexpectedly succeeded" >&2
  exit 1
fi
ln -s "$PLUGIN" "$ROOT/plugin-link"
if bash "$HELPER" "$ROOT/plugin-link" >/dev/null 2>&1; then
  echo "symlink plugin root unexpectedly succeeded" >&2
  exit 1
fi

# Missing manifest must fail without replacing the last good archive.
rm -f "$PLUGIN/build-manifest.json"
if bash "$HELPER" "$PLUGIN" >/dev/null 2>&1; then
  echo "missing manifest unexpectedly succeeded" >&2
  exit 1
fi
tar -xOzf "$ARCHIVE" ./VERSION | grep -Fx 'release marker two' >/dev/null

# A symlinked manifest must be rejected without following it or replacing the archive.
printf '{"config_generation":"1.1"}\n' > "$ROOT/external-manifest.json"
ln -s "$ROOT/external-manifest.json" "$PLUGIN/build-manifest.json"
if bash "$HELPER" "$PLUGIN" >/dev/null 2>&1; then
  echo "symlink manifest unexpectedly succeeded" >&2
  exit 1
fi
tar -xOzf "$ARCHIVE" ./VERSION | grep -Fx 'release marker two' >/dev/null
rm -f "$PLUGIN/build-manifest.json"

# A symlinked backup directory must be rejected without writing outside plugin root.
rm -rf "$PLUGIN/backup"
mkdir "$ROOT/external-backup"
ln -s "$ROOT/external-backup" "$PLUGIN/backup"
printf '{"config_generation":"1.1"}\n' > "$PLUGIN/build-manifest.json"
if bash "$HELPER" "$PLUGIN" >/dev/null 2>&1; then
  echo "symlink backup directory unexpectedly succeeded" >&2
  exit 1
fi
[[ -z "$(find "$ROOT/external-backup" -mindepth 1 -maxdepth 1 -print -quit)" ]] || {
  echo "backup helper wrote through a symlinked backup directory" >&2
  exit 1
}
rm "$PLUGIN/backup"
mkdir "$PLUGIN/backup"
chmod 0700 "$PLUGIN/backup"

# jq absence must be diagnosed before any archive or temporary file is created.
EMPTY_PATH="$ROOT/empty-path"
mkdir "$EMPTY_PATH"
if PATH="$EMPTY_PATH" /bin/bash "$HELPER" "$PLUGIN" >/dev/null 2>&1; then
  echo "missing jq unexpectedly succeeded" >&2
  exit 1
fi
[[ -z "$(find "$PLUGIN/backup" -mindepth 1 -maxdepth 1 -print -quit)" ]] || {
  echo "backup helper created files without jq" >&2
  exit 1
}

printf 'Plugin backup behavioral tests passed.\n'
