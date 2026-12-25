#!/usr/bin/env bash
set -Eeuo pipefail

PLUGIN_ROOT="${1:-}"
if [[ -z "$PLUGIN_ROOT" || "$PLUGIN_ROOT" != /* || ! -d "$PLUGIN_ROOT" || -L "$PLUGIN_ROOT" ]]; then
  printf '[FAIL] Plugin root must be an existing absolute non-symlink directory.\n' >&2
  exit 1
fi

command -v jq >/dev/null 2>&1 || {
  printf '[FAIL] jq is required to read build-manifest.json.\n' >&2
  exit 1
}

MANIFEST="$PLUGIN_ROOT/build-manifest.json"
if [[ ! -f "$MANIFEST" || -L "$MANIFEST" ]]; then
  printf '[FAIL] build-manifest.json is missing or unsafe.\n' >&2
  exit 1
fi
GENERATION="$(jq -er '.config_generation | strings' "$MANIFEST")"
if [[ ! "$GENERATION" =~ ^[0-9]+([.][0-9]+)*$ ]]; then
  printf '[FAIL] Unsupported config generation in build manifest.\n' >&2
  exit 1
fi

BACKUP_DIR="$PLUGIN_ROOT/backup"
install -d -o root -g root -m 0700 "$BACKUP_DIR"
[[ ! -L "$BACKUP_DIR" && -d "$BACKUP_DIR" ]] || {
  printf '[FAIL] Backup directory must be a real directory.\n' >&2
  exit 1
}

FINAL="$BACKUP_DIR/dhm.gen-$GENERATION.tar.gz"
TEMP="$(mktemp "$BACKUP_DIR/.dhm.gen-$GENERATION.XXXXXX")"
cleanup() { rm -f -- "$TEMP"; }
trap cleanup EXIT

tar -czf "$TEMP" \
  --exclude='./backup' \
  --exclude='./data' \
  --exclude='./plugin.log' \
  -C "$PLUGIN_ROOT" .
tar -tzf "$TEMP" >/dev/null
chmod 0600 "$TEMP"
chown root:root "$TEMP"
mv -f -- "$TEMP" "$FINAL"
trap - EXIT

# Retain exactly one verified archive. Remove old generations only after the
# replacement archive has been created, tested and atomically published.
find "$BACKUP_DIR" -maxdepth 1 -type f -name 'dhm.gen-*.tar.gz' ! -name "$(basename "$FINAL")" -delete
printf '[OK] Plugin package archive refreshed: %s\n' "$FINAL"
