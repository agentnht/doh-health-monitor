#!/usr/bin/env bash
# Host-level cleanup watcher. Installed only by explicit SSH activation.
set -Eeuo pipefail

readonly REGISTRATION_DIR="/var/lib/doh-health-monitor"
readonly REGISTRATION_FILE="$REGISTRATION_DIR/telegram-bot-registration.json"
readonly BOT_UNIT="doh-health-monitor-telegram-bot.service"
readonly BROKER_UNIT="doh-health-monitor-management-broker.service"
readonly CLEANUP_SERVICE="doh-health-monitor-telegram-bot-cleanup.service"
readonly CLEANUP_TIMER="doh-health-monitor-telegram-bot-cleanup.timer"
readonly LIBEXEC_DIR="/usr/local/libexec/doh-health-monitor"
readonly LIBEXEC_BOT="$LIBEXEC_DIR/doh-health-monitor-telegram-bot"
readonly LIBEXEC_BROKER="$LIBEXEC_DIR/doh-health-monitor-management-broker"
readonly LIBEXEC_PLUGIN_SCRIPT="$LIBEXEC_DIR/plugin-management.sh"
readonly LIBEXEC_RECOVERY="$LIBEXEC_DIR/doh-health-monitor-recovery"
readonly LIBEXEC_CLEANUP="$LIBEXEC_DIR/telegram-bot-cleanup.sh"
readonly LIBEXEC_CLEANUP_SERVICE_BACKUP="$LIBEXEC_DIR/doh-health-monitor-telegram-bot-cleanup.service"
readonly LIBEXEC_CLEANUP_TIMER_BACKUP="$LIBEXEC_DIR/doh-health-monitor-telegram-bot-cleanup.timer"
readonly UNIT_DIR="/etc/systemd/system"
readonly REQUIRED_MISSING_CHECKS=6
readonly LOCK_FILE="/run/lock/doh-health-monitor-telegram-cleanup.lock"

log() { printf '[telegram-bot-cleanup] %s\n' "$*"; }
fail() { log "ERROR: $*"; exit 1; }

[[ "$EUID" -eq 0 ]] || fail "must run as root"
[[ -s "$REGISTRATION_FILE" ]] || exit 0
[[ ! -L "$REGISTRATION_FILE" ]] || fail "registration must not be a symlink"
[[ ! -L "$REGISTRATION_DIR" ]] || fail "registration directory must not be a symlink"
[[ "$(stat -c '%u:%g:%a' "$REGISTRATION_FILE")" == "0:0:600" ]] || fail "registration ownership or permissions are unsafe"
[[ "$(stat -c '%u:%g:%a' "$REGISTRATION_DIR")" == "0:0:700" ]] || fail "registration directory ownership or permissions are unsafe"
command -v python3 >/dev/null 2>&1 || fail "python3 is required to read registration"
command -v systemctl >/dev/null 2>&1 || fail "systemctl is unavailable"
exec 9>"$LOCK_FILE"
flock -n 9 || exit 0

mapfile -t registration < <(python3 - "$REGISTRATION_FILE" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as stream:
    data = json.load(stream)
required = ("plugin_root", "missing_checks", "created_bot_user",
            "created_bot_group", "created_management_group")
for key in required:
    if key not in data:
        raise SystemExit("registration is missing a required field")
root = data["plugin_root"]
if not isinstance(root, str) or not root.startswith("/") or "\n" in root:
    raise SystemExit("registration plugin_root is invalid")
count = data["missing_checks"]
if not isinstance(count, int) or count < 0:
    raise SystemExit("registration missing_checks is invalid")
for key in required[2:]:
    if not isinstance(data[key], bool):
        raise SystemExit(f"registration {key} is invalid")
print(root)
print(count)
print("1" if data["created_bot_user"] else "0")
print("1" if data["created_bot_group"] else "0")
print("1" if data["created_management_group"] else "0")
PY
) || fail "registration is invalid"
(( ${#registration[@]} == 5 )) || fail "registration fields are incomplete"
plugin_root="${registration[0]}"
missing_checks="${registration[1]}"
created_bot_user="${registration[2]}"
created_bot_group="${registration[3]}"
created_management_group="${registration[4]}"

if [[ -d "$plugin_root" ]]; then
  if (( missing_checks != 0 )); then
    python3 - "$REGISTRATION_FILE" <<'PY'
import json, os, sys, tempfile
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as stream:
    data = json.load(stream)
data["missing_checks"] = 0
fd, temp = tempfile.mkstemp(prefix=".registration.", dir=os.path.dirname(path))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(data, stream, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temp, 0o600)
    os.chown(temp, 0, 0)
    os.replace(temp, path)
finally:
    if os.path.exists(temp):
        os.unlink(temp)
PY
  fi
  exit 0
fi

missing_checks=$((missing_checks + 1))
if (( missing_checks < REQUIRED_MISSING_CHECKS )); then
  log "Plugin directory is absent ($missing_checks/$REQUIRED_MISSING_CHECKS checks); waiting to distinguish uninstall from upgrade."
  python3 - "$REGISTRATION_FILE" "$missing_checks" <<'PY'
import json, os, sys, tempfile
path, count = sys.argv[1], int(sys.argv[2])
with open(path, "r", encoding="utf-8") as stream:
    data = json.load(stream)
data["missing_checks"] = count
fd, temp = tempfile.mkstemp(prefix=".registration.", dir=os.path.dirname(path))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(data, stream, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temp, 0o600)
    os.chown(temp, 0, 0)
    os.replace(temp, path)
finally:
    if os.path.exists(temp):
        os.unlink(temp)
PY
  exit 0
fi

log "Plugin directory deletion confirmed after $missing_checks checks; removing registered Telegram resources."
systemctl disable --now "$BOT_UNIT" "$BROKER_UNIT" >/dev/null 2>&1 || true
if systemctl is-active --quiet "$BOT_UNIT" || systemctl is-active --quiet "$BROKER_UNIT"; then
  fail "Telegram service is still active; registration retained for retry"
fi

if [[ -d "$plugin_root" ]]; then
  log "Plugin directory reappeared during cleanup; cancelling uninstall cleanup and restoring services."
  python3 - "$REGISTRATION_FILE" <<'PY'
import json, os, sys, tempfile
path = sys.argv[1]
with open(path, "r", encoding="utf-8") as stream:
    data = json.load(stream)
data["missing_checks"] = 0
fd, temp = tempfile.mkstemp(prefix=".registration.", dir=os.path.dirname(path))
try:
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(data, stream, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temp, 0o600)
    os.chown(temp, 0, 0)
    os.replace(temp, path)
finally:
    if os.path.exists(temp):
        os.unlink(temp)
PY
  systemctl enable --now "$BROKER_UNIT" "$BOT_UNIT" || fail "plugin directory returned but services could not be restored; registration retained"
  exit 0
fi

rm -f -- "$UNIT_DIR/$BOT_UNIT" "$UNIT_DIR/$BROKER_UNIT"
systemctl daemon-reload || fail "systemd daemon-reload failed; registration retained"
systemctl reset-failed "$BOT_UNIT" "$BROKER_UNIT" "$CLEANUP_SERVICE" "$CLEANUP_TIMER" >/dev/null 2>&1 || true

rm -f -- "$LIBEXEC_BOT" "$LIBEXEC_BROKER" "$LIBEXEC_PLUGIN_SCRIPT" "$LIBEXEC_RECOVERY"
rm -rf -- /run/doh-health-monitor /run/doh-health-monitor-telegram-bot

# Keep the watcher enabled until all fallible resource/account cleanup has succeeded.
if [[ "$created_bot_user" == "1" ]] && id doh-health-monitor-bot >/dev/null 2>&1; then
  bot_uid="$(id -u doh-health-monitor-bot)"
  for status_file in /proc/[0-9]*/status; do
    [[ -r "$status_file" ]] || continue
    process_uid="$(awk '$1 == "Uid:" { print $2; exit }' "$status_file" 2>/dev/null || true)"
    if [[ "$process_uid" == "$bot_uid" ]]; then
      fail "plugin-created bot UID still owns a running process; registration retained"
    fi
  done
  userdel doh-health-monitor-bot || fail "could not remove plugin-created bot user; registration retained"
fi
if [[ "$created_management_group" == "1" ]] && getent group doh-health-monitor-management >/dev/null 2>&1; then
  group_members="$(getent group doh-health-monitor-management | awk -F: '{print $4}')"
  [[ -z "$group_members" ]] || fail "management group is still used by other accounts; registration retained"
  groupdel doh-health-monitor-management || fail "could not remove plugin-created management group; registration retained"
fi
if [[ "$created_bot_group" == "1" ]] && getent group doh-health-monitor-bot >/dev/null 2>&1; then
  group_members="$(getent group doh-health-monitor-bot | awk -F: '{print $4}')"
  [[ -z "$group_members" ]] || fail "bot group is still used by other accounts; registration retained"
  groupdel doh-health-monitor-bot || fail "could not remove plugin-created bot group; registration retained"
fi

[[ -f "$LIBEXEC_CLEANUP_SERVICE_BACKUP" && -f "$LIBEXEC_CLEANUP_TIMER_BACKUP" ]] || fail "cleanup unit backups are missing; registration retained"
if ! systemctl disable --now "$CLEANUP_TIMER" >/dev/null 2>&1; then
  systemctl enable --now "$CLEANUP_TIMER" >/dev/null 2>&1 || true
  fail "could not disable cleanup timer; watcher restoration attempted and registration retained"
fi
rm -f -- "$UNIT_DIR/$CLEANUP_SERVICE" "$UNIT_DIR/$CLEANUP_TIMER"
if ! systemctl daemon-reload; then
  install -o root -g root -m 0644 "$LIBEXEC_CLEANUP_SERVICE_BACKUP" "$UNIT_DIR/$CLEANUP_SERVICE" || fail "could not restore cleanup service unit"
  install -o root -g root -m 0644 "$LIBEXEC_CLEANUP_TIMER_BACKUP" "$UNIT_DIR/$CLEANUP_TIMER" || fail "could not restore cleanup timer unit"
  systemctl daemon-reload || fail "cleanup units restored but systemd daemon-reload still fails; registration retained"
  systemctl enable --now "$CLEANUP_TIMER" || fail "cleanup units restored but timer could not be re-enabled; registration retained"
  fail "final systemd daemon-reload failed; cleanup watcher restored for retry"
fi
rm -f -- "$LIBEXEC_CLEANUP" "$LIBEXEC_CLEANUP_SERVICE_BACKUP" "$LIBEXEC_CLEANUP_TIMER_BACKUP"
rmdir "$LIBEXEC_DIR" 2>/dev/null || true

rm -f -- "$LOCK_FILE"
# Registration is the final durable record; remove it only after every cleanup step succeeded.
rm -f -- "$REGISTRATION_FILE"
rmdir "$REGISTRATION_DIR" 2>/dev/null || true
log "Cleanup completed."
