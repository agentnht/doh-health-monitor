#!/usr/bin/env python3
"""Regression checks for the unified SmartDNS/ActiveDoH management contract."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def require_contains(source: str, needle: str, label: str) -> None:
    if needle not in source:
        raise SystemExit(f"[FAIL] {label}: missing {needle!r}")


def require_absent(source: str, needle: str, label: str) -> None:
    if needle in source:
        raise SystemExit(f"[FAIL] {label}: obsolete value {needle!r} is still present")


html = read("webui/index.html")
app = read("webui/app.js")
checker = read("scripts/check-dns-integration.sh")
management = read("scripts/plugin-management.sh")
telegram = read("telegram-bot/src/main.rs")
broker = read("rust-core/src/bin/management-broker.rs")
cli = read("rust-core/src/main.rs")
transaction = read("rust-core/src/transaction.rs")

for label, source in (
    ("Web HTML", html),
    ("Web application", app),
    ("DNS checker", checker),
    ("SSH management menu", management),
    ("Telegram bot", telegram),
):
    require_absent(source, "режим 1", label)

for label, source in (
    ("Web HTML", html),
    ("Web application", app),
    ("DNS checker", checker),
):
    require_absent(source, "dns_mode", label)

require_absent(html, 'id="active-doh"', "Web dashboard")
require_absent(app, "function renderActiveDoH", "Web application")
require_contains(html, "SmartDNS / ActiveDoH · единая основная DNS-подсистема", "Web dashboard")
require_contains(app, "renderSmartDNS(status.smartdns, status.active_doh)", "Web status renderer")
require_contains(html, "Остальные IN-типы получают локальный NODATA", "Web DNS policy description")

for label, source in (
    ("Web HTML", html),
    ("Web application", app),
    ("SSH management menu", management),
    ("Telegram bot", telegram),
    ("Management broker", broker),
):
    require_absent(source, "smartdns_enabled", label)

require_contains(checker, ".src_updater", "DNS checker SRC status")
require_contains(checker, ".smartdns_prewarmer", "DNS checker Prewarmer status")
require_contains(checker, ".quad_doh", "DNS checker Quad DoH status")
require_contains(management, "run_feature_cli smart-hosts enable", "SSH Smart Hosts enable action")
require_contains(management, "run_feature_cli smart-hosts disable", "SSH Smart Hosts disable action")
require_contains(telegram, "/smart_hosts_on", "Telegram Smart Hosts command")
require_contains(telegram, "/smart_hosts_off", "Telegram Smart Hosts command")
require_contains(telegram, 'assert_eq!(BotCommand::parse("/smartdns_on"), None);', "Telegram rejects legacy SmartDNS enable command")
require_contains(telegram, 'assert_eq!(BotCommand::parse("/smartdns_off"), None);', "Telegram rejects legacy SmartDNS disable command")
require_contains(cli, '"runtime_status_available"', "CLI exposes live runtime availability")
require_contains(broker, '"quad_doh_available"', "Broker forwards Quad DoH status")
require_contains(telegram, "Quad DoH:", "Telegram reports Quad DoH health")
require_contains(telegram, "SmartDNS Prewarmer:", "Telegram reports Prewarmer health")
require_contains(management, 'systemctl restart "$TELEGRAM_BROKER_UNIT_NAME"', "activation restarts upgraded broker")
require_contains(management, 'systemctl restart "$TELEGRAM_BOT_UNIT_NAME"', "activation restarts upgraded bot")
require_contains(management, '[[ "$TELEGRAM_PLUGIN_UID" == 0 && "$TELEGRAM_PLUGIN_GID" == 0 ]]', "root-owned plugin binary identity")
require_contains(management, '[[ "$data_uid" == 0 && "$data_gid" == 0 ]]', "root-owned plugin data identity")
require_contains(broker, 'if !is_root_plugin_runtime_identity(plugin_uid, plugin_gid)', "broker enforces root:root plugin identity")
require_contains(broker, 'binary_metadata.gid() != plugin_gid', "broker validates plugin binary group")
require_contains(broker, 'data_metadata.gid() != plugin_gid', "broker validates plugin data group")
require_contains(management, "Re-running activation after a plugin ZIP update", "activation documents upgrade behavior")
require_contains(cli, "transaction::startup_gate(data_path)?", "Rust early update gate precedes runtime startup")
require_contains(cli, "transaction::commit_after_ready(data_path)?", "update commit follows main readiness")
require_contains(transaction, "config.json.gen-1.bak", "generation migration keeps a source-generation backup")
require_contains(transaction, "installed-state.json", "transaction tracks installed build identity")
require_contains(transaction, "update-state.json", "transaction persists recovery phase")
require_contains(transaction, "last-good", "transaction preserves a rollback snapshot outside plugin data")
require_contains(transaction, "rollback_failed", "failed rollback blocks normal startup")
require_contains(transaction, "systemctl", "transaction controls host satellite lifecycle")
require_contains(management, 'update-state.json', "Panel API autostart checks transaction state")
require_contains(management, 'rollback_failed', "Panel API autostart blocks failed rollback state")
require_contains(management, 'install_daily_backup_timer()', "SSH management installs daily backup timer")
require_contains(management, '--prepare-transactional-update', "first transactional deployment has an explicit baseline preparation command")
require_contains(management, 'installed-state.json already exists', "baseline preparation refuses to overwrite installed state")
require_contains(management, 'Before preparing baseline stop the main plugin', "baseline preparation requires the daemon to be stopped")
require_contains(management, 'OnCalendar=*-*-* 03:00:00', "daily package backup schedule")
require_contains(management, 'doh-health-monitor-backup.timer', "daily backup timer unit name")
require_contains(transaction, 'doh-health-monitor-backup.service', "transaction waits for an in-flight package backup")
require_contains(transaction, 'backup_timer: bool', "transaction preserves backup timer active state")

print("Management UI contract checks passed.")
