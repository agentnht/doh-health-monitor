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
status = read("rust-core/src/active_doh_service.rs")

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
    ("Status API", status),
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
require_absent(telegram, "/smartdns_on", "Telegram commands")
require_absent(telegram, "/smartdns_off", "Telegram commands")
require_absent(telegram, "/activedoh_on", "Telegram commands")
require_absent(telegram, "/activedoh_off", "Telegram commands")

print("Management UI contract checks passed.")
