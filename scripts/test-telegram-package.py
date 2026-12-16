#!/usr/bin/env python3
"""Validate the assembled LucX plugin ZIP without installing or activating it."""
from __future__ import annotations

import json
import pathlib
import re
import sys
import tempfile
import zipfile

REQUIRED = {
    "manifest.json",
    "README.md",
    "bin/doh-health-monitor",
    "bin/doh-health-monitor-telegram-bot",
    "bin/doh-health-monitor-management-broker",
    "scripts/plugin-management.sh",
    "scripts/check-dns-integration.sh",
    "scripts/telegram-bot-cleanup.sh",
    "systemd/doh-health-monitor-telegram-bot.service",
    "systemd/doh-health-monitor-management-broker.service",
    "systemd/doh-health-monitor-telegram-bot-cleanup.service",
    "systemd/doh-health-monitor-telegram-bot-cleanup.timer",
    "config/telegram-bot/bot.env.example",
    "docs/TELEGRAM-BOT-INTEGRATION-PLAN.md",
    "docs/TELEGRAM-BOT-MANAGEMENT-BRIDGE.md",
    "docs/TELEGRAM-BOT-WEBUI-PLAN.md",
}


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit("usage: test-telegram-package.py path/to/plugin.zip")
    package = pathlib.Path(sys.argv[1])
    check(package.is_file(), f"package does not exist: {package}")

    with zipfile.ZipFile(package) as archive:
        entries = archive.infolist()
        names = {entry.filename for entry in entries}
        missing = sorted(REQUIRED - names)
        check(not missing, f"ZIP is missing required entries: {', '.join(missing)}")
        check(len(names) == len(entries), "ZIP contains duplicate paths")
        for name in (
            "bin/doh-health-monitor",
            "bin/doh-health-monitor-telegram-bot",
            "bin/doh-health-monitor-management-broker",
            "scripts/plugin-management.sh",
            "scripts/telegram-bot-cleanup.sh",
        ):
            mode = (archive.getinfo(name).external_attr >> 16) & 0o777
            check(mode & 0o111, f"{name} is not executable in ZIP (mode {mode:o})")

        manifest = json.loads(archive.read("manifest.json"))
        check(manifest.get("id") == "doh-health-monitor", "unexpected plugin ID")
        check(manifest.get("entrypoint") == "bin/doh-health-monitor", "invalid sidecar entrypoint")
        check(manifest.get("architectures") == ["amd64"], "unexpected package architecture")

        bot_unit = archive.read("systemd/doh-health-monitor-telegram-bot.service").decode()
        broker_unit = archive.read("systemd/doh-health-monitor-management-broker.service").decode()
        cleanup_unit = archive.read("systemd/doh-health-monitor-telegram-bot-cleanup.service").decode()
        timer_unit = archive.read("systemd/doh-health-monitor-telegram-bot-cleanup.timer").decode()
        check("@BOT_CONFIG@" in bot_unit and "@BOT_EXEC@" in bot_unit, "bot unit placeholders missing")
        check("BindReadOnlyPaths=" in bot_unit, "bot config is not mounted read-only")
        check("@BROKER_EXEC@" in broker_unit and "@PLUGIN_DATA@" in broker_unit, "broker placeholders missing")
        check("@BOT_UID@" in broker_unit and "@MANAGEMENT_GID@" in broker_unit, "broker identity placeholders missing")
        check("telegram-bot-cleanup.sh" in cleanup_unit, "cleanup helper path missing")
        check("OnUnitActiveSec=5min" in timer_unit, "cleanup timer interval changed unexpectedly")

        check("config/telegram-bot/bot.env" not in names,
              "runtime bot.env secret must never be embedded in the ZIP")
        with tempfile.TemporaryDirectory(prefix="doh-plugin-upgrade-") as temp_dir:
            install_root = pathlib.Path(temp_dir) / "plugin"
            install_root.mkdir()
            archive.extractall(install_root)
            runtime_config = install_root / "config/telegram-bot/bot.env"
            runtime_config.write_text(
                "DOH_TELEGRAM_BOT_TOKEN=FAKE_TEST_SECRET\\n"
                "DOH_TELEGRAM_ALLOWED_USER_IDS=12345\\n",
                encoding="utf-8",
            )
            runtime_config.chmod(0o640)
            archive.extractall(install_root)
            check(runtime_config.read_text(encoding="utf-8").startswith(
                "DOH_TELEGRAM_BOT_TOKEN=FAKE_TEST_SECRET\\n"
            ), "overlay package update overwrote plugin-local bot.env")
            check((runtime_config.stat().st_mode & 0o777) == 0o640,
                  "overlay package update changed bot.env permissions")

        example = archive.read("config/telegram-bot/bot.env.example").decode()
        check("REPLACE_WITH" in example, "bot config example must contain placeholders")
        token_line = next((line for line in example.splitlines()
                           if line.startswith("DOH_TELEGRAM_BOT_TOKEN=")), "")
        token_value = token_line.split("=", 1)[1] if "=" in token_line else ""
        check(token_value.startswith("REPLACE_WITH_"), "bot config example must not contain a real token")
        check(not re.fullmatch(r"[0-9]{5,}:[A-Za-z0-9_-]{10,}", token_value),
              "bot config example appears to contain a Telegram token")
        readme = archive.read("README.md").decode()
        check(re.search(r"[А-Яа-яЁё]", readme), "README is not localized in Russian")
        check("только распаковывает файлы" in readme.lower(), "README must explain that ZIP extraction only extracts files")

    print(f"Telegram plugin package validation passed: {package}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
