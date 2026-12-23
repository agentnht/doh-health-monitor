#!/usr/bin/env python3
"""Validate the assembled LucX plugin ZIP without installing or activating it."""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys
import tempfile
import zipfile

REQUIRED = {
    "manifest.json",
    "config-schema.json",
    "build-manifest.json",
    "bin/doh-health-monitor",
    "bin/doh-health-monitor-telegram-bot",
    "bin/doh-health-monitor-management-broker",
    "scripts/plugin-management.sh",
    "scripts/check-dns-integration.sh",
    "scripts/telegram-bot-cleanup.sh",
    "scripts/plugin-backup.sh",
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
            "scripts/plugin-backup.sh",
        ):
            mode = (archive.getinfo(name).external_attr >> 16) & 0o777
            check(mode & 0o111, f"{name} is not executable in ZIP (mode {mode:o})")

        manifest = json.loads(archive.read("manifest.json"))
        check(manifest.get("id") == "doh-health-monitor", "unexpected plugin ID")
        check(manifest.get("entrypoint") == "bin/doh-health-monitor", "invalid sidecar entrypoint")
        check(manifest.get("architectures") == ["amd64"], "unexpected package architecture")

        schema = json.loads(archive.read("config-schema.json"))
        check(schema.get("schema_version") == 1, "unsupported config schema registry")
        check(schema.get("current_generation") == "1.1", "unexpected current config generation")
        check(any(item.get("id") == "1" for item in schema.get("generations", [])),
              "legacy generation 1 is not declared")
        check(any(item.get("id") == "1.1" for item in schema.get("generations", [])),
              "generation 1.1 is not declared")
        check(any(item.get("from") == "1" and item.get("to") == "1.1"
                  for item in schema.get("migrations", [])),
              "generation 1 -> 1.1 migration is not declared")

        build = json.loads(archive.read("build-manifest.json"))
        check(build.get("format_version") == 1, "unsupported build manifest version")
        check(bool(build.get("build_id")), "build manifest has no unique build_id")
        check(build.get("release_id") == manifest.get("version"), "build manifest release mismatch")
        check(build.get("config_generation") == schema.get("current_generation"),
              "build manifest config generation mismatch")
        satellites = build.get("satellites")
        check(isinstance(satellites, list) and len(satellites) == 5,
              "build manifest must enumerate all four host-level artifacts")
        seen_targets: set[str] = set()
        for item in satellites:
            source = item.get("source", "")
            target = item.get("target", "")
            check(source in names, f"satellite source is missing from ZIP: {source}")
            check(target.startswith("/usr/local/libexec/doh-health-monitor/"),
                  f"satellite target is outside the managed libexec directory: {target}")
            check(".." not in pathlib.PurePosixPath(source).parts,
                  f"unsafe satellite source path: {source}")
            check(item.get("scope") in ("always", "telegram"), f"invalid satellite install scope: {source}")
            check(target not in seen_targets, f"duplicate satellite target: {target}")
            seen_targets.add(target)
            digest = hashlib.sha256(archive.read(source)).hexdigest()
            check(digest == item.get("sha256"), f"satellite SHA-256 mismatch: {source}")
            check(item.get("mode") == 0o755, f"unexpected satellite mode: {source}")
        if source == "scripts/plugin-backup.sh":
            check(item.get("scope") == "always", "plugin backup helper must be installed regardless of Telegram activation")

        management_script = archive.read("scripts/plugin-management.sh").decode()
        cleanup_script = archive.read("scripts/telegram-bot-cleanup.sh").decode()
        backup_script = archive.read("scripts/plugin-backup.sh").decode()
        check("--exclude='./backup'" in backup_script and "--exclude='./data'" in backup_script
              and "--exclude='./plugin.log'" in backup_script,
              "daily archive includes runtime data or the previous archive")
        check('mv -f -- "$TEMP" "$FINAL"' in backup_script,
              "daily archive is not atomically published")
        check("dhm.gen-$GENERATION.tar.gz" in backup_script,
              "daily archive filename does not encode config generation")
        check("readonly REQUIRED_MISSING_CHECKS=6" in cleanup_script,
              "cleanup uninstall confirmation threshold changed unexpectedly")
        check("waiting to distinguish uninstall from upgrade" in cleanup_script,
              "cleanup watcher no longer protects in-place plugin upgrades")
        check('systemctl disable --now "$BOT_UNIT" "$BROKER_UNIT"' in cleanup_script,
              "cleanup does not stop both Telegram services before removing files")
        check('rm -f -- "$UNIT_DIR/$BOT_UNIT" "$UNIT_DIR/$BROKER_UNIT"' in cleanup_script,
              "cleanup does not remove only its registered bot/broker units")
        check('rm -f -- "$REGISTRATION_FILE"' in cleanup_script,
              "cleanup does not remove its registration after successful teardown")
        check('if [[ "$created_bot_user" == "1" ]]' in cleanup_script
              and 'if [[ "$created_bot_group" == "1" ]]' in cleanup_script,
              "cleanup may remove accounts it did not create")
        check("apt-get remove" not in cleanup_script
              and "apt remove" not in cleanup_script
              and "pip uninstall" not in cleanup_script,
              "cleanup attempts to remove shared system packages")
        for unit_description in (
            "Description=DoH Health Monitor Telegram Bot",
            "Description=DoH Health Monitor Management Broker",
            "Description=Remove DoH Health Monitor Telegram services after plugin uninstall",
            "Description=Monitor DoH Health Monitor plugin directory for uninstall",
        ):
            check(unit_description in management_script,
                  f"embedded systemd unit is missing: {unit_description}")
        check("telegram_bot_write_unit_files()" in management_script,
              "systemd unit definitions are not embedded in plugin-management.sh")
        check("BindReadOnlyPaths=" in management_script,
              "bot config is not mounted read-only")
        check("StateDirectory=doh-health-monitor-telegram-bot" in management_script,
              "bot update offset is not stored in a persistent systemd state directory")
        check("DOH_TELEGRAM_BOT_STATE_FILE=/var/lib/doh-health-monitor-telegram-bot/update-offset" in management_script,
              "bot persistent update-state path is not configured")
        check("UnsetEnvironment=HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy" in management_script,
              "Telegram bot systemd unit does not clear ambient proxy variables")
        check('bot_config="$PLUGIN_ROOT_DIR/telegram-bot.env"' in management_script,
              "bot config is not stored as a single file in the plugin root")
        check("plugin_root_uid" in management_script and "plugin_root_mode" in management_script,
              "plugin-root ownership/write permissions are not checked before creating the secret")
        check("OnUnitActiveSec=5min" in management_script,
              "cleanup timer interval changed unexpectedly")
        check(
            "ReadWritePaths=/var/lib/doh-health-monitor /etc/systemd/system "
            "/usr/local/libexec/doh-health-monitor /run /run/lock" in management_script,
            "cleanup unit does not use the restricted systemd write path",
        )
        check(
            "ReadWritePaths=/var/lib/doh-health-monitor /etc /usr/local/libexec/"
            "doh-health-monitor /run /run/lock" not in management_script,
            "cleanup unit still grants write access to all of /etc",
        )
        forbidden = (
            "README.md",
            "docs/",
            "systemd/",
            "config/",
            "telegram-bot.env",
            "telegram-bot.env.example",
        )
        for name in names:
            check(not any(name == item or name.startswith(item) for item in forbidden),
                  f"unwanted package entry is present: {name}")
        with tempfile.TemporaryDirectory(prefix="doh-plugin-upgrade-") as temp_dir:
            install_root = pathlib.Path(temp_dir) / "plugin"
            install_root.mkdir()
            runtime_config = install_root / "telegram-bot.env"
            runtime_config.write_text(
                "DOH_TELEGRAM_BOT_TOKEN=FAKE_TEST_SECRET\n"
                "DOH_TELEGRAM_ALLOWED_USER_IDS=12345\n",
                encoding="utf-8",
            )
            runtime_config.chmod(0o640)
            archive.extractall(install_root)
            check(runtime_config.read_text(encoding="utf-8").startswith(
                "DOH_TELEGRAM_BOT_TOKEN=FAKE_TEST_SECRET\n"
            ), "overlay package update overwrote plugin-local telegram-bot.env")
            check((runtime_config.stat().st_mode & 0o777) == 0o640,
                  "overlay package update changed telegram-bot.env permissions")


    print(f"Telegram plugin package validation passed: {package}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
