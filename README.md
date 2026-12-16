# DoH Health Monitor — Rust Core

Experimental Rust implementation of the DoH Health Monitor plugin for LucX-UI.

**Статус:** экспериментальная Rust-ветка; production-реализация на Go остаётся в `main`.

**Версия:** 3.2.0

## Состав

- `rust-core/` — daemon, DNS/DoH, ActiveDoH, SmartDNS, Smart Hosts, HTTP API and embedded UI.
- `webui/` — UI assets embedded into the Rust executable.
- `manifest.json`, `defaults/`, `scripts/plugin-management.sh`, `scripts/check-dns-integration.sh` — shared plugin integration/runtime files.
- `scripts/build-rust-core-release.sh` — Linux x86_64 musl build and experimental package assembly.
- `docs/RUST-*` and Rust audit logs — Rust migration, parity and audit records.

## Build and validate

On Linux x86_64 with Rust stable, musl toolchain, `jq`, `zip`, `unzip`, `readelf` and `file` installed:

```bash
bash scripts/install-musl-tools.sh
bash scripts/build-rust-core-release.sh
```

Current CI is temporarily limited to Telegram bot/broker formatting, checks, tests, Clippy, release builds and SSH shell syntax validation. DNS sidecar build, ZIP packaging, runtime preservation and package smoke tests are paused until the Telegram package-delivery stage is resumed.

## SSH administration

The installed plugin keeps the existing `scripts/plugin-management.sh` SSH entry point (command `dhm`). Telegram Bot management is exposed as item 5 in that same menu. ZIP installation only places files; it does not request a Bot Token, install systemd units or start services. Initial bot/broker activation is an explicit root-only SSH action after the package includes the bot/broker binaries and unit/helper files.

## Branch policy

- `experiment/rust-isolated` is the Rust development line.
- `main` remains the production Go implementation and is not modified by routine Rust work.
- Do not merge this branch into `main` without a separate migration/release decision.
- See [Rust branch strategy](docs/RUST-BRANCH-STRATEGY.md).
