# Rust core migration (experimental)

This branch is an isolated migration experiment. The production Go runtime, release workflow, manifest, shell manager, and `main` branch are unchanged.

## Target boundary

- One standalone `linux/amd64` executable, ultimately built from Rust.
- Keep the existing LucX-UI sidecar identity, manifest contract, entrypoint (`bin/doh-health-monitor`), data directory, JSON configuration, HTTP API, and `/healthz` contract.
- Keep `scripts/plugin-management.sh` and the existing Web UI source unchanged.
- Embed the existing `webui/index.html` and `webui/app.js` in the executable; do not introduce a separate UI process or runtime.
- Migrate backend behavior in small slices and preserve observable Go semantics before switching the release build.

## Current slice

The first port is the DNS response cache admission/TTL policy from `resolver_dns.go`:

- Cache only NOERROR and NXDOMAIN responses.
- Treat NOERROR without the requested answer type as NODATA.
- Require a usable SOA-derived negative TTL for NXDOMAIN/NODATA.
- Derive negative TTL as `min(SOA RR TTL, SOA MINIMUM)`.
- Clamp RR TTLs to the configured maximum and reject malformed or zero-TTL responses.

The Rust implementation has no third-party crate dependencies. Unit tests cover positive TTL clamping, negative SOA TTL handling, missing SOA, unsupported RCODE, and malformed compression pointers.

## Migration order

1. DNS wire parser, cache policy, cache concurrency/eviction and packet regression tests.
2. DoH transport, bootstrap resolver, upstream health probes and ActiveDoH selector.
3. UDP/TCP DNS listeners, bounded workers, timeouts, graceful shutdown and process lock.
4. Configuration compatibility, status/events JSON, HTTP API, sessions and health endpoint.
5. SmartDNS and Smart Hosts/Builder background tasks and persistence.
6. Embed/serve the existing Web UI and verify API/UI parity.
7. Replace the Go release build only after parity tests pass.

## Validation and release gate

Run from the repository root:

```sh
cargo fmt --manifest-path rust-core/Cargo.toml -- --check
cargo test --manifest-path rust-core/Cargo.toml
cargo clippy --manifest-path rust-core/Cargo.toml -- -D warnings
cargo build --manifest-path rust-core/Cargo.toml --release
```

This initial executable is deliberately **not a production replacement**: it only exposes version/self-check commands. The current Go binary remains authoritative until the Rust server implements and passes the existing contract and regression suite. No Rust release is published from this branch.
