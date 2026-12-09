# Rust core migration (experimental)

This branch is an isolated migration experiment. The production Go runtime, release workflow, manifest, shell manager, and `main` branch are unchanged.

## Target boundary

- One standalone `linux/amd64` executable, ultimately built from Rust.
- Keep the existing LucX-UI sidecar identity, manifest contract, entrypoint (`bin/doh-health-monitor`), data directory, JSON configuration, HTTP API, and `/healthz` contract.
- Keep `scripts/plugin-management.sh` and the existing Web UI source unchanged.
- Embed the existing `webui/index.html` and `webui/app.js` in the executable; do not introduce a separate UI process or runtime.
- Migrate backend behavior in small slices and preserve observable Go semantics before switching the release build.

## Current slice

The first ports are the DNS response cache policy from `resolver_dns.go` and the bounded cache storage path from `main.go` / `cache_fixed_ttl.go`:

- Cache only NOERROR and NXDOMAIN responses.
- Treat NOERROR without the requested answer type as NODATA.
- Require a usable SOA-derived negative TTL for NXDOMAIN/NODATA.
- Derive negative TTL as `min(SOA RR TTL, SOA MINIMUM)`.
- Clamp ordinary RR TTLs to the configured maximum and reject malformed or zero-TTL responses.
- Exclude EDNS OPT pseudo-records from RR TTL calculations; their TTL-shaped field carries EDNS flags/version.
- Store owned packet copies in a mutex-protected cache with byte/entry bounds and generation-safe FIFO eviction.
- Restore each request's DNS transaction ID, age TTLs on fresh hits, and return recently expired answers only through the explicit stale path with RR TTL=1.

The Rust implementation has no third-party crate dependencies. Twelve unit tests cover DNS TTL semantics, EDNS OPT preservation, malformed compression pointers, cache copy isolation, transaction-ID restoration, stale serving/expiry, FIFO generation safety, byte/entry limits, and disabled-cache behavior.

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
cargo build --manifest-path rust-core/Cargo.toml --release --target x86_64-unknown-linux-musl
```

The CI build is a statically linked musl ELF for Linux x86_64 and embeds the existing Web UI. This executable is deliberately **not a production replacement**: it only exposes version/self-check commands and does not yet serve DNS/HTTP. The current Go binary remains authoritative until the Rust server implements and passes the existing contract and regression suite. No Rust release is published from this branch.
