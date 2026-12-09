# Rust core migration (experimental)

This branch is an isolated migration experiment. The production Go runtime, release workflow, manifest, shell manager, and `main` branch are unchanged.

## Target boundary

- One standalone `linux/amd64` executable, ultimately built from Rust.
- Keep the existing LucX-UI sidecar identity, manifest contract, entrypoint (`bin/doh-health-monitor`), data directory, JSON configuration, HTTP API, and `/healthz` contract.
- Keep `scripts/plugin-management.sh` and the existing Web UI source unchanged.
- Embed the existing `webui/index.html` and `webui/app.js` in the executable; do not introduce a separate UI process or runtime.
- Migrate backend behavior in small slices and preserve observable Go semantics before switching the release build.

## Implemented Rust slices

- DNS response cache policy and bounded cache storage: SOA-derived negative TTL, EDNS OPT exclusion, malformed packet rejection, TTL clamping, owned packet copies, byte/entry limits, generation-safe FIFO eviction, request-ID restoration, TTL aging and explicit stale serving.
- DNS UDP/TCP transport foundation: bounded UDP queue/worker pool, overload SERVFAIL, QR=1 drop, UDP truncation with TC, TCP DNS framing, connection cap, deadlines, shutdown checks and handler panic containment.
- DoH HTTPS POST transport: pinned ureq + rustls, bootstrap-IP socket pinning with hostname-based TLS verification, redirects/proxy disabled, timeouts/size bounds, HTTP/content-type checks and DNS response validation.
- ActiveDoH selector policy: candidate freshness/URL/IP validation, deterministic success scoring, latency EWMA tie-breaking, sticky active selection, required-check failure confirmation, hold/cooldown windows, selection generations and healthy fallback enumeration.
- ActiveDoH probe planning and execution: A/AAAA defaults, IPv4-only SmartDNS default narrowing, explicit QType precedence, QType deduplication, bounded candidate-level worker concurrency, per-target timings, required-check propagation, pinned DoH requests, DNS A/AAAA answer extraction with public-IP filtering and deterministic result ordering.
- Direct bootstrap DNS resolver: literal resolver IPs, A/AAAA lookup, bounded UDP/TCP I/O, TCP retry on truncated UDP responses, DNS transaction/question validation and answer parsing.
- ActiveDoH candidate refresh: HTTPS endpoint hostname extraction, literal-IP endpoints, six concurrent bootstrap lookups, 64-endpoint cap, public-address filtering, deterministic candidate ordering and retention of the previous active endpoint's pinned addresses when a refresh temporarily fails.
- ActiveDoH selection-cycle orchestration: candidate refresh → bounded DoH probe cycle → sticky selector update, with prior active state supplied for bootstrap fallback; the selector now explicitly withdraws and advances its generation when all eligible candidates disappear.
- ActiveDoH source-file parsers: `doh-servers.txt` provider IDs and HTTPS endpoints, `tst-domen.txt` health domains/QTypes/required flags/HTTPS and OIDC policy, and `local-hosts.txt` IPv4/IPv6 overrides (including empty NODATA entries and underscore service labels); malformed rows, duplicates, wrong address families and configured limits are rejected.
- Standalone executable foundation: existing UI assets embedded, CLI version/self-check.
- Committed Cargo.lock and dedicated Rust CI for formatting, tests, Clippy, static Linux x86_64 musl build and static-link verification.

The Rust executable currently contains **65 unit tests**. Probe execution and the source-file parsers are reusable modules. The parsers now cover the Go line-oriented provider and health-check formats, but the Rust runtime does not yet load `config.json`, initialize these sources from embedded defaults, or reload them atomically. Probe results retain public A/AAAA answers for the pinned HTTPS-verification path. As in the Go implementation, website answer IPs are not SmartDNS client answers and are not used as a shared-IP gate for selecting the DoH endpoint.

## Migration order and remaining work

1. DNS wire parser, cache policy, cache concurrency/eviction and packet regression tests. **Core cache behavior implemented; broader Go parity still needs integration tests.**
2. UDP/TCP DNS transport with bounded workers/connections, framing, timeouts, overload handling and shutdown. **Transport foundation implemented; resolver callback not yet wired to production request routing.**
3. DoH HTTPS transport, bootstrap DNS and ActiveDoH. **Transport, bootstrap resolver, selector policy, probe planning, bounded probe execution, candidate refresh, selection-cycle orchestration and line-oriented source parsers implemented.** Still pending: `config.json` decoding/validation, source-file initialization and atomic reload, connecting the recurring scheduler to the full selection cycle, selector-to-DoH request failover and DNS listener integration.
4. Configuration compatibility, status/events JSON, HTTP API, sessions and health endpoint.
5. SmartDNS and Smart Hosts/Builder background tasks and persistence.
6. Serve the existing Web UI from the executable and verify API/UI parity.
7. Replace the Go release build only after parity tests pass.

## Validation and release gate

Run from the repository root:

```sh
cargo fmt --manifest-path rust-core/Cargo.toml -- --check
cargo test --manifest-path rust-core/Cargo.toml --locked
cargo clippy --manifest-path rust-core/Cargo.toml --locked -- -D warnings
cargo build --manifest-path rust-core/Cargo.toml --locked --release --target x86_64-unknown-linux-musl
```

The CI build targets a statically linked musl ELF for Linux x86_64 and verifies the embedded Web UI. CI formats sources before checking formatting so a newly added module cannot fail the entire job solely because rustfmt output was not committed. This executable is deliberately **not a production replacement**: it only exposes version/self-check commands and does not yet serve DNS/HTTP. The current Go binary remains authoritative until the Rust server implements and passes the existing contract and regression suite. No Rust release is published from this branch.
