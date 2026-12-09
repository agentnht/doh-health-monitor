# Rust core migration (experimental)

This branch is an isolated migration experiment. The production Go runtime, release workflow, manifest, shell manager, and `main` branch are unchanged.

## Target boundary

- One standalone `linux/amd64` executable, ultimately built from Rust.
- Keep the existing LucX-UI sidecar identity, manifest contract, entrypoint (`bin/doh-health-monitor`), data directory, JSON configuration, HTTP API, and `/healthz` contract.
- Keep `scripts/plugin-management.sh` and the existing Web UI source unchanged.
- Embed the existing `webui/index.html` and `webui/app.js` in the executable; do not introduce a separate UI process or runtime.
- Migrate backend behavior in small slices and preserve observable Go semantics before switching the release build.

## Current slice

The first ports are the DNS response cache policy from `resolver_dns.go`, bounded cache storage from `main.go` / `cache_fixed_ttl.go`, and the UDP/TCP transport layer from `main.go`:

- Cache only NOERROR and NXDOMAIN responses.
- Treat NOERROR without the requested answer type as NODATA.
- Require a usable SOA-derived negative TTL for NXDOMAIN/NODATA.
- Derive negative TTL as `min(SOA RR TTL, SOA MINIMUM)`.
- Clamp ordinary RR TTLs to the configured maximum and reject malformed or zero-TTL responses.
- Exclude EDNS OPT pseudo-records from RR TTL calculations; their TTL-shaped field carries EDNS flags/version.
- Store owned packet copies in a mutex-protected cache with byte/entry bounds and generation-safe FIFO eviction.
- Serve DNS/UDP through a bounded queue and worker pool; return SERVFAIL on queue saturation.
- Serve DNS/TCP with two-byte framing, bounded concurrent connections, read/write deadlines, and graceful stop checks.
- Drop QR=1 packets, contain handler panics as SERVFAIL, and truncate oversized UDP responses at a DNS question boundary with TC set.
- Send DoH POST requests using a pure-Rust TLS HTTP client; pin the socket to the configured bootstrap IP while keeping the endpoint hostname for SNI/certificate verification.
- Require HTTPS, disable redirects/proxy environment lookup, enforce request timeout and response-size bounds, require application/dns-message, and validate response ID/opcode/question.
- Restore each request's DNS transaction ID, age TTLs on fresh hits, and return recently expired answers only through the explicit stale path with RR TTL=1.

The Rust executable statically links its Rust/TLS dependencies; Cargo.lock pins the complete dependency graph. Forty-one unit tests cover DNS TTL semantics, EDNS OPT preservation, malformed compression pointers, cache copy isolation, transaction-ID restoration, stale serving/expiry, FIFO generation safety, byte/entry limits, disabled-cache behavior, UDP/TCP request handling, TCP framing rejection, SERVFAIL construction, handler-panic containment, UDP truncation, DoH endpoint parsing, bootstrap pin validation, DNS response validation, ActiveDoH candidate validation, deterministic scoring, sticky selection, immediate emergency failover, stale-bootstrap rejection, and healthy fallback filtering, ActiveDoH probe QType defaults, explicit-QType precedence, deduplication, and QType merging, direct bootstrap DNS A/AAAA queries over literal resolver IPs, TCP retry for truncated UDP responses, DNS answer parsing, and response/question validation.

## Migration order

1. DNS wire parser, cache policy, cache concurrency/eviction and packet regression tests. **In progress.**
2. UDP/TCP DNS transport with bounded workers/connections, framing, timeouts, overload handling and shutdown. **Transport foundation implemented; resolver callback not yet wired to production request routing.**
3. DoH HTTPS transport with bootstrap IP pinning. **HTTP/TLS transport and the standalone ActiveDoH selector policy implemented.** The selector ports candidate freshness checks, deterministic success scoring, latency EWMA tie-breaking, sticky active selection, required-check failure confirmation, hold/cooldown windows, generation changes, and request-scoped healthy fallback enumeration. Pure ActiveDoH probe planning is also ported: default A/AAAA selection, IPv4-only SmartDNS default narrowing, explicit QType precedence, deduplication and merging. A direct bootstrap resolver is now implemented: it queries configured literal DNS resolver addresses for A/AAAA, validates transaction/question metadata, bounds UDP/TCP I/O, and retries truncated UDP responses over TCP. It is not yet wired to configuration loading or candidate refresh. Active health-probe execution/orchestration, SmartDNS common-IP gating, and wiring the selector to the DoH client remain pending.
4. Configuration compatibility, status/events JSON, HTTP API, sessions and health endpoint.
5. SmartDNS and Smart Hosts/Builder background tasks and persistence.
6. Embed/serve the existing Web UI and verify API/UI parity.
7. Replace the Go release build only after parity tests pass.

## Validation and release gate

Run from the repository root:

```sh
cargo fmt --manifest-path rust-core/Cargo.toml -- --check
cargo test --manifest-path rust-core/Cargo.toml --locked
cargo clippy --manifest-path rust-core/Cargo.toml --locked -- -D warnings
cargo build --manifest-path rust-core/Cargo.toml --locked --release --target x86_64-unknown-linux-musl
```

The CI build is a statically linked musl ELF for Linux x86_64 and embeds the existing Web UI. This executable is deliberately **not a production replacement**: it only exposes version/self-check commands and does not yet serve DNS/HTTP. The current Go binary remains authoritative until the Rust server implements and passes the existing contract and regression suite. No Rust release is published from this branch.
