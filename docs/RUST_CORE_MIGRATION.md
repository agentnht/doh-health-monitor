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
- ActiveDoH candidate refresh and endpoint pin validation: HTTPS endpoint hostname extraction, literal-IP endpoints, six concurrent bootstrap lookups, 64-endpoint cap, public-address filtering, deterministic candidate ordering, retention of the previous active endpoint's pinned addresses, and a separate per-IP DoH reachability probe with pinned socket IP/TLS hostname verification. Only endpoint IPs with a successful probe are used for health-check DNS or client forwarding; control-site A/AAAA answers remain separate.
- ActiveDoH selection-cycle orchestration: candidate refresh → endpoint-IP verification → bounded per-domain DoH/HTTPS probe cycle → sticky selector update, with prior active state supplied for bootstrap fallback; the selector explicitly withdraws and advances its generation when all eligible candidates disappear.
- ActiveDoH source-file parsers: `doh-servers.txt` provider IDs and HTTPS endpoints, `tst-domen.txt` health domains/QTypes/required flags/HTTPS and OIDC policy, and `local-hosts.txt` IPv4/IPv6 overrides (including empty NODATA entries and underscore service labels); malformed rows, duplicates, wrong address families and configured limits are rejected.
- SmartDNS DNS answer path: QNAME-independent global A/AAAA endpoint answer, endpoint-specific successful-probe requirement, family-aware fallback to the fastest verified address, 60-second TTL, minimized EDNS OPT reflection, NODATA for unavailable/disabled families, SERVFAIL without a usable address, status JSON fields, and same-selection-generation Last Known Good for up to 30 minutes. Website IPs from domain health probes are never published as SmartDNS answers.
- Smart Hosts Runtime: Source membership and typed `base_verified`/`smartdns_fallback` cache separation, Source-hash and generation leases, per-host singleflight A verification with a 750 ms first-success window, 15/30/60/120/240/300-second failure backoff, negative caching, atomic `0600` cache persistence and restart revalidation. Smart Hosts A requests use only fresh verified Source candidates; only a generation-matched SmartDNS endpoint IP may be used as fallback. Source/cache membership suppresses AAAA after manual local-host overrides.
- Smart Hosts AUTO-CACHE: independent cache-only sweep every three hours (counted after the previous sweep finishes), a two-hour cycle ceiling, bounded probe concurrency and partial-success handling. It never crawls or expands Source and preserves the previous cache snapshot on a total outage.
- Smart Hosts Builder: multi-source and RussiaFancyLists source specifications; bounded `hosts`, `domains` and `json` importers; SHA-256 source snapshots and checkpoint state; pinned GitHub commit/raw downloads via explicit bootstrap DNS; unavailable-source provenance retention; ActiveDoH admission (selected resolver plus required-check-passing fallbacks); 24-way domain×resolver prewarm through pinned DoH and pinned HTTPS/SNI checks; endpoint-IP-only candidate publication; source-pool generation/fingerprint revalidation; atomic Runtime Source publication; configurable 30–60-minute polling, immediate retries after completed ActiveDoH cycles and on source-mode changes; Builder state exposed in health JSON.
- Strict Go-compatible `config.json` decoder and typed configuration model: bounded JSON input, duplicate-key and unknown-field rejection, Unicode escape handling, integer-only numeric values, listener/address parsing, nested health/cache/upstream/group/Gemini settings, validation, explicit Go `defaultConfig()` values and bootstrap resolver fallback semantics. This is a dependency-free parser so the standalone build does not gain another crate.
- Standalone executable foundation: existing UI assets embedded, CLI version/self-check.
- Committed Cargo.lock and dedicated Rust CI for formatting, tests, Clippy, static Linux x86_64 musl build and static-link verification.

The Rust executable currently contains **145 unit tests**. The latest CI run on the current `experiment/rust-core` head passed all 145 tests, formatting, Clippy with warnings denied, the static Linux x86_64 musl build, embedded UI verification and the Go race detector. Configuration loading initializes missing files from embedded Go-compatible defaults, reads bounded regular files, validates the JSON and three text sources, merges provider metadata/health checks/local hosts, and atomically writes the generated snapshot back to `config.json`. `ActiveDohService` checks for this snapshot independently at the configured reload interval and immediately runs a new selection cycle when a valid change is applied; invalid edits are rejected while the last known-good runtime state remains active. A changed snapshot invalidates the resolver cache and publishes a fresh selection only after the next health cycle. Domain probe A/AAAA results remain private to website-health verification; SmartDNS uses a separate per-IP successful DoH endpoint probe.

## Migration order and remaining work

1. DNS wire parser, cache policy, cache concurrency/eviction and packet regression tests. **Core cache behavior implemented; broader Go parity still needs integration tests.**
2. UDP/TCP DNS transport with bounded workers/connections, framing, timeouts, overload handling and shutdown. **Transport is wired to the experimental DNS request path.** The handler prioritizes local-host A/AAAA/SVCB/HTTPS responses, then bounded cache hits, then the selected pinned DoH endpoint and healthy fallbacks; on upstream failure it may serve bounded stale cache entries or SERVFAIL.
3. DoH HTTPS transport, bootstrap DNS, ActiveDoH, SmartDNS, Smart Hosts Runtime and Builder. **Transport, bootstrap resolver, selector policy, per-domain QTypes, pinned endpoint-IP probes, pinned HTTPS/OIDC health checks, bounded probe execution, candidate refresh, recurring selection cycles, source parsers, SmartDNS answers/status, Smart Hosts generation-safe A/AAAA routing, typed cache/AUTO-CACHE, multi-source Builder ingestion/prewarm/publication, Builder health status and experimental `--run` are implemented on this branch.** Still pending: the full authenticated Web UI/config/source editing API, listener rebind on configuration changes, and broader end-to-end Go/Rust parity tests. The daemon has an exclusive data-directory process lock and coordinated SIGINT/SIGTERM/SIGHUP shutdown. The Go runtime remains production until the remaining contract and parity gates pass.
4. Configuration compatibility, status/events JSON, HTTP API, sessions and health endpoint.
5. Smart Hosts Runtime, generation leases, SmartDNS fallback, typed persistence and cache-only AUTO-CACHE are implemented. Multi-source/RussiaFancyLists Builder ingestion, endpoint-pinned prewarm, publication and status are implemented; broader parity and regression validation remain.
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

The CI build targets a statically linked musl ELF for Linux x86_64 and verifies the embedded Web UI assets. CI formats sources before checking formatting so a newly added module cannot fail the entire job solely because rustfmt output was not committed. The experimental `--run` path starts UDP/TCP DNS listeners and a minimal loopback HTTP health/status endpoint. It enforces one process per data directory with a private `flock` lock file and coordinates signal-based shutdown across listeners and the scheduler. The full UI routes, session/bootstrap-token flow, configuration/source editing API and listener rebind on configuration changes are not yet ported. This executable is deliberately **not a production replacement**. The current Go binary remains authoritative until the Rust server implements and passes the existing contract and regression suite. No Rust release is published from this branch.
