# Rust / Go functional parity matrix

**Repository:** `agentnht/doh-health-monitor`  
**Rust branch:** `experiment/rust-core`  
**Review baseline:** Go implementation on `main`; Rust source and follow-ups reviewed through `3b61437`. Rust and Go CI both passed on this HEAD.

This matrix separates Go behavior, Rust behavior, and the normative target architecture. “Partial” means a behavior is present but its observable contract is not yet equivalent or has not been accepted on LucX.

| Area | Go reference | Rust implementation | Assessment |
|---|---|---|---|
| Plugin Manager CLI | `main.go`, `scripts/plugin-management.sh` | `main.rs`, `plugin_check.rs`, `scripts/plugin-management.sh` | **Matched for exercised entrypoints.** Runtime smoke covers `web`, `check`, `features`, `healthcheck`. |
| ActiveDoH candidate bootstrap | `active_doh.go`, `active_doh_candidates.go` | `active_doh_candidates.rs`, `bootstrap_resolver.rs` | **Close.** Pinned bootstrap resolvers, DNS ID randomness and owner/CNAME validation are present. Live custom-CA acceptance remains. |
| Health checks and selector | `active_doh.go`, `internal/activedoh` | `active_doh_cycle.rs`, `active_doh_probe_runner.rs`, `active_doh_selector.rs`, `active_doh_service.rs` | **Close to target architecture.** All configured targets are measured; `stop_at_first_success` only short-circuits address attempts within one target. Health and selection share probe results. |
| Group `active_upstream` | Go `publishHealthState` uses an independent first-healthy rule | Rust projects the shared ActiveDoH selection into the ActiveDoH group | **Intentional target-architecture divergence.** See conformance §3.2 and terminology §12; do not silently reintroduce a second selector in Rust. |
| DoH HTTP transport | Go `net/http` transport, HTTP/2, `GotConn`, hedge attempts | `doh_client.rs`, pinned `ureq::Agent` pool | **Partial.** Native OS certificates and pinned agent reuse are present. HTTP/2, hedge-delay/concurrent IP attempts and direct observation of the actual connected peer remain gaps. |
| DNS wire limits and UDP | Go `maxDNSMessage = 65535`, EDNS-aware UDP handling | `dns_server.rs`, `bootstrap_resolver.rs` | **Aligned on wire-size limit and EDNS truncation.** Regression tests cover the full 65535-byte wire bound. |
| DNS cache policy | `dns_cache.go`, `dns_cache_key.go` | `dns_cache.rs`, `dns_cache_store.rs`, `active_doh_service.rs` | **Mostly aligned.** TTL admission/clamping and response QNAME-case restoration are present. Cache-key canonicalization now mirrors Go’s ID/case/Padding rules; regression tests passed in Rust CI `48768580438`. |
| SmartDNS | Go ActiveDoH selection + endpoint IP probes | `active_doh_service.rs`, `smart_hosts.rs` | **Close to target.** Published address comes from verified DoH endpoint IP probes, with generation-scoped last-known-good behavior. |
| Smart Hosts Builder | Go Builder and runtime fallback | `smart_hosts_builder.rs`, `smart_hosts.rs` | **Partial.** Pinned endpoint IP is used, but Rust does not independently read the actual connected socket peer as Go does via `GotConn`. |
| Health/status HTTP | Go `/healthz`, Bearer `/status` | `http_server.rs`, `active_doh_service.rs` | **Partial-to-close.** Health body/newline, HEAD and case-insensitive Bearer behavior match. ActiveDoH freshness timestamps and RFC3339 group checks are present; `doh_bootstrap`, reload/error fields and some process metrics still differ. |
| Process lifecycle | Go `process_guard.go`, signal and event socket handling | `main.rs`, `lucx_events.rs` | **Matched for CI smoke.** Shared `doh-health-monitor.lock`, separate PID file, signal shutdown and LucX Unix socket are implemented. |
| Logging | Go `logLine` with timestamp and level | `logging.rs` | **Implemented and CI verified.** Timestamped level-tagged stderr output is intended for LucX/systemd journalctl. |
| Release behavior | Go production release workflow | `release.yml` restored to `main`; Rust workflow uploads candidate artifacts only | **Production release contract preserved.** No Rust GitHub Release publication or switch of the production Go workflow. |

## Remaining blockers before any production switch

1. LucX VPS / Plugin Manager acceptance with the real service lifecycle and event socket.
2. Validate native trust-store behavior against the target VPS, including any custom/local CA.
3. Decide whether HTTP/2 and hedge attempts are mandatory for functional parity; current Rust transport does not implement them.
4. Close `/status` schema differences or explicitly version/document them.
5. Verify actual connected peer address for Builder requests.
6. Inspect the exact candidate ZIP manifest/content and complete LucX acceptance before considering any production switch.

**Production Go and `main` remain unchanged.** The Rust branch stays Draft until these items are closed.