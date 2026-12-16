# Repository instructions — read first

**This file is the first project document to read before changing code, tests, CI workflows, release packaging, or project plans.** Read it before inspecting or editing implementation files. Keep it aligned with the actual repository and its current branch.

## Development branch and safety

- Current integration work is performed on `experiment/rust-quad-doh-integration`.
- Do not modify `main`.
- Do not deploy to a VPS, merge branches, or perform production actions without explicit user approval.
- Do not report a task or CI run as successful until the relevant checks have actually completed successfully.

## Architecture invariants for the Quad DoH integration

The following target boundaries are mandatory when implementing or reviewing this integration. Read the detailed contracts in `docs/future_plan.md` and `docs/quad-doh-integration-plan.md` as well.

- **SmartDNS + ActiveDoH are one functional subsystem.** ActiveDoH is an internal mechanism for discovering, checking, selecting, and maintaining the active SmartDNS upstream; it is not a separate user-selectable DNS mode or a third client-routing branch.
- **SRC updater is independent.** It owns source refresh, per-source validation and last-known-good state, aggregation, and immutable SRC generation publication. Its lifecycle and schedule must not depend on SmartDNS, ActiveDoH availability/pool changes, Smart Hosts enablement, or SmartDNS Prewarmer success.
- **Smart Hosts / SmartDNS Prewarmer is a consumer of SRC.** It receives a published SRC generation and produces only the derived SmartDNS list. It must not download or own source snapshots, change SRC membership, or roll back SRC. A stale prewarm result must not publish over a newer SRC generation.
- **DNS Runtime reads SRC membership independently of Smart Hosts enablement.** Disabling Smart Hosts may disable its derived list/prewarming, but must not stop SRC updates or make SRC membership unavailable to Runtime.
- **Smart Hosts owns its typed Runtime cache; AUTO-CACHE is the base-candidate verification mechanism inside it.** The Smart Hosts Runtime cache stores `base_verified` DoH endpoint candidates and `smartdns_fallback` entries bound to the current ActiveDoH identity. Those entries are usable only for a domain in the current SRC generation; they must never route a non-member away from Quad DoH. It is not SRC membership. Disabling Smart Hosts disables this optional resolution/cache path while SRC membership and the independent SRC updater remain available. The separate ActiveDoH `DnsCache` stores ordinary DNS responses and must not bypass Smart Hosts/SRC routing.
- **TLS identity follows the hostname being contacted, never the pinned IP.** A pinned IP only selects the TCP peer. DoH transport TLS verifies the hostname in the configured DoH URL. Smart Hosts candidate discovery and AUTO-CACHE resolve the requested website domain through a DoH candidate, then make pinned HTTPS to that website IP while SNI/certificate verification use the requested domain. ActiveDoH applies both checks: the DoH endpoint certificate must match its endpoint hostname, and each HTTPS health-check certificate must match that check target's hostname.
- **SRC publication is generation-consistent and atomic.** Runtime must never observe a partial SRC or mismatched data/metadata generation. A failed SRC publication retains the previous generation. SmartDNS list publication/failure is independent and cannot roll back SRC.
- **Quad DoH is independent** of the ActiveDoH selector, bootstrap, state, and ActiveDoH DNS response cache. Runtime A routing is local-hosts override → valid Smart Hosts Runtime cache → SRC membership → SmartDNS for members / Quad DoH for non-members. Preserve AAAA behavior unless a separately approved change says otherwise.
- `0.0.0.0` is an internal missing-candidate sentinel only and must never be returned to a DNS client. Do not remove Xray per-domain routing rules until the complete DNS → TCP/TLS → SNI path is proven by integration tests.

## CI policy: change-aware by default, full validation always available

The intended CI architecture is a **dynamic, module-aware workflow**:

1. At the start of a push or pull-request run, detect changed paths against the correct base commit.
2. Map changed paths to affected modules and their dependency graph.
3. Run formatting, compilation, linting, unit tests, and integration tests only for affected modules and required dependants. Shared manifests, common Rust crates/modules, build scripts, toolchain files, workflow changes, or uncertain dependency impact must expand the selected test set appropriately.
4. Documentation-only changes should not trigger compilation or packaging unless a documentation check is specifically relevant.
5. Do not build the complete plugin ZIP during ordinary development CI. ZIP packaging and artifact upload belong to an explicit release/package workflow or an explicitly requested packaging run.

### Mandatory escape hatch: full workflow must remain recoverable

The optimization must **never remove or make impossible the complete validation path**. Preserve all full-workflow jobs and their commands, including release packaging, as a separately selectable execution profile.

Provide all of the following:
- A manual `workflow_dispatch` option to run the complete CI suite regardless of changed paths.
- A release/tag or explicit package-release trigger that runs the complete release build, ZIP verification, checksum generation, and artifact publication.
- A clear full-suite path for pre-merge or integration validation.
- Fail-safe behavior: if changed-file detection fails, the base revision cannot be determined, or path-to-module mapping is uncertain, run the full relevant suite rather than silently skipping checks.
- A documented way to restore/run the full workflow without reconstructing deleted jobs or commands.

The change-aware profile is an optimization, not a replacement for full validation. Do not delete full-suite test scripts merely because routine CI no longer invokes them. Temporary exclusions (including DNS emulator tests during the current integration) must be tracked explicitly and restored at the agreed completion point.

## Workflow change checklist

Before changing CI:
- Read this file and inspect every affected workflow and called script.
- Inventory current jobs, commands, artifacts, and dependencies so no required check is accidentally lost.
- Define and review the path-to-module mapping, including shared files and cross-module dependencies.
- Keep routine module checks separate from full-suite/release packaging.
- Validate both paths: a representative module-only run and a forced full run. Validate release packaging separately.
- Inspect actual Actions logs to confirm skipped jobs were intentionally skipped and ZIP creation did not run in routine CI.
- Update this document and the integration plan whenever CI policy or restoration controls change.

**Do not consider the dynamic CI migration complete until both the selective path and the forced full path have been exercised successfully.**
