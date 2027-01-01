# Standalone Product Implementation Tracker

**Branch:** experiment/rust-quad-doh-integration  
**Specification:** [PRODUCT-DESCRIPTION.md](PRODUCT-DESCRIPTION.md)  
**Current stage:** 0 — inventory and product contract  
**Overall status:** in progress

> Governing rule: remove dependencies on the distribution environment, not product capabilities. Preserve the existing runtime, administration, transaction/update/recovery, backup, and optional satellite capabilities unless a change is explicitly approved.

## 1. Working rules

This file is the durable work log for the standalone transition. Update it in the same branch as each meaningful batch.

For every item, record status, source evidence, decisions, changed files, commit, exact checks, CI run and observed result. A test existing in the repository or a workflow merely starting is not evidence that it passed.

Statuses: **not started**, **in progress**, **blocked**, **done**.

An item is done only when its acceptance condition is met and evidence is linked. Follow AGENTS.md for branch and CI rules. Markdown-only changes use docs-only.yml; source, scripts, manifests, config or workflow changes require the full applicable CI. Never remove or weaken tests to obtain a green result.

Do not simplify standalone packaging by silently dropping a product capability. Any proposed functional removal or behavior change requires an explicit decision.

## 2. Confirmed product boundaries

| Topic | Agreement |
|---|---|
| Product identity | DoH Health Monitor is a standalone Linux product; LucX-UI does not define its architecture. |
| Capability preservation | Preserve runtime, administration, transaction/update/recovery, host helpers, service management, backup/restore, Telegram Bot and Management Broker. |
| LucX-UI | External environment and optional integration/distribution adapter, not a mandatory runtime dependency. |
| Xray | External system. Operator configures DNS routing manually. Product diagnostics may inspect integration read-only; product does not rewrite Xray or panel configuration. |
| Platform scope | Keenetic, Entware, OpenWrt and general multi-platform adapters are out of scope for this transition. |
| First standalone target | Current implementation/release pipeline is Linux x86_64 oriented. Exact OS and init/service contract must be confirmed in Stage 0. |
| Architecture strategy | Adapt the existing implementation and its boundaries; do not rewrite the product from scratch. |

## 3. Stage overview

| Stage | Status | Exit condition |
|---|---|---|
| 0. Inventory and product contract | **In progress** | Complete component/resource inventory, ownership and lifecycle map, approved standalone paths/interfaces, release contract, service/init assumptions and migration policy. |
| 1. Standalone identity and Rust Core paths | Not started | Rust Core and CLI run without required LUCX_* environment or panel installation. |
| 2. Transactional lifecycle | Not started | Standalone lifecycle retains integrity checks, last-good, readiness, commit, rollback and crash recovery. |
| 3. Administration interfaces | Not started | Admin, Broker, Telegram, diagnostics and backup work without Plugin Manager. |
| 4. Standalone release and GitHub installer | Not started | Verified standalone install/update/uninstall package and lifecycle. |
| 5. Documentation and transition | Not started | Operational docs and migration/release procedures match implementation. |

## 4. Stage 0 — inventory and product contract

### 4.1. Initial repository inventory

**Status: in progress.** The recursive repository tree and primary execution/lifecycle files were inspected at branch head b11e3aec2f1630886897b18e011819437c48644c.

| Area | Existing implementation | Responsibility to preserve | Coupling / follow-up |
|---|---|---|---|
| Rust Core | rust-core/src/main.rs and modules under rust-core/src/ | DNS UDP/TCP, DoH, ActiveDoH, Quad DoH, cache, Smart Hosts/SRC, HTTP health/status API, process lock and signal shutdown | main.rs requires LUCX_PLUGIN_DATA; reads LUCX_PLUGIN_ID/VERSION for identity; starts transaction gate. Enumerate all path/env dependencies. |
| Config and runtime data | config.rs, config_sources.rs, defaults/* | Validation, migrations, default creation, sources, runtime state | Shared root is currently plugin data. Inventory all files, subdirectories, persistence and backup semantics. |
| Web UI | webui/index.html, webui/app.js embedded by main.rs; main.rs web subcommand | Authenticated local administration and diagnostics | Temporary process watches stdin EOF as supervisor stop. Keep panel supervisor support but define standalone lifecycle. |
| HTTP API | rust-core/src/http_server.rs | Loopback health/status, authenticated UI, config/source/admin endpoints, Xray read-only diagnostics | Separate generic product API from panel-specific checks. |
| Transaction engine | rust-core/src/transaction.rs | Build identity/checksums, manifest validation, config migration, installed/update state, last-good snapshots, service stop/restore, component install, readiness, commit/rollback/recovery | Discovers plugin root from executable bin/.. and hardcodes data/last-good, host libexec and systemd paths/units. Preserve responsibilities; replace environment-specific contracts. |
| Release builder | scripts/build-rust-core-release.sh | Build executables, create build identity/manifest/checksums, validate package | Builds x86_64 musl sidecar ZIP; three executables, scripts and five satellite entries. Runtime host/emulator smoke and preservation checks are explicitly excluded in this branch. |
| LucX event adapter | rust-core/src/lucx_events.rs; optional LUCX_PLUGIN_SOCKET in main.rs | Panel lifecycle/event integration | LucX-specific protocol; optional adapter only. Missing socket must not affect core runtime. |
| Preflight | rust-core/src/plugin_check.rs | Health/process/listener diagnostics useful to operations | Defaults to LucX service name, reads LUCX_PLUGIN_DATA, requires root/systemd and plugin config semantics. Split product self-check from panel diagnostics. |
| Admin menu | scripts/plugin-management.sh | SSH admin, service/feature controls, diagnostics, Web UI launch, Telegram activation, backup | Mixes product administration with Plugin Manager API, plugin paths and panel cwd/service. Classify every menu action. |
| Management Broker | rust-core/src/bin/management-broker.rs | Privileged allowlisted IPC, peer UID validation, request/concurrency/time/output limits | Current operations call plugin-management script and require plugin binary/data identity. Preserve security boundary and useful operations. |
| Telegram Bot | telegram-bot/src/main.rs | Private-chat/user allowlist, long polling, confirmation, durable update offset, Broker client | Config/socket/state paths are set by env and current systemd unit. Preserve behavior/security. |
| Telegram activation | scripts/plugin-management.sh | Explicit opt-in, credentials/config, service account/group creation, units and registration | Registration stores plugin_root and created-resource flags. Define standalone registration and cleanup ownership. |
| Telegram cleanup | scripts/telegram-bot-cleanup.sh | Safe cleanup after actual removal; avoid false cleanup during transient absence | Currently detects plugin-tree absence. Replace uninstall signal, not safety/confirmation behavior. |
| Backup helper | scripts/plugin-backup.sh | Administrator backup archive with validation and atomic publication | Archives package tree and excludes data/. Confirm exact backup promise; do not call it full user-data backup without evidence. |
| Services | Generated/managed by plugin-management.sh; referenced by transaction.rs | Daemon, healthcheck, Telegram/Broker, cleanup and backup supervision | Reconcile units declared, generated, enabled, active and tracked by transaction. |
| Manifests | manifest.json, config-schema.json, generated build-manifest.json | Product/release identity, config generation, component inventory, checksum, mode, target and scope | Root manifest says sidecar/amd64; build manifest has five fixed satellite targets. Define standalone format without losing integrity metadata. |
| CI/tests | .github/workflows/*, scripts/test-*, Rust unit tests | Formatting, Rust tests/lint, shell/Python/runtime/package/Telegram regression | Audit active jobs and skipped checks; test presence is not a pass. |
| Documentation | README.md and docs/*.md | Product behavior, operations, security, migration | Identify canonical current contracts and stale environment-specific assumptions. |

### 4.2. Confirmed source observations

These are source observations at the branch head stated above, not design proposals.

1. main.rs has one plugin_data_dir resolver that fails unless LUCX_PLUGIN_DATA is set. Daemon, Web UI and CLI operations use the resulting data root.
2. Daemon startup identity reads LUCX_PLUGIN_ID and LUCX_PLUGIN_VERSION with package defaults as fallbacks. LUCX_PLUGIN_SOCKET is optional and starts the LucX event listener only when present.
3. The web subcommand starts a temporary listener and terminates when stdin reaches EOF or a shutdown signal arrives.
4. The daemon invokes transaction::startup_gate before DNS/background workers. Transaction handling is part of startup behavior, not merely an external packaging script.
5. transaction.rs defines fixed paths for last-good storage, host libexec, Telegram registration and systemd units. It derives installation root from executable bin/.. and validates packaged artifacts before applying them.
6. Build manifest contains format_version, build_id, release_id, config_generation and satellite artifacts with name, scope, source, target, sha256 and mode.
7. Release builder compiles Rust Core, Broker and Telegram Bot for x86_64-unknown-linux-musl, packages three executables and scripts, and generates exactly five satellite entries: four telegram-scoped and one always-scoped.
8. Broker allowlist includes plugin lifecycle commands and Smart Hosts/settings commands. It validates Unix peer UID and applies request, concurrency, timeout and output limits.
9. Telegram Bot uses a separate config file, Broker Unix socket and durable update-offset file. Its systemd unit is generated by the admin script.
10. Backup helper archives the package tree, not runtime data/. Its current behavior must not be described as complete user-data backup until scope is verified.
11. plugin-management.sh mixes product administration with panel API/service operations, plus standalone systemd/Telegram/backup operations.
12. transaction.rs lists seven unit names but its MANAGED_SERVICES state model tracks four. The admin script generates four Telegram-related units and declares additional service constants. Their exact relationships remain to be reconciled.
13. Release builder comments explicitly state runtime host/emulator smoke and preservation checks are excluded during current Quad DoH integration. Exact CI coverage and restoration point must be recorded before relying on those checks.

### 4.3. Stage 0 work items

| ID | Work item | Status | Evidence / result | Acceptance condition |
|---|---|---|---|---|
| S0-01 | Read repository instructions and establish branch baseline | **Done** | AGENTS.md; branch head b11e3aec2f1630886897b18e011819437c48644c | Work follows branch/CI rules; no branch switch. |
| S0-02 | Enumerate repository components and artifacts | **Done — initial inventory** | Recursive Git tree; component table above | Every executable, script, config/default, service, test and release artifact classified. Detailed service/resource inventory remains open. |
| S0-03 | Trace Rust Core runtime paths and startup lifecycle | **In progress — initial trace done** | main.rs, config_sources.rs, http_server.rs, lucx_events.rs, plugin_check.rs, transaction.rs. Initial env inventory: LUCX_PLUGIN_DATA, LUCX_PLUGIN_ID, LUCX_PLUGIN_VERSION, LUCX_PLUGIN_SOCKET; HTTP diagnostics also read DOH_PLUGIN_PORT, DOH_STATUS_URL, DOH_SKIP_PLUGIN_HEALTH_CHECK. | Full list of required/optional env vars, paths, files, sockets, processes, startup/shutdown behavior; enumerate module-level data paths and all CLI call sites. |
| S0-04 | Trace transaction/update/rollback resource ownership | **In progress** | transaction.rs; config-generation-and-transactional-updates.md | Map every snapshot, installed artifact, unit, registration and state file to create/update/restore/remove behavior. |
| S0-05 | Trace all admin menu operations and panel API use | **In progress — top-level menu classified** | Main menu: read-only plugin/Xray diagnostics; product initialization; Web UI over SSH tunnel; Smart Hosts; LucX API/autostart submenu; Telegram administration. | Trace each operation's full call path, side effects, service control target and dependencies; classify every nested action. |
| S0-06 | Reconcile systemd unit inventory and service state model | **In progress — roles reconciled from source** | plugin-management.sh declares nine distinct names: four Telegram, two backup, one panel autostart, two legacy direct-systemd healthcheck units. transaction.rs snapshots seven and tracks four persistent active services/timers. | Verify every generation, enablement, disablement, snapshot/restore and uninstall path; confirm actual installed state on a clean test system. |
| S0-07 | Trace Telegram/Broker registration, config, IPC and cleanup | **In progress — initial flow traced** | Bot config/env, Broker args and allowlist, registration schema, generated units and cleanup script inspected. | Complete all failure/rollback paths, secret backup policy, and conditional removal of created users/groups. |
| S0-08 | Establish backup vs last-good scope and recovery | **In progress — scope distinction confirmed** | Admin backup excludes data/, backup/ and plugin.log; transaction last-good covers package tree/host helpers/units; config migration has a separate config backup. | Verify restore implementation and end-to-end recoverability, including user data and secrets; document exact backup promise. |
| S0-09 | Audit release inventory and CI coverage | **In progress — package inventory traced** | Builder packages three binaries and four scripts, manifest/schema and generated build manifest; CI workflow and skipped runtime checks identified. | Match every runtime/script read to package contents; enumerate every job and skipped test, then verify actual workflow run. |
| S0-10 | Define resource ownership/lifecycle matrix | Not started | Depends on S0-03 through S0-09 | Every path/resource classified as product-owned, user data, external, panel adapter or transient; create/update/backup/restore/uninstall policy. |
| S0-11 | Define standalone directories, identity and config contract | Not started | Depends on complete inventory | Approved paths, user/group, env/config/CLI precedence, release identity and migration behavior. |
| S0-12 | Define lifecycle/init and privilege boundary | Not started | Current systemd integration inspected; standalone contract not approved | Approved init/service manager, installer privileges, runtime user, broker/lifecycle privileges and ownership. |
| S0-13 | Define standalone release manifest and scopes | Not started | Current sidecar and build manifests inspected | Schema covers retained components, dependencies, target paths, permissions, scopes, checksums and optional activation. |
| S0-14 | Define migration from existing plugin installation | Not started | Existing paths/data flow identified at high level | Repeatable migration preserves config/data/credentials/registration and prevents dual service ownership/port collision. |
| S0-15 | Stage 0 review and contract approval | Not started | Depends on S0-01 through S0-14 | All unresolved choices listed; product contract ready before Stage 1. |

### 4.4. Administrative menu classification — initial source trace

The current top-level SSH menu in scripts/plugin-management.sh exposes six functional areas:

| Menu item | Existing behavior | Initial classification | Follow-up |
|---|---|---|---|
| Check plugin and Xray DNS policy | Runs Rust preflight plus bundled read-only Xray DNS integration check | Product diagnostics plus panel/environment preflight adapter | Split generic product health checks from panel service checks; preserve Xray check as read-only. |
| Initialize plugin / choose DNS port / restart | Initializes product config and applies the selected DNS listener settings | Product administration | Trace restart target and ensure standalone mode uses the product's own lifecycle control. |
| Web UI through SSH tunnel | Starts temporary Web UI process and builds SSH forwarding workflow | Product administration | Preserve secure tunnel/session behavior; remove mandatory panel stdin supervisor only from standalone mode. |
| Smart Hosts | Calls Rust CLI for status/enable/disable | Product administration | Preserve existing CLI/API behavior. |
| LucX-UI API and autostart | Plugin start/stop/restart, panel status, API Host override, panel autostart unit | Panel adapter | Keep as optional LucX integration; do not make these actions the standalone control plane. |
| Telegram Bot | Activates/configures/starts/stops/restarts Bot and Broker | Product optional administration | Preserve activation, security and lifecycle; replace plugin-specific targets. |

The nested LucX submenu is explicitly panel-specific. The Telegram submenu contains product functions but currently derives paths and identity from plugin installation. The Smart Hosts submenu calls Rust Core directly with LUCX_PLUGIN_DATA. This is a preliminary classification: individual function side effects and failure/rollback paths remain part of S0-05.

### 4.5. Runtime environment and service inventory — current source facts

**Environment variables observed in the inspected primary files**

| Variable | Current use | Classification |
|---|---|---|
| LUCX_PLUGIN_DATA | Required Rust Core data root; also injected into Broker service and used by panel scripts | Mandatory today; must be replaced by product path resolution. |
| LUCX_PLUGIN_ID / LUCX_PLUGIN_VERSION | Daemon startup log identity, with package defaults | Panel metadata; product identity should come from product release metadata. |
| LUCX_PLUGIN_SOCKET | Optional LucX event socket | Optional panel adapter. |
| DOH_PLUGIN_PORT / DOH_STATUS_URL / DOH_SKIP_PLUGIN_HEALTH_CHECK | HTTP diagnostic/preflight controls | Diagnostic integration inputs; trace call sites and retain appropriate read-only checks. |
| DOH_TELEGRAM_BOT_CONFIG | Bot config file path | Product configuration interface; currently supplied by systemd unit. |
| DOH_MANAGEMENT_SOCKET | Broker Unix socket path | Product IPC configuration; default is /run/doh-health-monitor/management.sock. |
| DOH_TELEGRAM_BOT_STATE_FILE | Durable Telegram update-offset path | Product state path; default is /var/lib/doh-health-monitor-telegram-bot/update-offset. |
| DOH_TELEGRAM_TEST_API_BASE_URL | Integration-test-only Telegram API endpoint | Test-only; not a production dependency. |

**Systemd unit roles observed in source**

| Unit | Producer / current role | Transaction behavior |
|---|---|---|
| doh-health-monitor-telegram-bot.service | Generated during explicit Telegram activation | Active state captured/restored. |
| doh-health-monitor-management-broker.service | Generated during explicit Telegram activation | Active state captured/restored. |
| doh-health-monitor-telegram-bot-cleanup.service | Generated during explicit Telegram activation; oneshot cleanup | Included in host unit snapshot; waited to become idle. |
| doh-health-monitor-telegram-bot-cleanup.timer | Generated during explicit Telegram activation | Active state captured/restored. |
| doh-health-monitor-backup.service | Generated when daily package backup is enabled; oneshot | Included in host unit snapshot; waited to become idle. |
| doh-health-monitor-backup.timer | Generated with backup service | Active state captured/restored. |
| doh-health-monitor-panel-autostart.service | Generated for LucX-UI API autostart after x-ui.service | Included in host unit snapshot; panel-specific and not a standalone service. |
| doh-health-monitor.service | Legacy direct-systemd daemon manager | Legacy path; script removes it when switching to panel API autostart. |
| doh-health-monitor-healthcheck.service | Legacy direct-systemd healthcheck | Legacy path; removed with legacy manager. |
| doh-health-monitor-healthcheck.timer | Legacy direct-systemd healthcheck timer | Legacy path; removed with legacy manager. |

The transaction snapshot inventory intentionally covers seven unit files (Telegram four, backup two, panel autostart one). Its active-state structure tracks four persistent services/timers (bot, broker, cleanup timer, backup timer). The two oneshot services are waited idle; the legacy direct-systemd service and healthcheck units are not part of that snapshot list. This source-level reconciliation is not yet a runtime installation audit.

### 4.6. Initial resource ownership matrix

This is a discovery matrix, not an approved path layout. Complete exact file lists and policies during Stage 0.

| Resource class | Current example | Initial owner classification | Lifecycle policy to specify |
|---|---|---|---|
| Executable release | Plugin bin/ | Product package, currently installed by Plugin Manager | Staging, activation, rollback, retention, uninstall. |
| Runtime config | config.json, doh-servers.txt, tst-domen.txt, local-hosts.txt under LUCX_PLUGIN_DATA | User/product data | Defaults, migration, atomic writes, backup/restore, preserve on update/uninstall. |
| Runtime state | PID/lock, status token, caches, SRC/Smart Hosts generations, transaction state | Product runtime | Per-file persistence, permissions, regeneration and cleanup. |
| Last-good | /var/lib/doh-health-monitor/last-good | Product lifecycle | Snapshot rotation, integrity, recovery and retention. |
| Host helpers | /usr/local/libexec/doh-health-monitor/ | Product lifecycle | Version synchronization, checksum, permissions and rollback. |
| Service definitions | /etc/systemd/system/doh-health-monitor-* | Product, with panel-specific unit(s) to distinguish | Enable/disable, state capture/restore, reload, uninstall; never touch foreign units. |
| Telegram credentials/config | telegram-bot.env and registration JSON | Product secret/config; exact owner/mode/path to confirm | Explicit activation, protected storage, rotation, backup policy, deactivation and removal. |
| Telegram state | /var/lib/doh-health-monitor-telegram-bot/update-offset | Telegram component | Durable offset, preserve across restart/update, cleanup policy. |
| IPC/runtime sockets | /run/doh-health-monitor/management.sock and LucX event socket | Product Broker / optional panel adapter | Runtime dir, owner/group/mode, stale socket safety, shutdown cleanup. |
| Logs | plugin.log and daemon/admin logs | Product operational data | Location, rotation, redaction, permissions and retention. |
| Admin backup | backup/dhm.gen-*.tar.gz under plugin root | Administrator/product | Exact archive scope, retention and restore target. |
| External resources | Xray config, LucX-UI files/units, Plugin Manager state | External owner | Read-only diagnostics; never modify/delete during standalone lifecycle. |
| Transient files | staging dirs, temp files, lock files | Operation that creates them | Atomic publication, crash recovery and safe cleanup. |

### 4.7. Open questions before Stage 0 exit

1. What is the authoritative list of all systemd units actually generated, installed, enabled and managed? Why do the transaction inventory and service-state model have different cardinalities?
2. Which current units are product-owned, and which are specifically tied to panel autostart or Plugin Manager?
3. What is the complete runtime data tree, including cache, SRC generations, Smart Hosts, status token, logs, backups and transaction state? Which parts are durable user data?
4. What exactly does administrator backup promise to restore? Current helper excludes data/. Is there another backup path for user configuration/data?
5. Does first install, startup gate, update or recovery create/modify host resources before or after Plugin Manager starts the executable? Record each privileged action and caller identity.
6. What is the complete Telegram registration schema and ownership of bot user/group, management group, env file, state dir, socket and units? Which cleanup actions depend on resources created by this product?
7. Which Broker plugin lifecycle operations have direct standalone equivalents, and which should become product service operations without widening the allowlist?
8. Which release files are required at runtime but not in the ZIP? Which are built/generated rather than shipped? Verify package contents against runtime reads and script references.
9. Which runtime, preservation and emulator checks are currently excluded or skipped, and what is their restoration/acceptance point?
10. What is the first standalone OS baseline and init/service manager contract? x86_64 musl alone does not establish OS compatibility.
11. What is the migration policy for an existing plugin install, including data, active service state, Telegram registration, host helpers, snapshots and interrupted migration rollback?
12. Which older docs remain authoritative for behavior, and which describe superseded plugin-only assumptions? Record links and status.

## 5. Decision log

| ID | Decision | Status | Notes |
|---|---|---|---|
| D-01 | Preserve product capabilities; replace or optionalize distribution-specific adapters. | **Confirmed** | Governing principle for all stages. |
| D-02 | LucX-UI and Xray remain external; Xray routing is configured manually. | **Confirmed** | Product may provide read-only diagnostics; no automatic Xray/panel edits. |
| D-03 | Platform adapters beyond current Linux target are out of scope. | **Confirmed** | No Keenetic/Entware/OpenWrt work in this transition. |
| D-04 | Standalone directory layout and user/group model. | Pending | Resolve from complete resource inventory. |
| D-05 | systemd/init contract for first standalone release. | Pending | Inspect current unit behavior, then approve. |
| D-06 | Telegram/Broker release and activation policy. | Pending | Preserve functions; decide packaging/activation details. |
| D-07 | Standalone release manifest schema. | Pending | Preserve integrity and component inventory semantics. |
| D-08 | Migration and rollback policy from plugin installation. | Pending | Must be recoverable and prevent dual ownership. |

## 6. Implementation and verification log

Add one entry per meaningful implementation batch. Keep it factual and link commits, changed files, CI runs and results.

| Date (UTC) | Stage / item | Change | Commit | Verification | Result |
|---|---|---|---|---|---|
| 2027-01-01 | Stage 0 discovery / S0-01–S0-09 | Initial repository, runtime, transaction, service, package and admin inventory recorded; application source unchanged. | [6925c805](https://github.com/agentnht/doh-health-monitor/commit/6925c80529470fd6184a70b5e4449cb7246625fa) | [Documentation checks, run 190](https://github.com/agentnht/doh-health-monitor/actions/runs/53133457769) | Passed (Markdown diff/whitespace and UTF-8 checks).
| 2027-01-01 | Stage 0 discovery / S0-03–S0-09 | Expanded runtime path, transaction snapshot/rollback, admin dual-owner, Telegram cleanup and backup-scope findings. First docs check (run 193) failed only on an extra blank line at EOF; corrected in the following commit. | [dd46a6c7](https://github.com/agentnht/doh-health-monitor/commit/dd46a6c7ac042bfe2ce8da29665b63985aed2a5d), [b5918e6c](https://github.com/agentnht/doh-health-monitor/commit/b5918e6cccf99a943df30a243c949047a320defd) | [Documentation checks, run 193](https://github.com/agentnht/doh-health-monitor/actions/runs/53138427968) | Failed: `git diff --check` reported a new blank line at EOF. Corrected; follow-up run not yet observed. |

## 7. Stage completion record

### Stage 0

**Status:** in progress.

**Completed**
- Repository instructions and branch baseline checked.
- Recursive repository inventory collected.
- Initial component, runtime, transaction, packaging, admin, Telegram/Broker and resource classes documented.
- Confirmed product boundaries recorded.
- Initial discrepancies and unresolved contract questions listed.

**Remaining**
- Complete detailed path/environment/resource trace.
- Reconcile unit and service lifecycle.
- Trace Telegram registration and cleanup end-to-end.
- Establish exact backup/restore coverage.
- Match release contents to runtime/script dependencies and active CI checks.
- Approve standalone paths, ownership, privilege/init model, manifest and migration contract.

**Exit review:** do not mark Stage 0 complete until S0-01 through S0-15 are done or explicitly dispositioned with an approved decision. Do not begin Stage 1 source implementation against guessed paths or ownership rules.


### 4.8. Detailed runtime and transaction trace — second discovery batch

The following findings were verified directly against the current branch source during the next Stage 0 pass. They refine, rather than replace, the initial inventory above.

#### Rust Core data-root and startup contract

1. `main.rs::plugin_data_dir()` is the central CLI resolver and currently returns an error unless `LUCX_PLUGIN_DATA` is set. The daemon and temporary Web UI have separate direct reads of the same variable. This means removing the variable requires consolidating all three entry paths, not just changing one helper.
2. CLI operations depending on the data root include feature status/configuration, Smart Hosts enable/disable, and DNS explanation. The standalone contract must cover daemon, Web UI and every CLI invocation.
3. The data root is used for:
   - `config.json`;
   - `doh-servers.txt`, `tst-domen.txt`, `local-hosts.txt`;
   - `status-api.token`;
   - `doh-health-monitor.lock` and `doh-health-monitor.pid`;
   - `config.json.bak`, `config.json.lock`;
   - `installed-state.json`, `update-state.json`, `config.json.gen-1.bak`;
   - runtime subtrees used by cache, Smart Hosts/SRC and updater generations (module-level enumeration remains open).
4. `config_sources::initialize_files()` creates the data directory as mode 0700 and creates the four default configuration/source files only when absent. Existing files are not treated as disposable package content.
5. The HTTP configuration editor writes a protected `config.json.bak` before atomically replacing the config. Feature CLI and Web UI share this managed-config path. This is a separate backup from both the package archive and last-good snapshot.
6. `transaction::validate_data_directory()` currently requires a real root-owned directory. Standalone runtime-user design must preserve safe access while deciding whether the daemon remains root or receives a narrower ownership model; do not casually change this validation.
7. Process locking is inside the data root. A path migration must prevent two binaries using different data roots from both acquiring independent locks against the same product installation.

#### Transaction state, snapshots and recovery

1. Transaction state is persisted in the data root:
   - `installed-state.json` records installed build/release/config generation and satellites build identity;
   - `update-state.json` records previous/target identities, phase/status, active service state, optional config backup name and rollback-attempt state.
   Both are versioned on-disk compatibility contracts; the source explicitly warns that adding fields to the frozen v1 structs can break rollback by older binaries.
2. Last-good is not under the data root. It is fixed at `/var/lib/doh-health-monitor/last-good`. Host helpers are fixed at `/usr/local/libexec/doh-health-monitor`; systemd units at `/etc/systemd/system`; Telegram registration at `/var/lib/doh-health-monitor/telegram-bot-registration.json`.
3. A last-good snapshot contains:
   - a copy of the package tree under `plugin/`, with runtime data skipped;
   - host libexec contents under `host/libexec/`;
   - the seven explicitly listed managed unit files under `host/systemd/`;
   - a snapshot integrity manifest with path, type, mode, uid/gid, size and file SHA-256.
4. Snapshot publication is staged and validated before rotation. The current snapshot is preserved as a previous slot during publication; recovery logic handles interrupted directory swaps. Rollback validates the complete snapshot before stopping services or mutating package/host state.
5. Rollback restores package tree, host libexec tree and captured unit files, restores the prior config generation from the migration backup when required, rewrites installed state, restores previously active Bot/Broker/timers, and records rollback completion. Retryable failures leave durable rollback-pending state; terminal rollback failure requires manual recovery.
6. The startup gate validates the package manifest and satellites, ensures a baseline snapshot for a first accepted installation, records an update transaction, stops previously active satellites/timers, installs required satellite artifacts, migrates config, restores the previous active service state and then waits for main HTTP/satellite readiness before commit.
7. Commit persists installed identity before rotating last-good. A later startup reconciles the snapshot against installed identity if the process stopped between these writes. This ordering and crash recovery are product guarantees to preserve.
8. The transaction engine invokes `systemctl` directly and assumes systemd paths. It captures active state for four persistent services/timers (Bot, Broker, cleanup timer, backup timer), while the seven-unit snapshot also contains cleanup/backup oneshots and panel autostart. The latter is a snapshot of files, not proof that those services are active or product-owned.
9. External rollback recovery is deliberately designed to run from host libexec when the package executable is absent or replaced. Any standalone installer must preserve an independently executable recovery path and its safe target validation.

#### Admin script: standalone and panel modes coexist in source

A more detailed pass found that `plugin-management.sh` already contains both panel-specific and standalone-related branches; the initial menu classification alone understated this.

1. `detect_plugin_service()` checks both `lucx-plugin-doh-health-monitor` and the standalone `SYSTEMD_SERVICE_NAME`. It refuses to proceed if both are active, and also refuses to guess if both units are installed but inactive. This dual-owner guard is an existing invariant.
2. Panel API autostart is a distinct optional adapter: its generated unit depends on `x-ui.service`, injects `LUCX_PLUGIN_DATA`, and calls the Plugin Manager API. Its menu actions include start/stop/restart, API status, Host override and enabling/disabling this panel autostart unit.
3. The panel-autostart migration path removes legacy direct-systemd daemon/healthcheck units before installing the panel API unit. This is not a generic standalone uninstall path and must not be reused to remove standalone service definitions.
4. Daily package backup creates a separate systemd service/timer. The helper archives the package tree and excludes `data/`, `backup/` and `plugin.log`; this archive is not a full data backup.
5. Web UI launch explicitly runs `LUCX_PLUGIN_DATA="$PLUGIN_DATA_DIR" "$PLUGIN_BIN" web` under a coprocess and closes the pipe to stop it. The standalone CLI contract can keep the stdin supervisor behavior as a supported mode, but must not require LucX to provide the pipe.
6. Smart Hosts administration invokes the Rust CLI with `LUCX_PLUGIN_DATA` explicitly. This is a second concrete call path to convert alongside the daemon and Web UI.
7. Telegram activation creates/validates service accounts and groups, writes `telegram-bot.env` under the package root, stages Bot/Broker/management/cleanup binaries and four systemd units in host locations, and writes a root-only registration record. Activation is explicit and opt-in.
8. The cleanup watcher is not a simple immediate delete hook. It requires six consecutive five-minute checks with the plugin directory absent, resets the counter if the directory returns, disables Bot/Broker, checks for active processes, conditionally removes only accounts/groups it created, and removes cleanup units/registration only after successful cleanup. It is currently coupled to package-directory absence; standalone uninstall needs an explicit product-owned removal signal while retaining retry safety and ownership checks.

#### Backup scopes — do not conflate

| Mechanism | Current scope | Does not establish |
|---|---|---|
| Web UI / feature config backup | Previous `config.json` as `config.json.bak` | Full source lists, tokens, caches, Telegram credentials or package restore. |
| Config-generation migration backup | Pre-migration `config.json` as `config.json.gen-1.bak`, referenced from transaction state | General user-data backup or long-term retention. |
| Last-good transaction snapshot | Package tree (excluding runtime data), host libexec, seven managed unit files, integrity manifest | A copy of runtime data root; secrets/config files stored outside captured package/data boundaries need separate policy. |
| Admin package backup | Package tree excluding `data/`, `backup/`, `plugin.log`; one verified archive retained | User configuration/data restore. It is a package archive, not a complete product backup. |

A complete standalone backup/restore contract therefore remains an explicit Stage 0 decision. The implementation must not silently expand or shrink any existing archive promise.

### 4.9. Refined Stage 0 findings and remaining checks

| Item | Newly confirmed | Still open before completion |
|---|---|---|
| S0-03 runtime paths | Central and direct `LUCX_PLUGIN_DATA` call sites; CLI/Web UI/daemon paths; config/source files; token, lock/PID and transaction state; root-owned data-root validation | Enumerate every module subdirectory and all filesystem paths in runtime modules; inventory every environment variable across all executables/scripts and distinguish tests. |
| S0-04 transaction | State files, hardcoded host paths, snapshot contents/integrity, staging/rotation, config migration backup, rollback and independent recovery flow | Map all failure boundaries and cleanup effects to resource ownership; validate compatibility of state schema and exact satellite replacement/removal rules. |
| S0-05 admin | Standalone-vs-panel service detection, dual-active refusal, panel API autostart and legacy-unit removal, Web UI and Smart Hosts env call sites, Telegram activation flow | Trace initialization/restart and read-only diagnostics fully; verify all menu actions' side effects and standalone lifecycle command. |
| S0-06 systemd | Seven snapshot units vs four active-state entries; generated Bot/Broker/cleanup and backup units; separate panel-autostart and legacy units | Inspect exact standalone unit template, runtime identity, dependencies, install/enable/disable/upgrade/uninstall flows and test fixture coverage. |
| S0-07 Telegram/Broker | Registration ownership flags, root-only file, env/config placement, unit staging, cleanup retry logic and conditional account/group deletion | Full Broker command dispatch and exact IPC directory/socket permissions; all activation partial-failure/rollback cases; credentials/state backup and migration policy. |
| S0-08 backup | Four distinct backup/recovery mechanisms and their non-overlapping scopes documented | Find any additional restore path; define complete product backup policy for data, secrets, Telegram state and transaction metadata. |
| S0-09 release/CI | Three executables/four scripts and fixed satellite destinations verified; host recovery helper is installed during commit | Full archive-vs-runtime dependency closure, workflow jobs and intentionally skipped smoke/preservation checks. |

**Important correction to the initial inventory:** the admin script already contains a standalone service detection branch and explicitly rejects simultaneous active panel and standalone managers. This does not mean the complete standalone install/update/uninstall contract is finished; it means Stage 0 must preserve and complete an existing dual-owner safeguard rather than inventing one later.
