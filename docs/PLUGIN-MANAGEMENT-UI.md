# Plugin management UI

**Status:** Current management interface for DoH Health Monitor 2.5.0.

## Purpose and scope

The plugin has two operator interfaces:

1. An interactive SSH menu bundled in the plugin ZIP.
2. An on-demand browser UI reachable only through an SSH local port-forward.

The interfaces can edit supported non-listener configuration and source files and run read-only diagnostics. DNS listener initialization and port ownership belong exclusively to the SSH command `dhm`. The plugin does not write or remove Xray DNS rules; Xray DNS policy is configured manually.

## SSH management menu

The installed menu is:

```bash
bash /usr/local/x-ui/bin/plugins/doh-health-monitor/scripts/plugin-management.sh
```

On first launch from the installed package, it creates `/usr/local/bin/dhm` only when that path is unused. It never overwrites an existing file or a symlink that points elsewhere. The menu requires root and offers:

- **Check:** initialization-aware plugin preflight plus the packaged read-only Xray DNS structure checker. Xray findings are advisory and never gate plugin startup or initialization.
- **Initialize plugin:** select an automatically discovered or manually entered loopback port, validate UDP and TCP availability, atomically persist the DNS listener configuration, restart through LucX-UI Plugin Manager, verify both listeners, and print Xray configuration snippets. DHM never edits Xray config.
- **Web:** start the temporary Web UI process and print an SSH local-forward command.
- **LucX-UI API and autostart (menu option 5):** start/stop/restart the managed plugin and enable/disable its panel autostart helper.
- **Exit.**

Legacy Xray `integrate` and `remove` operations are intentionally disabled for this DNS design. The menu must not reintroduce these actions or download a mutable checker script and execute it as root. The checker shipped in the ZIP is used directly.

### SSH tunnel account and address

The generated tunnel command uses this account preference:

1. Explicit `SSH_TUNNEL_USER`, when set.
2. `SUDO_USER`, so an administrator who entered the root shell through `sudo -i` can forward the Web UI using their permitted non-root SSH account.
3. `USER`, then `root` as a last resort.

The account is validated before it is inserted into the printed command. The server address can be explicitly supplied with `SERVER_ADDRESS`; otherwise the menu uses the SSH connection metadata or asks the operator. The local browser port defaults to `19876`; the server-side port is dynamically assigned by Go and must not be substituted.

The readiness protocol is a single line, `WEB_UI_READY port=<number>`. The shell validates the line and port range before printing the command. The Go process listens on `127.0.0.1` only. Closing the menu's control pipe or sending a termination signal shuts down the temporary Web UI without stopping the DNS daemon.

## On-demand Web UI

The Web UI is compiled into the Go plugin binary and is not started with the DNS daemon. Selecting **Web** in the SSH menu starts a separate temporary process.

- The operating system allocates a free port by binding `127.0.0.1:0`.
- Go reports the actual bound port through stdout only after the listener is active.
- The SSH menu owns a control pipe; EOF or a termination signal triggers graceful HTTP shutdown.
- The DNS daemon and its listeners are not restarted when the Web UI stops.

The browser is opened at the forwarded local URL, normally `http://127.0.0.1:19876/`.

## Dashboard and pages

The dashboard shows:

- DNS UDP/TCP listener addresses and daemon counters.
- **ActiveDoHSelector separately from the health monitor's group `active_upstream`:** active server ID, hostname, available IP addresses, score/check count, generation, selection time and freshness deadline.
- Existing health monitor groups and their upstream health details.

A fresh installation starts with `initialized: false` and no DNS listener addresses. In this setup-only state the daemon keeps only its loopback HTTP health/status endpoint alive; DNS UDP/TCP listeners, DNS request workers and the ActiveDoH scheduler do not start. This preserves the panel's `/healthz` contract without exposing a placeholder DNS port. The panel API autostart helper skips the plugin until DHM initialization is complete.

DHM's port probe binds both UDP and TCP sockets to the same candidate port before saving. The probe sockets must be released before Plugin Manager restarts the daemon, so a small bind race remains; the post-restart check is authoritative. If both listeners do not appear, DHM restores the previous config backup and retries a restart into setup-only mode. The Web UI does not expose DNS listener fields; it displays their state and port as read-only information.

The management tabs are:

- **Configuration:** supported allowlisted fields from the current `config.json` schema, including timeouts, cache, health, bootstrap resolvers and Gemini settings. DNS listener initialization and port changes are intentionally excluded and must be performed through DHM. Active DoH candidates and health-check domains are edited through their source files.
- **DoH servers:** edit DoH-only candidates in `doh-servers.txt` using the `id;https-url` format. A system DNS candidate or fallback is not supported.
- **Domains:** edit DNS/HTTP health checks in `tst-domen.txt`.
- **Local hosts:** edit exact-name DNS overrides in `local-hosts.txt`, including DNS service labels with a leading underscore such as `_dmarc` and `_acme-challenge`. Wildcards remain unsupported. Rows can be enabled/disabled without losing their order or comments; IPv4 and IPv6 address families are validated separately.
- **Checks:** plugin preflight, file/config validation, configured DNS listener queries and read-only Xray DNS structure check.
- **Logs:** bounded and redacted application/admin log output.

The DNS check page tests the configured local UDP and TCP plugin listeners separately. It reports positive answers, `NOERROR/NODATA`, `NXDOMAIN`, `SERVFAIL`, `REFUSED`, timeout and transport failure distinctly. `NODATA` and `NXDOMAIN` are shown as DNS-response warnings; neither is mislabeled as a transport timeout. A local listener check is not a substitute for client → sing-box → AWG → Xray end-to-end verification.

The plugin has only one DNS data path: ActiveDoH. The active endpoint is selected automatically from `doh-servers.txt` using checks from `tst-domen.txt`. Bootstrap resolver addresses are used only to resolve DoH endpoint hostnames; they are not user DNS upstreams.

## Logs

The daemon can redirect stdout/stderr to the package-level `plugin.log`, while Web UI read-only check diagnostics are written to `$LUCX_PLUGIN_DATA/webui-admin-check.log`. The Logs page reads both local files when present, gives the runtime `plugin.log` its own labelled section, and includes the administrative check log as a separate source. The systemd journal is used as a fallback when local application log files are unavailable. Log output is bounded, symlink-safe and passed through credential redaction.

## Web API and security

The temporary HTTP server listens only on loopback. The one-time bootstrap ticket is exchanged for a freshly rotated random session token, issued as an HttpOnly, SameSite=Strict cookie with an 8-hour Max-Age/Expires. Server-side authorization checks the current token and expiry; the `POST /api/v1/logout` endpoint revokes the token and expires the cookie. After expiry or logout, the operator starts a fresh Web UI session through SSH menu. Management API requests require the current session cookie. The handler validates the Host and Origin, applies `no-store`, `nosniff`, frame and referrer protections, and serves only embedded UI assets.

Current API surface:

- `GET /api/v1/status` — sanitized daemon status, including the ActiveDoH selection.
- `GET/POST /api/v1/config` and `POST /api/v1/config/defaults` — allowlisted config editing, for the current configuration schema.
- `GET/POST /api/v1/sources` — DoH, health-check and local-host source lists. The `hosts` update kind is restricted to the fixed `local-hosts.txt` path.
- `POST /api/v1/logout` — revoke the current Web UI session and expire its cookie.
- `POST /api/v1/gemini-key` — store the secret in a private file; never return it.
- `GET /api/v1/logs` — bounded/redacted application and administration logs.
- `POST /api/v1/tests/run` — run read-only checks.

The legacy `POST /api/v1/integration` endpoint accepts only the read-only `check` action. Attempts to request `integrate` or `remove` return HTTP 410 Gone. The obsolete `/api/v1/integration/logs` route is not exposed.

The UI does not provide arbitrary file paths, arbitrary shell commands, DNS listener changes, or Xray mutation operations. File names are allowlisted, request bodies and row counts are bounded, and configuration/source files are validated before an atomic write. Config writes create or replace `config.json.bak` with mode 0600 before atomically replacing `config.json`. Local hosts writes create or replace `local-hosts.txt.bak` with mode 0600 before atomically replacing `local-hosts.txt`. A stable `config.json.lock` file (mode 0600, advisory `flock`) serializes daemon and Web UI writes across separate processes, including managed source-file updates; the daemon uses the same lock for startup and hot-reload source-read/merge/write transactions. Source-file changes are applied by the daemon's existing hot-reload loop (within `reload_interval_seconds`, 5 seconds by default); listener and concurrency changes continue to require a plugin restart. The UI reports the saved configuration and whether a restart is required; the dashboard's DNS mode shows what the running daemon has loaded.

## Regression coverage

CI covers JavaScript syntax, shell syntax and SSH menu helper tests. Go tests cover:

- Web UI loopback/Host/Origin/session protections and graceful process shutdown.
- Sanitized status projection, including ActiveDoH fields without endpoint URL secrets.
- Configuration/source/runtime-snapshot validation, strict current-schema validation, backup/atomic-write behavior and secret-file handling.
- Clean creation of default source files without importing legacy `config.json`, exact hostname/IP-family validation, comment and disabled-row preservation, Web UI save/backup, and source checksum/runtime reload coverage.
- Absence of the removed DNS mode confirmation command, menu dispatch and strict source/config validation.
- Plugin/admin log source selection, bounded tail reads and secret redaction.
- DNS status classification for NODATA/NXDOMAIN/server failures versus transport errors.
- Separate UDP/TCP listener diagnostics, uninitialized setup-mode behavior, DHM-owned listener configuration, and advisory-only read-only Xray checker integration.


## Daemon status API boundary

The daemon's unauthenticated `GET /healthz` endpoint returns only `ok` for LucX-UI health checks. Detailed `GET /status` requires a bearer token stored in the private `$LUCX_PLUGIN_DATA/status-api.token` file (mode `0600`; data directory mode `0700`). The Web UI backend reads this token locally and does not expose it to the browser. The management menu's read-only checker uses the protected status endpoint; the plugin preflight uses only `/healthz`.
