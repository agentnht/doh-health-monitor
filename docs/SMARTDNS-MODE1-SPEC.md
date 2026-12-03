# SmartDNS mode 1: active server IP response contract

## Purpose

Mode 1 is a transparent DNS endpoint for domains that the panel's existing Xray DNS rules send to the plugin. The plugin does not inspect or reproduce those panel rules; the panel remains responsible for deciding which client QNAMEs reach the plugin.

The plugin's answer is the **single IP address of the currently selected active server**. The requested QNAME is not used to select, look up, or persist an IP.

## Selection

1. Read the enabled DoH candidates from the editable mode-1 server list. Only explicit HTTPS DoH endpoints in the current `id;url` format are eligible; system DNS is never a candidate or fallback.
2. Read all enabled health-check domains from the editable `tst-domen.txt`. The shipped entries are initial defaults only, not a compiled-in allowlist; the selector uses the current file contents without a built-in domain filter.
3. For each candidate server, resolve the configured check domains through that candidate. Probe the returned public IPs using HTTPS/TLS with the checked domain as SNI/HTTP Host and normal certificate validation. Probes use the VPS ordinary/default network route, not Xray, VLESS, or Reality.
4. A candidate fails if any `required=1` domain check fails. For the global SmartDNS address, the same exact IP must pass every required domain; `required=0` checks contribute to the optional score and mean latency breaks ties. The selector then applies its health and anti-flap policy. When no address passes every required domain from the DNS answers alone, the plugin cross-verifies the addresses returned for the required domains against the other required domains (bounded); a server without any common address is treated as failing a required check. SmartDNS requires at least one required check; without one no address would be verified for the domains it serves, so such a configuration is rejected. An address that still passes every required check stays active for the same selection; another address replaces it only after winning decisively (more optional-check votes, or a mean latency at least 25% and 25 ms lower) in two consecutive cycles, or at once when the active address stops passing a required check. A single probe cycle without a usable address keeps serving the previous address for the same selection for at most 30 minutes; the selector's confirmation, hold and cooldown rules decide when the selection is withdrawn. A clean install is required when upgrading from a pre-ActiveDoH configuration; legacy config fields and source-file formats are not migrated.
5. Persist/expose only the active server selection and its address(es). Do not persist a `QNAME -> IP` mapping and do not write `/etc/hosts`.

## DNS request handling

For every DNS query that the panel routes to the plugin in mode 1:

- Do not use the requested QNAME to choose a destination address.
- Do not forward the original query to the selected DoH endpoint to obtain the client's answer.
- Return the address of the current active server as the DNS A/AAAA answer, according to the selected server address family.
- The same active server address is returned for different QNAMEs routed to the plugin. For example, if the active server address is `1.1.1.1`, queries for `google.com A`, `chatgpt.com A`, and `claude.ai A` all receive `1.1.1.1`.
- When the selector changes the active server, subsequent client queries return the new active address. Cache entries must not cause an old active address to survive a selection-generation change.
- If there is no currently valid active selection, fail safely (SERVFAIL); do not silently fall back to a QNAME-specific upstream answer.

The plugin is only responsible for returning the active address. It does not assign that address to a domain, modify panel rules, alter Xray configuration, update Geosite, change routing/firewall policy, or modify the system hosts file.

## Relationship to Ex3-ui

Ex3-ui performs the discovery and health-check work, then writes a selected address into `/etc/hosts`; the operating system's resolver subsequently uses that hosts entry.

The plugin performs the same active-server discovery/health-selection role but exposes the selected address directly in its DNS response. It therefore does not need `/etc/hosts` or a per-domain hosts database.

## Dynamic configuration

- Server candidates and check domains are editable lists with bundled initial entries.
- No fixed compiled-in server/domain allowlist may constrain the configured lists.
- Adding, disabling, editing, or removing entries changes the next selection cycle without requiring a source-code change.
- DNS mode 2 and the independent `resolver_upstreams` path are removed; all requests delivered to the plugin use ActiveDoH mode 1.

## Compatibility invariants

- SmartDNS behavior is opt-in unless explicitly enabled by configuration.
- With SmartDNS disabled, ordinary DNS answer behavior remains QNAME-specific forwarding through the selected upstream; its candidate and health-check inputs are the current editable lists.
- Xray configuration, Geosite rules, routing, firewall, and system `/etc/hosts` remain untouched.
