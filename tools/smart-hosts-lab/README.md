# Smart Hosts virtual contract lab

This lab is aimed at the observed VPS behavior:

- Builder publishes a complete domain catalog even when it has zero warmed DoH resolvers.
- Domains without verified candidates are represented by `0.0.0.0`.
- The Builder does not pre-fill the Runtime base cache.
- A client A query can still receive the currently selected SmartDNS/ActiveDoH endpoint IPv4 through the SmartDNS fallback path.
- The SmartDNS fallback identity is separate metadata; it is not a verified Builder candidate and must not appear in the panel's base-cache list.
- A fallback is valid only while its full identity (server ID, ActiveDoH config generation, selection generation, and IPv4) matches the current endpoint.

## Run on the test VPS

From the repository root, using Linux and Go 1.27.4:

```bash
python3 tools/smart-hosts-lab/smart_hosts_lab.py
python3 tools/smart-hosts-lab/smart_hosts_lab.py --go --repo .
```

The first command runs the standalone Python contract model. The second runs that model and then executes the selected Go tests against the actual Builder, Runtime manager, typed runtime cache, and DNS handler.

The Go mode runs focused tests for sentinel-only catalogs, no-warmed-resolver publication, base/fallback cache separation, stale identity invalidation, restart persistence, fallback write failure, and the full Builder-to-client bridge.

## What is simulated, and what is real

The Python state model covers the expected transitions: sentinel-only Source + active endpoint, a repeated query, endpoint identity rotation, SmartDNS disablement, missing active endpoint, and an ActiveDoH generation mismatch.

The Go bridge test uses deterministic test inputs for source HTTP responses and ActiveDoH health selection. Those are test doubles. The Builder's real `runCycle`, Smart Hosts manager, cache serializer/parser, `Runtime.handleDNS`, and DNS response code execute as production Go code. The test uses a temporary data directory; it does not read or modify the installed panel, plugin files, or DNS service on the VPS.

## Important cache distinction

A passing bridge report is expected to show:

| Counter | Expected |
|---|---:|
| Builder Source domains | 2 |
| Builder IPv4 candidates | 0 |
| Panel/base cache rows | 0 |
| typed `base_verified` entries | 0 |
| typed `smartdns_fallback` identity entries | 1 |

So the panel's confirmed base cache is empty, while the typed runtime JSON may hold a separate SmartDNS fallback identity. This is metadata for revalidating the current selected endpoint, not a warmed Builder IP candidate.

The lab is a deterministic implementation test, not a live DNS/network test against the VPS or the installed panel.
