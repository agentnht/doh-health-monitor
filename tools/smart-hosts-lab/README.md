# Smart Hosts virtual contract lab

This lab is calibrated to the VPS snapshot supplied on 2026-12-06:

- The shown Builder Source excerpt contains 10 sample rows, all with the sentinel `0.0.0.0`.
- Builder has no warmed resolvers and publishes no verified IPv4 candidates.
- The panel's confirmed base cache is empty.
- The typed runtime cache has `base_verified: 0` and `smartdns_fallback: 34`.
- All 34 fallback entries point to server `lunemi`, active endpoint IPv4 `13.141.51.115`, ActiveDoH generation `4389352425104056611`, selection generation `1`.

The lab checks both SmartDNS fallback paths:

1. A QNAME that exists in Builder Source, but has only a sentinel and no candidate.
2. 34 distinct client QNAMEs copied from the typed fallback snapshot. These are deliberately outside the 10-row Source excerpt, verifying that fallback also works without Source membership.

## Run on the test VPS

From the repository root, using Linux and Go 1.27.4:

```bash
python3 tools/smart-hosts-lab/smart_hosts_lab.py
python3 tools/smart-hosts-lab/smart_hosts_lab.py --go --repo .
```

The first command runs the standalone Python state model (10 scenarios). The second runs that model and then executes 13 focused tests against the actual Builder, Runtime manager, typed runtime cache, and DNS handler.

The focused Go run includes sentinel-only catalog behavior, Builder publication without warmed resolvers, base/fallback cache separation, stale identity invalidation, restart persistence, fallback write failure, fallback for a sentinel-listed QNAME, and the 34-query bridge.

## What is simulated, and what is real

The Python model covers: sentinel-only Source + active endpoint, fallback for a Source-listed sentinel, 34 distinct client QNAMEs, QNAMEs outside Builder Source, repeated queries, endpoint identity rotation, SmartDNS disablement, missing active endpoint, and an ActiveDoH generation mismatch.

The Go bridge uses deterministic test inputs for source HTTP responses and ActiveDoH health selection. Those are test doubles. The Builder's real `runCycle`, Smart Hosts manager, cache serializer/parser, `Runtime.handleDNS`, and DNS response code execute as production Go code. The test uses a temporary data directory; it does not read or modify the installed panel, plugin files, or DNS service on the VPS.

## Expected Go bridge counters

| Counter | Expected |
|---|---:|
| Builder Source sample domains | 10 |
| Builder IPv4 candidates | 0 |
| Client A queries | 34 |
| Client QNAMEs outside Source | 34 |
| Answers from active endpoint | 34 |
| Panel/base cache rows | 0 |
| typed `base_verified` entries | 0 |
| typed `smartdns_fallback` entries | 34 |

The panel/base cache is empty, while the typed runtime JSON stores per-QNAME fallback identity records. Those are not verified Builder candidates and are intentionally excluded from `base_verified`.

The Go tests are deterministic implementation simulations calibrated to the supplied VPS snapshot. They are not live DNS/network tests against the VPS or the installed panel.
