#!/usr/bin/env python3
"""Smart Hosts virtual contract lab with an optional real-Go integration run.

The Python model checks the expected state transitions.  With --go, this
runner also executes the focused Go tests against the repository and validates
the JSON report emitted by TestSmartHostsPythonBridgeObservedVPSPath.

No live DNS, GitHub, panel service, or production data directory is used by
the Go bridge test: network inputs and DoH health selection are deterministic
test doubles, while Builder, Runtime, fallback cache, and DNS handler are real.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from typing import Optional
import unittest


SENTINEL = "0.0.0.0"
BRIDGE_MARKER = "SMART_HOSTS_PYTHON_BRIDGE_JSON="

OBSERVED_DOMAINS = (
    "aistudio.google.com",
    "android-context-data.googleapis.com",
    "android.googleapis.com",
    "clientservices.googleapis.com",
    "clienttracing-pa.googleapis.com",
    "crashlyticsreports-pa.googleapis.com",
    "csp.withgoogle.com",
    "deviceintegritytokens-pa.googleapis.com",
    "drivefrontend-pa.googleapis.com",
    "firebaseinstallations.googleapis.com",
    "firebaselogging-pa.googleapis.com",
    "firebaselogging.googleapis.com",
    "firebaseremoteconfig.googleapis.com",
    "firebaseremoteconfigrealtime.googleapis.com",
    "fonts.googleapis.com",
    "gemini.google.com",
    "geomobileservices-pa.googleapis.com",
    "mobileconfiguration-pa.googleapis.com",
    "notifications-pa.googleapis.com",
    "phonedeviceverification-pa.googleapis.com",
    "play-fe.googleapis.com",
    "play-lh.googleusercontent.com",
    "play.googleapis.com",
    "playstoregatewayadapter-pa.googleapis.com",
    "prod-lt-playstoregatewayadapter-pa.googleapis.com",
    "pubsub.googleapis.com",
    "safebrowsing.googleapis.com",
    "storage.googleapis.com",
    "update.googleapis.com",
    "voilatile-pa.googleapis.com",
    "www.googleapis.com",
    "xgapromomanager-pa.googleapis.com",
    "youtubei.googleapis.com",
    "yt3.googleusercontent.com",
)

OBSERVED_SOURCE_DOMAINS = (
    "1l-hit.mail.ru",
    "1l-hit.vkplay.ru",
    "2407.pl",
    "2mdn-cn.net",
    "2mdn.net",
    "37signals.com",
    "3parug.com",
    "4pda.to",
    "6pm.com",
    "8chan.moe",
)

GO_TESTS = (
    "TestSmartHostsBuilderSourceRetainsDomainsWithoutWarmCandidates",
    "TestSmartHostsBuilderWaitsForWarmedResolversBeforeInitialPublication",
    "TestSmartHostsBuilderDefersIfDoHPoolBecomesUnreadyDuringImport",
    "TestSmartHostsBuilderDiscardsPrewarmIfDoHPoolBecomesUnreadyBeforePublication",
    "TestTypedSmartHostsRuntimeCacheSeparatesBaseAndFallback",
    "TestSmartHostsFallbackCacheUsesFullIdentityAndInvalidatesStaleEntries",
    "TestSmartHostsBaseVerificationReplacesPerDomainFallback",
    "TestSmartHostsClientAMissFailsClosedInsteadOfForwardingQNAME",
    "TestSmartHostsClientAMissUsesAndPersistsCurrentSmartDNSFallback",
    "TestSmartHostsFallbackRejectsEveryChangedIdentityField",
    "TestSmartHostsFallbackSurvivesRestartButMustMatchTheNewRuntimeIdentity",
    "TestSmartHostsFallbackCacheWriteFailureAllowsOnlyCurrentMemoryFallback",
    "TestSmartHostsValidFallbackHitDoesNotWaitForDueBaseProbe",
    "TestSmartHostsSentinelCatalogDomainUsesActiveSmartDNSFallback",
    "TestSmartHostsPythonBridgeObservedVPSPath",
)


@dataclass(frozen=True)
class EndpointIdentity:
    server_id: str
    active_doh_generation: int
    selection_generation: int
    ipv4: str


@dataclass
class VirtualRuntime:
    """Small contract model; production behavior is verified by the Go run."""

    source_candidates: dict[str, tuple[str, ...]]
    active_identity: Optional[EndpointIdentity]
    smartdns_enabled: bool = True
    base_verified: dict[str, tuple[str, ...]] = field(default_factory=dict)
    smartdns_fallback: dict[str, EndpointIdentity] = field(default_factory=dict)

    def query_a(self, hostname: str) -> tuple[Optional[str], str]:
        host = hostname.lower().rstrip(".")
        # A QNAME does not need to be present in Builder Source to use the
        # current SmartDNS fallback. Source membership only determines whether
        # a base candidate can be checked and cached.
        verified = self.base_verified.get(host, ())
        if verified:
            return verified[0], "base_verified"

        identity = self.active_identity if self.smartdns_enabled else None
        previous = self.smartdns_fallback.get(host)
        if previous is not None and previous != identity:
            self.smartdns_fallback.pop(host, None)

        if identity is None:
            return None, "servfail"

        # Fallback identity metadata is kept in its own section.  It must never
        # be inserted into base_verified or the Builder's candidate list.
        self.smartdns_fallback[host] = identity
        return identity.ipv4, "smartdns_fallback"


def parse_hosts_catalog(raw: str) -> dict[str, tuple[str, ...]]:
    """Parse only the tiny hosts-format subset used by virtual catalog cases."""
    candidates: dict[str, list[str]] = {}
    for number, line in enumerate(raw.splitlines(), start=1):
        content = line.split("#", 1)[0].strip()
        if not content:
            continue
        fields = content.split()
        if len(fields) < 2:
            raise ValueError(f"line {number}: expected '<ip> <hostname>'")
        address = fields[0]
        for hostname in fields[1:]:
            host = hostname.lower().rstrip(".")
            values = candidates.setdefault(host, [])
            if address != SENTINEL and address not in values:
                values.append(address)
    return {host: tuple(values) for host, values in candidates.items()}


class SmartHostsVirtualContractTests(unittest.TestCase):
    def test_go_json_parser_reassembles_split_output_frames(self) -> None:
        test_name = "TestSmartHostsPythonBridgeObservedVPSPath"
        events = (
            {
                "Action": "output",
                "Test": test_name,
                "Output": "test.go:1: " + BRIDGE_MARKER + '{"answer":"active","ready":',
            },
            {
                "Action": "output",
                "Test": test_name,
                "Output": 'true}\n',
            },
            {"Action": "pass", "Test": test_name},
        )
        stream = "\n".join(json.dumps(event) for event in events)

        passed, report = parse_go_json_stream(stream)

        self.assertIn(test_name, passed)
        self.assertEqual(report, {"answer": "active", "ready": True})

    def setUp(self) -> None:
        self.identity = EndpointIdentity(
            server_id="lunemi",
            active_doh_generation=4389352425104056611,
            selection_generation=1,
            ipv4="13.141.51.115",
        )
        self.catalog = parse_hosts_catalog(
            "\n".join(f"{SENTINEL} {domain}" for domain in OBSERVED_SOURCE_DOMAINS)
        )
        self.runtime = VirtualRuntime(
            source_candidates=self.catalog,
            active_identity=self.identity,
        )

    def test_sentinel_keeps_catalog_domain_without_candidate(self) -> None:
        self.assertEqual(set(self.catalog), set(OBSERVED_SOURCE_DOMAINS))
        self.assertEqual(len(self.catalog), 10)
        self.assertTrue(all(not candidates for candidates in self.catalog.values()))

    def test_sentinel_listed_qname_uses_fallback_without_base_cache(self) -> None:
        domain = OBSERVED_SOURCE_DOMAINS[0]
        self.assertEqual(self.runtime.source_candidates[domain], ())
        address, source = self.runtime.query_a(domain)
        self.assertEqual(address, self.identity.ipv4)
        self.assertEqual(source, "smartdns_fallback")
        self.assertEqual(self.runtime.base_verified, {})
        self.assertIn(domain, self.runtime.smartdns_fallback)

    def test_client_gets_active_endpoint_ip_with_empty_base_cache(self) -> None:
        domain = OBSERVED_DOMAINS[0]
        address, source = self.runtime.query_a(domain)
        self.assertEqual(address, self.identity.ipv4)
        self.assertEqual(source, "smartdns_fallback")
        self.assertEqual(self.runtime.base_verified, {})
        self.assertNotIn(domain, self.runtime.source_candidates)
        self.assertNotEqual(address, SENTINEL)

    def test_observed_vps_snapshot_creates_34_fallbacks_not_base_cache(self) -> None:
        answers = []
        for domain in OBSERVED_DOMAINS:
            address, source = self.runtime.query_a(domain)
            self.assertEqual(source, "smartdns_fallback")
            self.assertEqual(address, self.identity.ipv4)
            answers.append(address)

        self.assertEqual(len(answers), 34)
        self.assertEqual(len(self.runtime.smartdns_fallback), 34)
        self.assertEqual(self.runtime.base_verified, {})
        self.assertEqual(
            {entry.ipv4 for entry in self.runtime.smartdns_fallback.values()},
            {self.identity.ipv4},
        )
        self.assertEqual(
            {entry.server_id for entry in self.runtime.smartdns_fallback.values()},
            {"lunemi"},
        )

    def test_qname_outside_builder_source_still_uses_smartdns_fallback(self) -> None:
        domain = "not-in-builder-source.example"
        self.assertNotIn(domain, self.runtime.source_candidates)
        address, source = self.runtime.query_a(domain)
        self.assertEqual(address, self.identity.ipv4)
        self.assertEqual(source, "smartdns_fallback")
        self.assertIn(domain, self.runtime.smartdns_fallback)
        self.assertEqual(self.runtime.base_verified, {})

    def test_repeated_query_reuses_only_matching_fallback_identity(self) -> None:
        first = self.runtime.query_a(OBSERVED_DOMAINS[0])
        second = self.runtime.query_a(OBSERVED_DOMAINS[0])
        self.assertEqual(first, second)
        self.assertEqual(len(self.runtime.smartdns_fallback), 1)
        self.assertEqual(self.runtime.base_verified, {})

    def test_active_endpoint_ipv4_rotation_replaces_old_fallback(self) -> None:
        first, _ = self.runtime.query_a(OBSERVED_DOMAINS[0])
        rotated = EndpointIdentity(
            server_id="lunemi",
            active_doh_generation=4389352425104056611,
            selection_generation=2,
            ipv4="13.141.51.116",
        )
        self.runtime.active_identity = rotated
        second, source = self.runtime.query_a(OBSERVED_DOMAINS[0])
        self.assertEqual(first, self.identity.ipv4)
        self.assertEqual(second, rotated.ipv4)
        self.assertEqual(source, "smartdns_fallback")
        self.assertEqual(self.runtime.smartdns_fallback[OBSERVED_DOMAINS[0]], rotated)
        self.assertEqual(self.runtime.base_verified, {})

    def test_smartdns_disabled_invalidates_fallback_and_fails_closed(self) -> None:
        self.runtime.query_a(OBSERVED_DOMAINS[0])
        self.runtime.smartdns_enabled = False
        address, source = self.runtime.query_a(OBSERVED_DOMAINS[0])
        self.assertIsNone(address)
        self.assertEqual(source, "servfail")
        self.assertNotIn(OBSERVED_DOMAINS[0], self.runtime.smartdns_fallback)
        self.assertEqual(self.runtime.base_verified, {})

    def test_missing_active_endpoint_fails_closed(self) -> None:
        self.runtime.query_a(OBSERVED_DOMAINS[0])
        self.runtime.active_identity = None
        address, source = self.runtime.query_a(OBSERVED_DOMAINS[0])
        self.assertIsNone(address)
        self.assertEqual(source, "servfail")
        self.assertNotIn(OBSERVED_DOMAINS[0], self.runtime.smartdns_fallback)

    def test_active_doh_generation_mismatch_is_not_reused(self) -> None:
        self.runtime.query_a(OBSERVED_DOMAINS[0])
        # A selector/config mismatch is represented by the absence of a
        # publishable identity from smartDNSFallbackIdentity().
        self.runtime.active_identity = None
        address, source = self.runtime.query_a(OBSERVED_DOMAINS[0])
        self.assertIsNone(address)
        self.assertEqual(source, "servfail")
        self.assertEqual(self.runtime.base_verified, {})


def run_python_model() -> bool:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(
        SmartHostsVirtualContractTests
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return result.wasSuccessful()


def parse_go_json_stream(stream: str) -> tuple[set[str], dict | None]:
    passed: set[str] = set()
    output_chunks: list[str] = []

    for raw_line in stream.splitlines():
        try:
            event = json.loads(raw_line)
        except json.JSONDecodeError:
            continue

        test_name = event.get("Test")
        action = event.get("Action")
        if test_name and action == "pass":
            passed.add(test_name)

        # go test -json may split one logical test-output line across multiple
        # Output events. Reassemble the stream before extracting the bridge
        # payload; parsing each Output event independently truncates long JSON.
        output = event.get("Output", "")
        if output:
            output_chunks.append(output)

    combined_output = "".join(output_chunks)
    marker_index = combined_output.find(BRIDGE_MARKER)
    if marker_index < 0:
        return passed, None

    report_text = combined_output[marker_index + len(BRIDGE_MARKER):].lstrip()
    object_start = report_text.find("{")
    if object_start < 0:
        raise RuntimeError("Go bridge marker found, but JSON payload is missing")

    try:
        bridge_report, _ = json.JSONDecoder().raw_decode(report_text, object_start)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Go bridge marker found, but JSON is malformed") from exc

    return passed, bridge_report

def validate_go_bridge_report(report: dict) -> None:
    expected = {
        "builder_waited_for_doh_readiness": True,
        "source_fetches_before_readiness": 0,
        "builder_prewarms_after_readiness": True,
        "source_ipv4_candidates": 0,
        "source_contains_sentinel_only": True,
        "runtime_base_cache_domains": 0,
        "runtime_base_cache_ipv4": 0,
        "panel_cache_entries": 0,
        "typed_base_verified_entries": 0,
        "typed_fallback_entries": 34,
        "client_queries_not_in_source": 34,
        "answer_source": "smartdns_fallback",
    }
    for key, wanted in expected.items():
        actual = report.get(key)
        if actual != wanted:
            raise RuntimeError(
                f"bridge contract mismatch for {key}: got {actual!r}, want {wanted!r}"
            )

    if report.get("source_domains") != sorted(OBSERVED_SOURCE_DOMAINS):
        raise RuntimeError(
            f"unexpected Builder Source catalog: {report.get('source_domains')!r}"
        )
    if report.get("requested_domains") != list(OBSERVED_DOMAINS):
        raise RuntimeError(
            f"unexpected queried domains: {report.get('requested_domains')!r}"
        )
    if report.get("requested_dns_queries") != 34:
        raise RuntimeError("Go bridge did not process all 34 observed A queries")
    if report.get("client_queries_not_in_source") != 34:
        raise RuntimeError("the 34 client QNAMEs were not all outside Builder Source")
    if report.get("client_answers_from_active_endpoint") != 34:
        raise RuntimeError("not all 34 DNS answers came from the active endpoint")

    active_ip = report.get("active_smartdns_ipv4")
    client_ip = report.get("client_ipv4")
    if active_ip != "13.141.51.115" or client_ip != active_ip:
        raise RuntimeError(
            f"client answer {client_ip!r} does not match observed active endpoint {active_ip!r}"
        )
    if report.get("active_server_id") != "lunemi":
        raise RuntimeError(
            f"unexpected active server identity: {report.get('active_server_id')!r}"
        )
    if report.get("active_doh_generation") != 4389352425104056611:
        raise RuntimeError("active DoH generation does not match the observed VPS snapshot")
    if report.get("selection_generation") != 1:
        raise RuntimeError("selection generation does not match the observed VPS snapshot")


def run_go_integration(repo: Path, go_bin: str, timeout: int) -> bool:
    go_path = shutil.which(go_bin)
    if go_path is None:
        print(f"ERROR: Go executable not found: {go_bin}", file=sys.stderr)
        return False

    try:
        env_result = subprocess.run(
            [go_path, "env", "GOOS", "GOARCH"],
            cwd=repo,
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
    except (subprocess.SubprocessError, OSError) as exc:
        print(f"ERROR: cannot query Go environment: {exc}", file=sys.stderr)
        return False

    goos, _, goarch = env_result.stdout.partition("\n")
    if goos.strip() != "linux":
        print(
            f"ERROR: this repository's Go tests require Linux; current target is "
            f"{goos.strip()}/{goarch.strip()}",
            file=sys.stderr,
        )
        return False

    expression = "^(" + "|".join(GO_TESTS) + ")$"
    command = [
        go_path,
        "test",
        "-json",
        "-count=1",
        "-v",
        "-run",
        expression,
        ".",
    ]
    print("\nRunning focused Go simulation tests:")
    print("  " + " ".join(command))
    try:
        completed = subprocess.run(
            command,
            cwd=repo,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        print(f"ERROR: Go simulation timed out after {timeout}s", file=sys.stderr)
        return False
    except OSError as exc:
        print(f"ERROR: unable to run Go tests: {exc}", file=sys.stderr)
        return False

    if completed.returncode != 0:
        print(completed.stdout, file=sys.stderr)
        if completed.stderr:
            print(completed.stderr, file=sys.stderr)
        print(
            f"ERROR: focused Go test command exited {completed.returncode}",
            file=sys.stderr,
        )
        return False

    try:
        passed, report = parse_go_json_stream(completed.stdout)
    except (ValueError, RuntimeError) as exc:
        print(f"ERROR: could not read Go bridge report: {exc}", file=sys.stderr)
        print(completed.stdout, file=sys.stderr)
        return False

    missing = sorted(set(GO_TESTS) - passed)
    if missing:
        print(
            "ERROR: expected Go tests did not report PASS: " + ", ".join(missing),
            file=sys.stderr,
        )
        print(completed.stdout, file=sys.stderr)
        return False
    if report is None:
        print(
            "ERROR: Go bridge test did not emit its JSON contract report",
            file=sys.stderr,
        )
        print(completed.stdout, file=sys.stderr)
        return False

    try:
        validate_go_bridge_report(report)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        print(json.dumps(report, indent=2, sort_keys=True))
        return False

    print(f"\nGo integration: {len(GO_TESTS)}/{len(GO_TESTS)} focused tests PASS")
    print("Cold-start readiness and observed VPS-path contract, exercised through the real Go Builder/Runtime:")
    print(f"  Builder waits pre-ready:  {report['builder_waited_for_doh_readiness']}")
    print(f"  pre-ready source fetches: {report['source_fetches_before_readiness']}")
    print(f"  ready prewarm attempts:   {int(report['builder_prewarms_after_readiness'])}")
    print(f"  Source sample domains:   {len(report['source_domains'])}")
    print(f"  Builder IPv4 candidates:{report['source_ipv4_candidates']:>7}")
    print(f"  client A queries:        {report['requested_dns_queries']}")
    print(f"  QNAMEs outside Source:   {report['client_queries_not_in_source']}")
    print(f"  answers from active IP:  {report['client_answers_from_active_endpoint']}")
    print(f"  panel/base cache rows:   {report['panel_cache_entries']:>7}")
    print(f"  typed base_verified:    {report['typed_base_verified_entries']:>7}")
    print(f"  typed fallback records: {report['typed_fallback_entries']:>7}")
    print(f"  active identity:         {report['active_server_id']} / {report['active_smartdns_ipv4']}")
    print(f"  ActiveDoH generation:    {report['active_doh_generation']}")
    print(f"  selection generation:   {report['selection_generation']}")
    print(f"  answer path:             {report['answer_source']}")
    print(
        "\nNOTE: the panel/base cache is empty. The typed runtime JSON contains "
        "34 per-QNAME SmartDNS fallback identity records. They are not verified "
        "Builder candidates and are intentionally excluded from base_verified."
    )
    return True


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Virtual Smart Hosts contract lab; --go also runs real Go tests."
    )
    parser.add_argument(
        "--go",
        action="store_true",
        help="run focused tests against the actual Go implementation",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=Path("."),
        help="repository root (default: current directory)",
    )
    parser.add_argument(
        "--go-bin",
        default="go",
        help="Go executable name or path (default: go)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Go test timeout in seconds (default: 600)",
    )
    args = parser.parse_args()

    print("Smart Hosts virtual contract model")
    if not run_python_model():
        return 1

    if not args.go:
        print("\nPython model PASS. Add --go to exercise the real Go implementation.")
        return 0

    repo = args.repo.resolve()
    if not (repo / "go.mod").is_file():
        print(f"ERROR: {repo} is not a Go repository root (go.mod missing)", file=sys.stderr)
        return 2
    if platform.system().lower() != "linux":
        print(
            "ERROR: run the Go integration mode on Linux (for example, the test VPS)",
            file=sys.stderr,
        )
        return 2

    return 0 if run_go_integration(repo, args.go_bin, args.timeout) else 1


if __name__ == "__main__":
    raise SystemExit(main())
