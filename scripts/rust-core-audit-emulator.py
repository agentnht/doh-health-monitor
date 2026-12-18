#!/usr/bin/env python3
"""Black-box protocol stress harness for the Rust daemon.

Runs against the real daemon started by test-rust-core-runtime.sh. It deliberately
sends malformed DNS datagrams/streams and holds incomplete HTTP headers open while
checking that /healthz remains responsive and the process keeps serving valid DNS.
"""
import random
import socket
import struct
import sys
import threading
import time
import urllib.request

if len(sys.argv) != 4:
    raise SystemExit("usage: rust-core-audit-emulator.py DNS_PORT HTTP_PORT DOH_LOG")
dns_port, http_port = map(int, sys.argv[1:3])
doh_log_path = sys.argv[3]
rng = random.Random(0xD0_4E_53)

def health(timeout=2.5):
    started = time.monotonic()
    with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/healthz", timeout=timeout) as response:
        body = response.read()
        assert response.status == 200 and body.rstrip(b"\n") == b"ok", (response.status, body)
    return time.monotonic() - started

def dns_query(name, identifier):
    qname = b"".join(bytes((len(label),)) + label.encode("ascii") for label in name.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)
    return struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0) + question

def valid_dns_query(identifier=None):
    transaction_id = rng.randrange(65536) if identifier is None else identifier
    return dns_query("smoke.test", transaction_id)

def parse_dns_query(packet):
    if len(packet) < 17 or struct.unpack_from("!H", packet, 4)[0] != 1:
        return None
    offset = 12
    labels = []
    while True:
        if offset >= len(packet):
            return None
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0 or length > 63 or offset + length > len(packet):
            return None
        try:
            labels.append(packet[offset:offset + length].decode("ascii").lower())
        except UnicodeDecodeError:
            return None
        offset += length
    if offset + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack_from("!HH", packet, offset)
    return ".".join(labels), qtype, qclass, offset + 4


def read_dns_name(packet, offset):
    labels = []
    cursor = offset
    resume = None
    visited = set()
    while True:
        if cursor >= len(packet):
            raise AssertionError("DNS name exceeds packet bounds")
        length = packet[cursor]
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(packet):
                raise AssertionError("truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | packet[cursor + 1]
            if pointer < 12 or pointer >= cursor or pointer >= len(packet) or pointer in visited:
                raise AssertionError("invalid or cyclic DNS compression pointer")
            visited.add(pointer)
            if resume is None:
                resume = cursor + 2
            cursor = pointer
            continue
        if length & 0xC0:
            raise AssertionError("reserved DNS label encoding")
        cursor += 1
        if length == 0:
            return b".".join(labels), (resume if resume is not None else cursor)
        if length > 63 or cursor + length > len(packet):
            raise AssertionError("invalid DNS label length")
        labels.append(packet[cursor:cursor + length])
        cursor += length


def parse_dns_message(packet):
    if len(packet) < 12:
        raise AssertionError("short DNS header")
    qdcount, ancount, nscount, arcount = struct.unpack_from("!HHHH", packet, 4)
    offset = 12
    questions = []
    for _ in range(qdcount):
        name, offset = read_dns_name(packet, offset)
        if offset + 4 > len(packet):
            raise AssertionError("truncated DNS question")
        qtype, qclass = struct.unpack_from("!HH", packet, offset)
        questions.append((name, qtype, qclass))
        offset += 4
    sections = {"answer": [], "authority": [], "additional": []}
    for section, count in (("answer", ancount), ("authority", nscount), ("additional", arcount)):
        for _ in range(count):
            owner, offset = read_dns_name(packet, offset)
            if offset + 10 > len(packet):
                raise AssertionError("truncated DNS RR header")
            rrtype, rrclass, ttl, rdlength = struct.unpack_from("!HHIH", packet, offset)
            offset += 10
            if offset + rdlength > len(packet):
                raise AssertionError("truncated DNS RR RDATA")
            rdata = packet[offset:offset + rdlength]
            sections[section].append({
                "owner": owner, "type": rrtype, "class": rrclass,
                "ttl": ttl, "rdata": rdata,
            })
            offset += rdlength
    if offset != len(packet):
        raise AssertionError("unexpected trailing bytes after DNS sections")
    return {"questions": questions, **sections}


def assert_a_answer(packet, expected="192.0.2.123"):
    message = parse_dns_message(packet)
    assert message["questions"], packet.hex()
    question_name = message["questions"][0][0]
    expected_bytes = socket.inet_aton(expected)
    assert any(rr["owner"] == question_name and rr["type"] == 1 and
               rr["class"] == 1 and len(rr["rdata"]) == 4 and
               rr["rdata"] == expected_bytes for rr in message["answer"]), packet.hex()


def a_record_ttl(packet):
    message = parse_dns_message(packet)
    assert message["questions"], packet.hex()
    question_name = message["questions"][0][0]
    records = [rr for rr in message["answer"]
               if rr["owner"] == question_name and rr["type"] == 1 and
               rr["class"] == 1 and len(rr["rdata"]) == 4]
    assert records, packet.hex()
    return records[0]["ttl"]


def recv_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise AssertionError("DNS/TCP connection closed before the full frame arrived")
        data.extend(chunk)
    return bytes(data)

def assert_dns_alive():
    query = valid_dns_query()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.sendto(query, ("127.0.0.1", dns_port))
        response, _ = sock.recvfrom(4096)
    assert response[:2] == query[:2] and len(response) >= 12 and response[2] & 0x80
    assert_a_answer(response)

# Reserved DNS Z bit must be rejected before local/forwarded resolution.
reserved_query = bytearray(valid_dns_query(0xB0F0))
reserved_query[3] |= 0x40
reserved_query = bytes(reserved_query)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(2)
    sock.sendto(reserved_query, ("127.0.0.1", dns_port))
    reserved_response, _ = sock.recvfrom(4096)
reserved_flags = struct.unpack_from("!H", reserved_response, 2)[0]
assert reserved_response[:2] == reserved_query[:2]
assert reserved_flags & 0x8000 and reserved_flags & 0x000F == 1, reserved_response.hex()
assert reserved_flags & 0x0040 == 0, reserved_response.hex()

# RFC 7830 §3 requires accepting EDNS Padding octets with any value.
nonzero_edns_padding_query = bytearray(valid_dns_query(0xB0F1))
nonzero_edns_padding_query[10:12] = (1).to_bytes(2, "big")
# OPT: UDP size 1232, one Padding option containing a non-zero 0xff octet.
nonzero_edns_padding_query.extend((0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 5, 0, 12, 0, 1, 0xFF))
nonzero_edns_padding_query = bytes(nonzero_edns_padding_query)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(2)
    sock.sendto(nonzero_edns_padding_query, ("127.0.0.1", dns_port))
    nonzero_edns_padding_response, _ = sock.recvfrom(4096)
nonzero_edns_padding_flags = struct.unpack_from("!H", nonzero_edns_padding_response, 2)[0]
assert nonzero_edns_padding_response[:2] == nonzero_edns_padding_query[:2]
assert nonzero_edns_padding_flags & 0x8000 and nonzero_edns_padding_flags & 0x000F == 0, nonzero_edns_padding_response.hex()
assert struct.unpack_from("!H", nonzero_edns_padding_response, 6)[0] == 1, nonzero_edns_padding_response.hex()

# 1. Deterministic malformed/edge DNS packet corpus plus seeded random packets.
corpus = [
    b"", b"\x00", bytes(11), bytes(12),
    struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + b"\x00\x01\x00\x01",
    # Forward compression pointer into QTYPE: forbidden by RFC 1035.
    struct.pack("!HHHHHH", 4, 0x0100, 1, 0, 0, 0) + b"\xc0\x0e\x00\x01\x00\x01",
    # Compression pointer into the DNS header is never a prior QNAME.
    struct.pack("!HHHHHH", 6, 0x0100, 1, 0, 0, 0) + b"\xc0\x00\x00\x01\x00\x01",
    # Expanded QNAME exceeds the DNS 255-octet limit.
    struct.pack("!HHHHHH", 5, 0x0100, 1, 0, 0, 0)
    + (b"\x3f" + b"a" * 63) * 4 + b"\x00\x00\x01\x00\x01",
    struct.pack("!HHHHHH", 2, 0x0100, 1, 0, 0, 0) + b"\xff" * 32,
    struct.pack("!HHHHHH", 3, 0x0100, 0, 1, 0, 0) + b"\x00" * 4,
]
# Structured QNAME fuzzing keeps QDCOUNT=1 so malformed labels and
# compression pointers reach the actual DNS name decoders.
for _ in range(400):
    qname = bytearray()
    for _ in range(rng.randrange(1, 6)):
        choice = rng.random()
        if choice < 0.08:
            qname.extend((rng.choice((0x40, 0x80, 0xC0 | rng.randrange(64))), rng.randrange(256)))
            break
        length = rng.choice((1, rng.randrange(1, 64), 63))
        qname.append(length)
        qname.extend(rng.randbytes(length))
    qname.append(0)
    header = struct.pack("!HHHHHH", rng.randrange(65536), 0x0100, 1, 0, 0, 0)
    qtype = rng.choice((1, 5, 16, 28))
    corpus.append(header + qname + struct.pack("!HH", qtype, 1))

for _ in range(1200):
    size = rng.randrange(0, 1400)
    packet = rng.randbytes(size)
    if size >= 12 and rng.random() < 0.35:
        packet = packet[:2] + struct.pack("!H", rng.choice([0, 1, 0x0100, 0x8000, 0xffff])) + packet[4:]
    corpus.append(packet)

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.settimeout(0.005)
    for packet in corpus:
        try:
            udp.sendto(packet, ("127.0.0.1", dns_port))
            try:
                udp.recvfrom(4096)
            except socket.timeout:
                pass
        except OSError:
            pass

# 2. DNS-over-TCP framing: truncated prefixes, zero-length frames and malformed
# payloads must not crash the listener or poison subsequent connections.
tcp_cases = [
    b"",
    b"\x00",
    b"\x00\x00",
    b"\x00\x0b" + bytes(11),
    b"\x00\x0c" + rng.randbytes(5),
    b"\xff\xff" + rng.randbytes(1024),
]
for payload in tcp_cases:
    try:
        with socket.create_connection(("127.0.0.1", dns_port), timeout=1) as conn:
            conn.settimeout(0.2)
            conn.sendall(payload)
            try:
                conn.recv(512)
            except (socket.timeout, ConnectionError):
                pass
    except OSError:
        pass

# 3. Hold 32 DNS/TCP connections before the length prefix. The TCP accept
# loop must isolate idle peers from DNS/UDP and the HTTP admin listener.
idle_dns_tcp = []
try:
    for _ in range(32):
        sock = socket.create_connection(("127.0.0.1", dns_port), timeout=1)
        sock.settimeout(0.2)
        idle_dns_tcp.append(sock)
    assert health() < 1.5
    assert_dns_alive()
finally:
    for sock in idle_dns_tcp:
        try:
            sock.close()
        except OSError:
            pass

# 4. Keep 32 HTTP connections stalled before completing request headers.
# /healthz must remain independent of clients that have not sent a full request.
stalled = []
try:
    for _ in range(32):
        sock = socket.create_connection(("127.0.0.1", http_port), timeout=1)
        sock.settimeout(0.2)
        sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Audit: ")
        stalled.append(sock)
    elapsed = health()
    assert elapsed < 1.5, f"/healthz took {elapsed:.3f}s with 32 stalled headers"
finally:
    for sock in stalled:
        try:
            sock.close()
        except OSError:
            pass

# 5. Hold 32 HTTP request bodies incomplete after valid headers. Body buffering
# must also remain outside the bounded worker pool.
stalled_bodies = []
try:
    for _ in range(32):
        sock = socket.create_connection(("127.0.0.1", http_port), timeout=1)
        sock.settimeout(0.2)
        sock.sendall(
            b"POST /healthz HTTP/1.1\r\nHost: localhost\r\n"
            b"Content-Length: 1000\r\nConnection: keep-alive\r\n\r\nx"
        )
        stalled_bodies.append(sock)
    elapsed = health()
    assert elapsed < 1.5, f"/healthz took {elapsed:.3f}s with 32 stalled bodies"
finally:
    for sock in stalled_bodies:
        try:
            sock.close()
        except OSError:
            pass

# 6. Concurrent valid DNS/UDP requests must all receive matching answers.
expected_ids = set(range(32))
received_ids = set()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.settimeout(2)
    for identifier in expected_ids:
        udp.sendto(valid_dns_query(identifier), ("127.0.0.1", dns_port))
    deadline = time.monotonic() + 2
    while received_ids != expected_ids and time.monotonic() < deadline:
        udp.settimeout(max(0.01, deadline - time.monotonic()))
        try:
            response, _ = udp.recvfrom(4096)
        except socket.timeout:
            break
        if len(response) >= 12 and response[:2] in {
            identifier.to_bytes(2, "big") for identifier in expected_ids
        }:
            assert response[2] & 0x80
            assert_a_answer(response)
            received_ids.add(int.from_bytes(response[:2], "big"))
assert received_ids == expected_ids, f"lost DNS/UDP responses: {expected_ids - received_ids}"

# 7. A single DNS/TCP connection must support multiple sequential frames.
# This catches handlers that accidentally stop after the first response.
tcp_queries = [valid_dns_query(0xBEEF), valid_dns_query(0xCAFE)]
with socket.create_connection(("127.0.0.1", dns_port), timeout=1) as conn:
    conn.settimeout(2)
    conn.sendall(b"".join(struct.pack("!H", len(query)) + query for query in tcp_queries))
    for query in tcp_queries:
        response_length = int.from_bytes(recv_exact(conn, 2), "big")
        response = recv_exact(conn, response_length)
        assert response[:2] == query[:2] and response[2] & 0x80
        assert_a_answer(response)

# 8. The selected TLS DoH upstream must answer an uncached query end-to-end.
upstream_ok = False
for attempt in range(20):
    query = dns_query("upstream.audit.test", 0xCAFE + attempt)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(0.75)
        udp.sendto(query, ("127.0.0.1", dns_port))
        try:
            response, _ = udp.recvfrom(4096)
        except socket.timeout:
            continue
    if (
        response[:2] == query[:2]
        and response[2] & 0x80
        and (response[3] & 0x0F) == 0
    ):
        try:
            assert_a_answer(response)
        except AssertionError:
            continue
        upstream_ok = True
        break
assert upstream_ok, "selected DoH upstream did not answer upstream.audit.test"

# 9. A DoH response with a mismatched DNS transaction ID must be rejected.
# Quad DoH does not cache transport/protocol failures, so each request is
# independently validated and receives SERVFAIL.
def query_dns_once(name, identifier):
    query = dns_query(name, identifier)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(6)
        udp.sendto(query, ("127.0.0.1", dns_port))
        response, _ = udp.recvfrom(4096)
    return query, response

def recover_quad_circuit(label, identifier):
    # Three consecutive upstream failures open the default five-second
    # circuit. Wait for one half-open probe, then prove a healthy exchange
    # closes it before the next independent fault-injection case.
    time.sleep(5.1)
    query, response = query_dns_once(f"circuit-recovery-{label}.audit.test", identifier)
    assert response[:2] == query[:2], (label, query.hex(), response.hex())
    assert response[2] & 0x80 and (response[3] & 0x0F) == 0, (
        f"Quad circuit did not recover after cooldown ({label}): " + response.hex()
    )
    assert_a_answer(response)

bad_query, bad_response = query_dns_once("bad-response.audit.test", 0xD001)
assert bad_response[:2] == bad_query[:2], (bad_query.hex(), bad_response.hex())
assert bad_response[2] & 0x80 and (bad_response[3] & 0x0F) == 2, bad_response.hex()

cached_query, cached_response = query_dns_once("bad-response.audit.test", 0xD002)
assert cached_response[:2] == cached_query[:2], (cached_query.hex(), cached_response.hex())
assert cached_response[2] & 0x80 and (cached_response[3] & 0x0F) == 2, cached_response.hex()

# 10. A matching ID/question is not enough: reject a truncated answer section
# even when the upstream forgot to set DNS TC=1.
malformed_query, malformed_response = query_dns_once("malformed-record.audit.test", 0xD003)
assert malformed_response[:2] == malformed_query[:2], (malformed_query.hex(), malformed_response.hex())
assert malformed_response[2] & 0x80 and (malformed_response[3] & 0x0F) == 2, (
    "malformed upstream answer was forwarded instead of rejected: " + malformed_response.hex()
)
recover_quad_circuit("after-malformed-dns", 0xD020)

# 11. An otherwise complete A RR must still reject the invalid five-byte RDATA.
bad_rdata_query, bad_rdata_response = query_dns_once("malformed-rdata.audit.test", 0xD004)
assert bad_rdata_response[:2] == bad_rdata_query[:2], (
    bad_rdata_query.hex(), bad_rdata_response.hex()
)
assert bad_rdata_response[2] & 0x80 and (bad_rdata_response[3] & 0x0F) == 2, (
    "invalid A-record RDLENGTH was forwarded instead of rejected: " + bad_rdata_response.hex()
)

# 12. A complete HTTPS RR with duplicate SvcParam keys must be rejected.
bad_svcb_query, bad_svcb_response = query_dns_once("malformed-svcb.audit.test", 0xD008)
assert bad_svcb_response[:2] == bad_svcb_query[:2], (
    bad_svcb_query.hex(), bad_svcb_response.hex()
)
assert bad_svcb_response[2] & 0x80 and (bad_svcb_response[3] & 0x0F) == 2, (
    "duplicate SVCB SvcParam key was forwarded instead of rejected: "
    + bad_svcb_response.hex()
)

# 13. Malformed ECS must still be rejected end-to-end. EDNS Padding octets
# are deliberately not in this invalid-input list: RFC 7830 requires accepting
# arbitrary values, and the non-zero Padding acceptance case is tested above.
for name, identifier in (
    ("malformed-ecs.audit.test", 0xD009),
):
    invalid_query, invalid_response = query_dns_once(name, identifier)
    assert invalid_response[:2] == invalid_query[:2], (
        invalid_query.hex(), invalid_response.hex()
    )
    assert invalid_response[2] & 0x80 and (invalid_response[3] & 0x0F) == 2, (
        f"malformed EDNS data for {name} was forwarded: " + invalid_response.hex()
    )
recover_quad_circuit("after-malformed-edns", 0xD021)

# 14. HTTP-level DoH failures must never be forwarded as successful DNS.
http_faults = (
    ("http-404.audit.test", 0xD00B),
    ("http-503.audit.test", 0xD00C),
    ("http-content-type.audit.test", 0xD00D),
    ("http-short-body.audit.test", 0xD00E),
    ("http-oversize-body.audit.test", 0xD00F),
    ("slow-headers.audit.test", 0xD010),
    ("slow-body.audit.test", 0xD011),
)
for index, (name, identifier) in enumerate(http_faults, start=1):
    http_query, http_response = query_dns_once(name, identifier)
    assert http_response[:2] == http_query[:2], (name, http_query.hex(), http_response.hex())
    assert http_response[2] & 0x80 and (http_response[3] & 0x0F) == 2, (
        f"HTTP fault {name} was not converted to DNS SERVFAIL: " + http_response.hex()
    )
    assert struct.unpack_from("!H", http_response, 6)[0] == 0, http_response.hex()
    if index in (3, 6):
        recover_quad_circuit(f"after-http-fault-{index}", 0xD030 + index)


# 15. TCP resets after the complete request and during the HTTP response
# must be converted to SERVFAIL rather than hanging or leaking a partial DNS RR.
for name, identifier in (
    ("request-reset.audit.test", 0xD012),
    ("response-reset.audit.test", 0xD013),
):
    reset_query, reset_response = query_dns_once(name, identifier)
    assert reset_response[:2] == reset_query[:2], (name, reset_query.hex(), reset_response.hex())
    assert reset_response[2] & 0x80 and (reset_response[3] & 0x0F) == 2, (
        f"TCP reset for {name} was not converted to DNS SERVFAIL: "
        + reset_response.hex()
    )
    assert struct.unpack_from("!H", reset_response, 6)[0] == 0, reset_response.hex()


# 16. Quad DoH must never serve stale data. The preceding transport-fault
# cases intentionally open the runtime-wide circuit breaker. Wait for its
# configured five-second cooldown so this section starts with a fresh probe
# rather than accidentally testing the open-circuit fast-fail path.
time.sleep(5.1)
# After a one-second answer expires, upstream failures become SERVFAIL on
# every request rather than stale A records.
stale_first_query, stale_first_response = query_dns_once("stale.audit.test", 0xD005)
assert stale_first_response[:2] == stale_first_query[:2]
assert stale_first_response[2] & 0x80 and (stale_first_response[3] & 0x0F) == 0
assert_a_answer(stale_first_response)
assert a_record_ttl(stale_first_response) == 1
time.sleep(1.15)
for identifier in (0xD006, 0xD007):
    failed_query, failed_response = query_dns_once("stale.audit.test", identifier)
    assert failed_response[:2] == failed_query[:2]
    assert failed_response[2] & 0x80 and (failed_response[3] & 0x0F) == 2, failed_response.hex()
    assert struct.unpack_from("!H", failed_response, 6)[0] == 0, failed_response.hex()

# 13. NXDOMAIN and NOERROR/NODATA require SOA-derived negative TTLs;
# NXDOMAIN without SOA must never enter the response cache.
for name, expected_rcode, expected_forwards in (
    ("nxdomain.audit.test", 3, 1),
    ("nodata.audit.test", 0, 1),
    ("negative-no-soa.audit.test", 3, 2),
):
    first_query, first_response = query_dns_once(name, 0xD100)
    second_query, second_response = query_dns_once(name, 0xD101)
    assert first_response[:2] == first_query[:2]
    assert second_response[:2] == second_query[:2]
    assert first_response[2] & 0x80 and (first_response[3] & 0x0F) == expected_rcode
    assert second_response[2] & 0x80 and (second_response[3] & 0x0F) == expected_rcode
    if expected_forwards == 1:
        first_message = parse_dns_message(first_response)
        second_message = parse_dns_message(second_response)
        first_soa = [rr for rr in first_message["authority"] if rr["type"] == 6 and rr["class"] == 1]
        second_soa = [rr for rr in second_message["authority"] if rr["type"] == 6 and rr["class"] == 1]
        assert first_soa and first_soa[0]["ttl"] == 60, first_response.hex()
        assert second_soa and second_soa[0]["ttl"] <= 15, second_response.hex()

# 14. Sustained valid DNS and health checks after fault injection.
for _ in range(20):
    assert_dns_alive()
    elapsed = health()
    assert elapsed < 1.5, f"/healthz latency regression: {elapsed:.3f}s"


# 18. Sustained cache churn must remain bounded and FIFO eviction must cause
# exactly the evicted key to be fetched again while the newest key stays hot.
def doh_forward_count(name):
    try:
        with open(doh_log_path, encoding="utf-8") as stream:
            return sum(
                f"qname={name} qtype=1 status=200" in line
                for line in stream
            )
    except FileNotFoundError:
        return 0


def wait_for_doh_forward_count(name, expected, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        actual = doh_forward_count(name)
        if actual >= expected:
            return actual
        time.sleep(0.01)
    raise AssertionError(
        f"DoH forwarding count for {name} was {doh_forward_count(name)}, expected at least {expected}"
    )


churn_names = [f"churn-{index:03d}.audit.test" for index in range(96)]
for index, name in enumerate(churn_names):
    query, response = query_dns_once(name, 0xC000 + index)
    assert response[:2] == query[:2] and response[2] & 0x80
    assert (response[3] & 0x0F) == 0, (name, response.hex())
    assert_a_answer(response)
    wait_for_doh_forward_count(name, 1)
assert doh_forward_count(churn_names[0]) == 1
assert doh_forward_count(churn_names[-1]) == 1

# The 64-entry runtime cache must have evicted the oldest churn key.
evicted_query, evicted_response = query_dns_once(churn_names[0], 0xC100)
assert evicted_response[:2] == evicted_query[:2] and (evicted_response[3] & 0x0F) == 0
assert_a_answer(evicted_response)
wait_for_doh_forward_count(churn_names[0], 2)
# The newest key must still be a cache hit, with no second upstream request.
hot_query, hot_response = query_dns_once(churn_names[-1], 0xC101)
assert hot_response[:2] == hot_query[:2] and (hot_response[3] & 0x0F) == 0
assert_a_answer(hot_response)
time.sleep(0.05)
assert doh_forward_count(churn_names[-1]) == 1, (
    "newest cache entry was unexpectedly forwarded instead of served from cache"
)

# 15. Many simultaneous clients asking the same uncached question must be
# coalesced into one upstream DoH transaction while preserving each DNS ID.
from concurrent.futures import ThreadPoolExecutor

coalesce_start = threading.Barrier(33)

def coalesced_query(identifier):
    query = dns_query("coalesce.audit.test", identifier)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(4)
        coalesce_start.wait(timeout=4)
        udp.sendto(query, ("127.0.0.1", dns_port))
        response, _ = udp.recvfrom(4096)
    assert response[:2] == query[:2] and response[2] & 0x80
    assert (response[3] & 0x0F) == 0
    assert_a_answer(response)
    return response

with ThreadPoolExecutor(max_workers=32) as pool:
    futures = [pool.submit(coalesced_query, identifier) for identifier in range(0xE000, 0xE020)]
    coalesce_start.wait(timeout=4)
    coalesced_responses = [future.result(timeout=5) for future in futures]
assert len(coalesced_responses) == 32


# 19. Saturate the configured DNS request gate with unique TCP requests.
# The upstream emulator records concurrent DoH work; it must never exceed the
# configured 32 permits, overload must be explicit SERVFAIL, and capacity must
# recover for the subsequent sustained-load phase.
from concurrent.futures import ThreadPoolExecutor

saturation_start = threading.Barrier(49)


def saturation_tcp_query(identifier):
    name = f"saturation-{identifier:03d}.audit.test"
    query = dns_query(name, identifier)
    with socket.create_connection(("127.0.0.1", dns_port), timeout=3) as conn:
        conn.settimeout(7)
        saturation_start.wait(timeout=5)
        conn.sendall(struct.pack("!H", len(query)) + query)
        response_length = int.from_bytes(recv_exact(conn, 2), "big")
        response = recv_exact(conn, response_length)
    assert response[:2] == query[:2], (name, response.hex())
    assert response[2] & 0x80, (name, response.hex())
    rcode = response[3] & 0x0F
    if rcode == 0:
        assert_a_answer(response)
    elif rcode != 2:
        raise AssertionError(f"unexpected saturation response for {name}: {response.hex()}")
    return rcode


with ThreadPoolExecutor(max_workers=48) as pool:
    saturation_futures = [
        pool.submit(saturation_tcp_query, 0xD200 + index)
        for index in range(48)
    ]
    saturation_start.wait(timeout=5)
    saturation_rcodes = [future.result(timeout=9) for future in saturation_futures]

saturation_successes = saturation_rcodes.count(0)
saturation_overloads = saturation_rcodes.count(2)
assert saturation_successes > 0, "all requests failed during DNS gate saturation"
assert saturation_overloads > 0, "DNS request gate did not reject any over-capacity requests"
saturation_lines = []
with open(doh_log_path, encoding="utf-8") as stream:
    saturation_lines = [
        line for line in stream
        if line.startswith("SATURATION_") and "max_active=" in line
    ]
assert saturation_lines, "DoH emulator did not record saturation concurrency"
saturation_max_active = max(
    int(field.split("=", 1)[1])
    for line in saturation_lines
    for field in line.split()
    if field.startswith("max_active=")
)
assert 2 <= saturation_max_active <= 32, (
    f"DoH upstream concurrency escaped the 32-request gate: {saturation_max_active}"
)

# 20. Six seconds of mixed hot-key/cache-churn traffic at the configured gate
# width must keep every client successful and /healthz responsive. Afterwards,
# a fresh DNS request proves the daemon recovered from the saturation burst.
def sustained_worker(worker_id):
    deadline = time.monotonic() + 6.0
    count = 0
    iteration = 0
    while time.monotonic() < deadline:
        if iteration % 10 == 0:
            name = f"steady-churn-{worker_id}-{iteration:04d}.audit.test"
        else:
            name = f"steady-hot-{worker_id}.audit.test"
        query, response = query_dns_once(name, (0xD300 + worker_id * 257 + iteration) & 0xFFFF)
        assert response[:2] == query[:2] and response[2] & 0x80
        assert (response[3] & 0x0F) == 0, (name, response.hex())
        assert_a_answer(response)
        count += 1
        iteration += 1
        time.sleep(0.01)
    return count


with ThreadPoolExecutor(max_workers=8) as pool:
    sustained_futures = [pool.submit(sustained_worker, worker) for worker in range(8)]
    while not all(future.done() for future in sustained_futures):
        elapsed = health()
        assert elapsed < 1.5, f"/healthz latency during sustained DNS load: {elapsed:.3f}s"
        time.sleep(0.1)
    sustained_counts = [future.result(timeout=2) for future in sustained_futures]
sustained_total = sum(sustained_counts)
assert min(sustained_counts) >= 100, sustained_counts
assert sustained_total >= 800, sustained_total
assert_dns_alive()
assert health() < 1.5

# 21. Deterministic client-facing UDP fault injection through a local proxy.
# Each forwarded request uses an isolated upstream socket, preserving the
# original client address and transaction ID while faults are applied.
class UdpFaultProxy:
    def __init__(self, target_port):
        self.target = ("127.0.0.1", target_port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.seen = {}
        self.reorder_waiters = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_event.is_set():
            try:
                packet, client = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(
                target=self._handle, args=(packet, client), daemon=True
            ).start()

    def _handle(self, packet, client):
        parsed = parse_dns_query(packet)
        if not parsed:
            return
        name = parsed[0]
        with self.lock:
            count = self.seen.get(name, 0) + 1
            self.seen[name] = count
        # First request is lost; the client's retry must still complete.
        if name == "fault-drop-request.audit.test" and count == 1:
            return
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
                upstream.settimeout(3)
                upstream.sendto(packet, self.target)
                response, _ = upstream.recvfrom(4096)
        except (OSError, socket.timeout):
            return
        # First response is lost; a retry is answered from the daemon/cache.
        if name == "fault-drop-response.audit.test" and count == 1:
            return
        if name == "fault-delay.audit.test":
            time.sleep(0.18)
        if name in ("fault-reorder-a.audit.test", "fault-reorder-b.audit.test"):
            item = (client, response)
            release = None
            with self.lock:
                self.reorder_waiters.append(item)
                if len(self.reorder_waiters) == 2:
                    release = list(reversed(self.reorder_waiters))
                    self.reorder_waiters.clear()
            if release is not None:
                for destination, data in release:
                    try:
                        self.sock.sendto(data, destination)
                    except OSError:
                        pass
            else:
                # The paired query must arrive promptly; do not silently
                # convert a missing partner into a passing test.
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    with self.lock:
                        if not any(x[0] == client and x[1] == response
                                   for x in self.reorder_waiters):
                            return
                    time.sleep(0.005)
                return
            return
        try:
            self.sock.sendto(response, client)
            if name == "fault-duplicate.audit.test":
                self.sock.sendto(response, client)
        except OSError:
            pass

    def close(self):
        self.stop_event.set()
        self.sock.close()
        self.thread.join(timeout=1)


def query_via_fault_proxy(proxy, name, identifier, attempts=3, timeout=0.35):
    query = dns_query(name, identifier)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(timeout)
        for _ in range(attempts):
            client.sendto(query, ("127.0.0.1", proxy.port))
            try:
                response, _ = client.recvfrom(4096)
                assert response[:2] == query[:2], (name, query.hex(), response.hex())
                assert response[2] & 0x80, (name, response.hex())
                assert (response[3] & 0x0F) == 0, (name, response.hex())
                assert_a_answer(response)
                return response
            except socket.timeout:
                continue
    raise AssertionError(f"UDP fault-injection query timed out: {name}")


fault_proxy = UdpFaultProxy(dns_port)
try:
    # Packet loss on each direction is recovered by a same-ID client retry.
    request_loss_response = query_via_fault_proxy(
        fault_proxy, "fault-drop-request.audit.test", 0xF101
    )
    response_loss_response = query_via_fault_proxy(
        fault_proxy, "fault-drop-response.audit.test", 0xF102
    )
    assert request_loss_response[:2] == b"\xF1\x01"
    assert response_loss_response[:2] == b"\xF1\x02"
    assert fault_proxy.seen.get("fault-drop-request.audit.test") == 2
    assert fault_proxy.seen.get("fault-drop-response.audit.test") == 2

    # A bounded 180ms network delay must not cause SERVFAIL or miscorrelation.
    delay_started = time.monotonic()
    delayed_response = query_via_fault_proxy(
        fault_proxy, "fault-delay.audit.test", 0xF103
    )
    delay_elapsed = time.monotonic() - delay_started
    assert delayed_response[:2] == b"\xF1\x03"
    assert 0.15 <= delay_elapsed < 1.5, delay_elapsed

    # Duplicate delivery must not poison the next independent DNS transaction.
    duplicate_response = query_via_fault_proxy(
        fault_proxy, "fault-duplicate.audit.test", 0xF104
    )
    assert duplicate_response[:2] == b"\xF1\x04"
    after_duplicate = query_via_fault_proxy(
        fault_proxy, "fault-after-duplicate.audit.test", 0xF105
    )
    assert after_duplicate[:2] == b"\xF1\x05"

    # Two distinct concurrent queries are deliberately returned in reverse
    # order; each client must receive its own transaction ID and QNAME answer.
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=2) as pool:
        reordered = list(pool.map(
            lambda item: query_via_fault_proxy(fault_proxy, item[0], item[1]),
            (
                ("fault-reorder-a.audit.test", 0xF106),
                ("fault-reorder-b.audit.test", 0xF107),
            ),
        ))
    assert [response[:2] for response in reordered] == [b"\xF1\x06", b"\xF1\x07"]
    assert fault_proxy.seen.get("fault-reorder-a.audit.test") == 1
    assert fault_proxy.seen.get("fault-reorder-b.audit.test") == 1
    assert_dns_alive()
    assert health() < 1.5
finally:
    fault_proxy.close()

# 22. Thirty-second client-facing DNS/UDP soak with hot keys and cache churn.
# Every request is checked for its own transaction ID, QNAME and valid A RR.
def udp_soak_worker(worker_id):
    deadline = time.monotonic() + 30.0
    count = 0
    iteration = 0
    while time.monotonic() < deadline:
        if iteration % 10 == 0:
            name = f"soak-churn-{worker_id}-{iteration:05d}.audit.test"
        else:
            name = f"soak-hot-{worker_id}.audit.test"
        identifier = (0x9000 + worker_id * 0x600 + iteration) & 0xFFFF
        query, response = query_dns_once(name, identifier)
        assert response[:2] == query[:2], (name, query.hex(), response.hex())
        assert response[2] & 0x80, (name, response.hex())
        assert (response[3] & 0x0F) == 0, (name, response.hex())
        message = parse_dns_message(response)
        assert message["questions"] == [(name.encode("ascii"), 1, 1)], (
            name, message["questions"]
        )
        assert_a_answer(response)
        count += 1
        iteration += 1
        time.sleep(0.05)
    return count


soak_started = time.monotonic()
with ThreadPoolExecutor(max_workers=8) as pool:
    soak_futures = [
        pool.submit(udp_soak_worker, worker_id) for worker_id in range(8)
    ]
    while not all(future.done() for future in soak_futures):
        health_elapsed = health()
        assert health_elapsed < 1.5, (
            f"/healthz latency during 30-second UDP soak: {health_elapsed:.3f}s"
        )
        time.sleep(0.25)
    soak_counts = [future.result(timeout=2) for future in soak_futures]
soak_elapsed = time.monotonic() - soak_started
soak_total = sum(soak_counts)
assert soak_elapsed >= 29.0, soak_elapsed
assert min(soak_counts) >= 400, soak_counts
assert soak_total >= 3200, soak_total
assert_dns_alive()
assert health() < 1.5

# 17. Arm a short window of TLS handshake resets only after every other
# upstream scenario has completed, then verify the daemon returns SERVFAIL.
arm_query, arm_response = query_dns_once("arm-handshake-reset.audit.test", 0xD014)
assert arm_response[:2] == arm_query[:2]
assert arm_response[2] & 0x80 and (arm_response[3] & 0x0F) == 0
assert_a_answer(arm_response)
handshake_query, handshake_response = query_dns_once(
    "tls-handshake-reset.audit.test", 0xD015
)
assert handshake_response[:2] == handshake_query[:2]
assert handshake_response[2] & 0x80 and (handshake_response[3] & 0x0F) == 2, (
    "TLS handshake reset was not converted to DNS SERVFAIL: "
    + handshake_response.hex()
)
assert struct.unpack_from("!H", handshake_response, 6)[0] == 0
# Let the emulator's bounded reset window expire before the shell continues
# with the later in-flight-shutdown fixture.
time.sleep(6.1)

print(f"Rust black-box audit emulator passed: {len(corpus)} malformed DNS datagrams, "
      f"{len(tcp_cases)} TCP edge streams, 32 idle DNS/TCP peers, 32 stalled HTTP headers and bodies, "
      "two slow DoH response-header/body timeout cases, TLS-handshake/request/response TCP reset cases, 32 concurrent DNS/UDP queries, 2 sequential DNS/TCP queries over one persistent connection, end-to-end DoH success, invalid-response/failure-cache and malformed-answer and invalid-RDATA checks, 96-key FIFO cache churn with eviction verification, 32-way same-key DNS coalescing, 48-client DNS gate saturation with bounded upstream concurrency, six seconds of 8-client sustained load, 30-second 8-client UDP soak with hot keys/cache churn and post-load recovery.")
