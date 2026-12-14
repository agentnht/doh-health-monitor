#!/usr/bin/env python3
"""Local TLS DoH emulator for the Rust ActiveDoH integration smoke test."""
import http.server
import os
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse


PROBE_NAME = "probe.bootstrap-audit.invalid"
VALID_DOH_HOST = "valid.bootstrap-audit.invalid"
STALE_QUERY_COUNT = 0
STALE_QUERY_LOCK = threading.Lock()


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
            label = packet[offset:offset + length].decode("ascii", "strict").lower()
        except UnicodeDecodeError:
            return None
        labels.append(label)
        offset += length
    if offset + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack_from("!HH", packet, offset)
    return ".".join(labels), qtype, qclass, offset + 4


def make_dns_response(query, parsed):
    name, qtype, qclass, question_end = parsed
    answer = b""
    answer_count = 0
    authority = b""
    authority_count = 0
    rcode = 0
    if name in ("nxdomain.audit.test", "negative-no-soa.audit.test"):
        rcode = 3
    if name in ("nxdomain.audit.test", "nodata.audit.test"):
        # SOA TTL=60, MINIMUM=30; resolver NegativeTTL=15 should cap both to 15.
        soa = (
            b"\xC0\x0C"
            + struct.pack("!HHIH", 6, 1, 60, 22)
            + b"\x00\x00"
            + struct.pack("!IIIII", 1, 2, 3, 4, 30)
        )
        authority = soa
        authority_count = 1
    elif name != "negative-no-soa.audit.test" and qclass == 1 and qtype == 1:
        address = "1.1.1.1" if name == PROBE_NAME else "192.0.2.123"
        answer = (
            b"\xC0\x0C"
            + struct.pack("!HHIH", 1, 1, 60, 4)
            + socket.inet_aton(address)
        )
        answer_count = 1
    query_flags = struct.unpack_from("!H", query, 2)[0]
    flags = 0x8000 | (query_flags & 0x0100) | 0x0080 | rcode
    header = query[:2] + struct.pack(
        "!HHHHH", flags, 1, answer_count, authority_count, 0
    )
    return header + query[12:question_end] + answer + authority

class DoHHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        hosts = self.headers.get_all("Host", [])
        lengths = self.headers.get_all("Content-Length", [])
        if self.request_version != "HTTP/1.1":
            self.send_error(400)
            return
        if len(hosts) != 1:
            self.send_error(400)
            return
        if hosts[0] != PROBE_NAME or self.path != "/":
            self.send_error(404)
            return
        if self.headers.get_all("Transfer-Encoding") or len(lengths) > 1 or (lengths and lengths[0] != "0"):
            self.send_error(400)
            return
        host = hosts[0]
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        print(f"GET host={host} path={self.path} status=200", flush=True)

    def do_POST(self):
        hosts = self.headers.get_all("Host", [])
        if self.request_version != "HTTP/1.1" or len(hosts) != 1:
            self.send_error(400)
            return
        host = hosts[0]
        if host != VALID_DOH_HOST or self.path != "/dns-query":
            self.send_error(404)
            return
        if self.headers.get_all("Transfer-Encoding"):
            self.send_error(400)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
            self.send_error(400)
            return
        # A DNS message is at most 65535 bytes; cap decimal width before
        # int() so attacker-controlled giant digit strings cannot raise
        # Python's integer-conversion limit inside the HTTP worker.
        if len(lengths[0]) > 5:
            self.send_error(413)
            return
        length = int(lengths[0])
        if length < 12:
            self.send_error(400)
            return
        if length > 65535:
            self.send_error(413)
            return
        content_types = self.headers.get_all("Content-Type", [])
        if len(content_types) != 1 or content_types[0].strip().lower() != "application/dns-message":
            self.send_error(415)
            return
        query = self.rfile.read(length)
        if len(query) != length:
            self.send_error(400)
            return
        parsed = parse_dns_query(query)
        if parsed is None:
            self.send_error(400)
            return
        name, qtype, _, question_end = parsed
        if name == "coalesce.audit.test":
            # Keep the upstream response open long enough for the synchronized
            # client burst to reach the daemon's single-flight registry.
            time.sleep(0.2)
        global STALE_QUERY_COUNT
        if name == "stale.audit.test":
            with STALE_QUERY_LOCK:
                STALE_QUERY_COUNT += 1
                stale_count = STALE_QUERY_COUNT
            if stale_count > 1:
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.end_headers()
                print(f"POST host={host} qname={name} qtype={qtype} status=503", flush=True)
                return
        if name in ("http-404.audit.test", "http-503.audit.test"):
            status = 404 if name == "http-404.audit.test" else 503
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()
            print(f"POST host={host} qname={name} qtype={qtype} status={status}", flush=True)
            return
        if name == "slow-shutdown.audit.test":
            print(
                f"POST host={host} qname={name} qtype={qtype} status=slow-start",
                flush=True,
            )
            time.sleep(8)
        response = make_dns_response(query, parsed)
        if name == "slow-headers.audit.test":
            # Flush an intentionally incomplete response header block. The
            # client must enforce its total DoH deadline while waiting for
            # the terminating CRLF pair.
            self.close_connection = True
            self.wfile.write(
                b"HTTP/1.1 200 OK\\r\\n"
                b"Content-Type: application/dns-message\\r\\n"
            )
            self.wfile.flush()
            print(
                f"POST host={host} qname={name} qtype={qtype} status=slow-headers-start",
                flush=True,
            )
            time.sleep(5)
            try:
                self.wfile.write(
                    f"Content-Length: {len(response)}\\r\\nConnection: close\\r\\n\\r\\n".encode()
                    + response
                )
                self.wfile.flush()
            except OSError:
                print(
                    f"POST host={host} qname={name} qtype={qtype} status=client-aborted",
                    flush=True,
                )
            return
        if name == "slow-body.audit.test":
            # Send valid headers and only half the DNS body before stalling.
            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(response)))
            self.send_header("Connection", "close")
            self.end_headers()
            midpoint = max(1, len(response) // 2)
            self.wfile.write(response[:midpoint])
            self.wfile.flush()
            print(
                f"POST host={host} qname={name} qtype={qtype} status=slow-body-start",
                flush=True,
            )
            time.sleep(5)
            try:
                self.wfile.write(response[midpoint:])
                self.wfile.flush()
            except OSError:
                print(
                    f"POST host={host} qname={name} qtype={qtype} status=client-aborted",
                    flush=True,
                )
            return
        if name == "stale.audit.test" and qtype == 1:
            ttl_offset = question_end + 6
            response = (
                response[:ttl_offset]
                + (1).to_bytes(4, "big")
                + response[ttl_offset + 4:]
            )
        if name == "bad-response.audit.test":
            # A syntactically valid HTTP DoH response carrying the wrong DNS ID
            # must be rejected by the Rust client, not forwarded or cached.
            response = bytes((response[0] ^ 0x01,)) + response[1:]
        elif name == "malformed-record.audit.test":
            # Keep ANCOUNT=1 but truncate the answer section completely.
            # Header/question-only validators incorrectly accept this packet.
            response = response[:parsed[3]]
        elif name == "malformed-rdata.audit.test":
            # The RR is complete on the wire, but an A record with RDLENGTH=5
            # violates the DNS type's fixed four-octet RDATA contract.
            response = (
                response[:parsed[3] + 10]
                + b"\x00\x05"
                + response[parsed[3] + 12:]
                + b"\x99"
            )
        elif name == "malformed-svcb.audit.test":
            # Duplicate SvcParam keys violate the SVCB/HTTPS wire-format order.
            rdata = (
                b"\x00\x01\x00"
                + struct.pack("!HH", 0xFF00, 0)
                + struct.pack("!HH", 0xFF00, 0)
            )
            svcb = (
                b"\xC0\x0C"
                + struct.pack("!HHIH", 65, 1, 60, len(rdata))
                + rdata
            )
            response = bytearray(response)
            response[6:8] = struct.pack("!H", 2)
            response.extend(svcb)
            response = bytes(response)
        elif name == "malformed-ecs.audit.test":
            # IPv4 ECS source prefix 33 exceeds the family maximum of 32.
            ecs_data = bytes([0, 1, 33, 0, 192, 0, 2, 0, 0])
            option = struct.pack("!HH", 8, len(ecs_data)) + ecs_data
            opt = (
                b"\x00"
                + struct.pack("!HHI", 41, 1232, 0)
                + struct.pack("!H", len(option))
                + option
            )
            response = bytearray(response)
            response[10:12] = struct.pack("!H", 1)
            response.extend(opt)
            response = bytes(response)
        elif name == "malformed-padding.audit.test":
            # RFC 7830 Padding option data must consist entirely of zero bytes.
            option = struct.pack("!HH", 12, 2) + b"\x00\x01"
            opt = (
                b"\x00"
                + struct.pack("!HHI", 41, 1232, 0)
                + struct.pack("!H", len(option))
                + option
            )
            response = bytearray(response)
            response[10:12] = struct.pack("!H", 1)
            response.extend(opt)
            response = bytes(response)
        if name == "http-content-type.audit.test":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)
            print(f"POST host={host} qname={name} qtype={qtype} status=200", flush=True)
            return
        if name == "http-short-body.audit.test":
            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(response) + 1))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(response)
            self.wfile.flush()
            print(f"POST host={host} qname={name} qtype={qtype} status=200", flush=True)
            return
        if name == "http-oversize-body.audit.test":
            body = response + b"x" * (65536 - len(response))
            self.send_response(200)
            self.send_header("Content-Type", "application/dns-message")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            print(f"POST host={host} qname={name} qtype={qtype} status=200", flush=True)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)
        print(f"POST host={host} qname={name} qtype={qtype} status=200", flush=True)

    def log_message(self, _format, *_args):
        return


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: rust-core-doh-https-emulator.py CERT KEY PORT")
    cert, key, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    server = http.server.ThreadingHTTPServer(("1.1.1.1", port), DoHHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    context.load_cert_chain(certfile=cert, keyfile=key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.daemon_threads = True
    pid_file = os.environ.get("DOH_HTTPS_PID_FILE")
    if pid_file:
        with open(pid_file, "w", encoding="ascii") as stream:
            stream.write(str(os.getpid()))
    print("DOH_HTTPS_EMULATOR_READY", flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
