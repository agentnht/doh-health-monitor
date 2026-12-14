#!/usr/bin/env python3
"""Focused regression tests for the Python DNS emulator parsers/workers."""
import importlib.util
import http.client
import http.server
import pathlib
import socket
import struct
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parent


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bootstrap = load_module("rust_core_bootstrap_emulator", "rust-core-bootstrap-dns-emulator.py")
https = load_module("rust_core_https_emulator", "rust-core-doh-https-emulator.py")


def dns_query(name, identifier=0x1234, qtype=28):
    labels = b"".join(bytes((len(label),)) + label for label in name.split(b"."))
    return struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", qtype, 1)


class HttpsEmulatorHttpContractTests(unittest.TestCase):
    def test_aaaa_query_returns_complete_ipv6_answer(self):
        query = dns_query(b"ipv6.bootstrap-audit.invalid", qtype=28)
        parsed = https.parse_dns_query(query)
        response = https.make_dns_response(query, parsed)
        self.assertEqual(response[:2], query[:2])
        flags, qdcount, ancount = struct.unpack_from("!HHH", response, 2)
        self.assertTrue(flags & 0x8000)
        self.assertEqual(flags & 0x000F, 0)
        self.assertEqual(qdcount, 1)
        self.assertEqual(ancount, 1)
        self.assertEqual(response[parsed[3]:parsed[3] + 2], b"\xC0\x0C")
        self.assertEqual(response[-16:], socket.inet_pton(socket.AF_INET6, "2606:4700:4700::1111"))

    def test_a_query_uses_valid_dns_name_compression_pointer(self):
        query = dns_query(b"example.com", qtype=1)
        parsed = https.parse_dns_query(query)
        response = https.make_dns_response(query, parsed)
        self.assertEqual(response[:2], query[:2])
        flags, qdcount, ancount = struct.unpack_from("!HHH", response, 2)
        self.assertTrue(flags & 0x8000)
        self.assertEqual(flags & 0x000F, 0)
        self.assertEqual(qdcount, 1)
        self.assertEqual(ancount, 1)
        self.assertEqual(response[parsed[3]:parsed[3] + 2], b"\xC0\x0C")
        self.assertEqual(response[-4:], socket.inet_aton("192.0.2.123"))

    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), https.DoHHandler)
        cls.server.daemon_threads = True
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=1.0)

    def raw_request(self, request):
        with socket.create_connection(("127.0.0.1", self.port), timeout=1.0) as sock:
            sock.sendall(request)
            sock.shutdown(socket.SHUT_WR)
            chunks = []
            try:
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
            except ConnectionResetError:
                # Negative cases may leave a body unread; the server can reset
                # after it has already sent the complete error response.
                pass
        return b"".join(chunks).split(b"\r\n", 1)[0]

    def test_valid_doh_post_accepts_explicit_endpoint_port(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1.0)
        try:
            conn.request(
                "POST", "/dns-query", body=dns_query(b"example.test", qtype=1),
                headers={
                    "Host": f"{https.VALID_DOH_HOST}:446",
                    "Content-Type": "application/dns-message",
                },
            )
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.getheader("Content-Type"), "application/dns-message")
            self.assertTrue(response.read())
        finally:
            conn.close()

    def test_valid_doh_post_requires_exact_host_path_and_content_type(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1.0)
        try:
            conn.request("POST", "/dns-query", body=dns_query(b"example.test", qtype=1),
                         headers={"Host": https.VALID_DOH_HOST,
                                  "Content-Type": "application/dns-message"})
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.getheader("Content-Type"), "application/dns-message")
            self.assertTrue(response.read())
        finally:
            conn.close()

    def test_post_rejects_wrong_host_and_path(self):
        for host, path in (( "wrong.example", "/dns-query"),
                           (https.VALID_DOH_HOST, "/wrong")):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1.0)
            try:
                conn.request("POST", path, body=dns_query(b"example.test", qtype=1),
                             headers={"Host": host, "Content-Type": "application/dns-message"})
                response = conn.getresponse()
                self.assertEqual(response.status, 404)
                response.read()
            finally:
                conn.close()

    def test_get_accepts_only_probe_host_and_root_path(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1.0)
        try:
            conn.request("GET", "/", headers={"Host": https.PROBE_NAME})
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            response.read()
        finally:
            conn.close()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1.0)
        try:
            conn.request("GET", "/other", headers={"Host": https.PROBE_NAME})
            response = conn.getresponse()
            self.assertEqual(response.status, 404)
            response.read()
        finally:
            conn.close()

    def test_post_rejects_missing_duplicate_and_chunked_framing(self):
        prefix = (b"POST /dns-query HTTP/1.1\r\n"
                  b"Host: valid.bootstrap-audit.invalid\r\n"
                  b"Content-Type: application/dns-message\r\n")
        cases = (
            prefix + b"Connection: close\r\n\r\n",
            prefix + b"Content-Length: 12\r\nContent-Length: 12\r\n"
                     b"Connection: close\r\n\r\n",
            prefix + b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        for request in cases:
            status = self.raw_request(request)
            self.assertIn(status, (b"HTTP/1.1 400 Bad Request",))

    def test_get_rejects_http10_duplicate_host_and_body_framing(self):
        cases = (
            b"GET / HTTP/1.0\r\nHost: probe.bootstrap-audit.invalid\r\nConnection: close\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: probe.bootstrap-audit.invalid\r\n"
            b"Host: probe.bootstrap-audit.invalid\r\nConnection: close\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: probe.bootstrap-audit.invalid\r\n"
            b"Content-Length: 1\r\nConnection: close\r\n\r\nx",
            b"GET / HTTP/1.1\r\nHost: probe.bootstrap-audit.invalid\r\n"
            b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        for request in cases:
            self.assertEqual(self.raw_request(request), b"HTTP/1.1 400 Bad Request")

    def test_post_rejects_http10_duplicate_host_oversize_and_short_body(self):
        base = (b"POST /dns-query HTTP/1.1\r\n"
                b"Host: valid.bootstrap-audit.invalid\r\n"
                b"Content-Type: application/dns-message\r\n")
        cases = (
            (b"POST /dns-query HTTP/1.0\r\nHost: valid.bootstrap-audit.invalid\r\n"
             b"Content-Type: application/dns-message\r\nContent-Length: 12\r\n"
             b"Connection: close\r\n\r\n" + b"x" * 12, b"HTTP/1.1 400 Bad Request"),
            (base + b"Host: valid.bootstrap-audit.invalid\r\nContent-Length: 12\r\n"
             b"Connection: close\r\n\r\n" + b"x" * 12, b"HTTP/1.1 400 Bad Request"),
            (base + b"Content-Length: 65536\r\nConnection: close\r\n\r\n",
             b"HTTP/1.1 413 Request Entity Too Large"),
            (base + b"Content-Length: " + b"9" * 5000 + b"\r\nConnection: close\r\n\r\n",
             b"HTTP/1.1 413 Request Entity Too Large"),
            (base + b"Content-Length: 12\r\nConnection: close\r\n\r\n" + b"x" * 4,
             b"HTTP/1.1 400 Bad Request"),
        )
        for request, expected in cases:
            status = self.raw_request(request)
            if expected.startswith(b"HTTP/1.1 413 "):
                self.assertTrue(status.startswith(b"HTTP/1.1 413 "), status)
            else:
                self.assertEqual(status, expected)

    def test_post_rejects_wrong_content_type_and_invalid_length(self):
        cases = (
            b"POST /dns-query HTTP/1.1\r\nHost: valid.bootstrap-audit.invalid\r\n"
            b"Content-Type: text/plain\r\nContent-Length: 12\r\nConnection: close\r\n\r\n"
            + b"x" * 12,
            b"POST /dns-query HTTP/1.1\r\nHost: valid.bootstrap-audit.invalid\r\n"
            b"Content-Type: application/dns-message\r\nContent-Length: nope\r\n"
            b"Connection: close\r\n\r\n",
        )
        for request in cases:
            status = self.raw_request(request)
            self.assertIn(status, (b"HTTP/1.1 400 Bad Request", b"HTTP/1.1 415 Unsupported Media Type"))


class DnsEmulatorParserTests(unittest.TestCase):
    def test_bootstrap_parser_rejects_non_ascii_without_raising(self):
        malformed = dns_query(b"bad\xfflabel.test")
        self.assertIsNone(bootstrap.parse_query(malformed))
        valid = dns_query(b"valid.test")
        self.assertEqual(bootstrap.parse_query(valid)[0], "valid.test")

    def test_https_parser_rejects_non_ascii_without_raising(self):
        malformed = dns_query(b"bad\xfflabel.test")
        self.assertIsNone(https.parse_dns_query(malformed))
        valid = dns_query(b"valid.test")
        self.assertEqual(https.parse_dns_query(valid)[0], "valid.test")

    def test_bootstrap_udp_worker_survives_non_ascii_then_serves_valid_query(self):
        bootstrap.STOP.clear()
        server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        server.bind(("127.0.0.1", 0))
        client.settimeout(1.0)
        worker = threading.Thread(target=bootstrap.udp_worker, args=(server,), daemon=True)
        worker.start()
        try:
            client.sendto(dns_query(b"bad\xfflabel.test", 0x1111), server.getsockname())
            client.sendto(dns_query(b"valid.test", 0x2222), server.getsockname())
            response, _ = client.recvfrom(4096)
            self.assertEqual(response[:2], b"\x22\x22")
            self.assertTrue(response[2] & 0x80)
            self.assertTrue(worker.is_alive(), "malformed QNAME terminated the UDP worker")
        finally:
            bootstrap.STOP.set()
            server.close()
            client.close()
            worker.join(timeout=1.0)
            bootstrap.STOP.clear()

    def test_bootstrap_ipv6_udp_truncation_and_tcp_fallback(self):
        bootstrap.STOP.clear()
        udp_server = None
        tcp_server = None
        try:
            udp_server = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            tcp_server = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            udp_server.bind(("::1", 0))
            port = udp_server.getsockname()[1]
            tcp_server.bind(("::1", port))
            tcp_server.listen(4)
            tcp_server.settimeout(1.0)
        except OSError as error:
            for candidate in (udp_server, tcp_server):
                if candidate is not None:
                    candidate.close()
            self.skipTest(f"IPv6 loopback is unavailable: {error}")

        worker = threading.Thread(target=bootstrap.udp_worker, args=(udp_server,), daemon=True)
        worker.start()
        accept_worker = threading.Thread(
            target=bootstrap.tcp_accept_worker, args=(tcp_server,), daemon=True
        )
        accept_worker.start()
        query = dns_query(b"ipv6-transport.audit.test", 0x6A61, qtype=1)
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
                client.settimeout(1.0)
                client.sendto(query, ("::1", port))
                truncated, _ = client.recvfrom(4096)
            self.assertEqual(truncated[:2], b"\x6a\x61")
            self.assertTrue(truncated[2] & 0x02, "IPv6 UDP response did not set TC")
            with socket.create_connection(("::1", port), timeout=1.0) as client:
                client.sendall(struct.pack("!H", len(query)) + query)
                prefix = client.recv(2)
                self.assertEqual(len(prefix), 2)
                length = struct.unpack("!H", prefix)[0]
                response = bytearray()
                while len(response) < length:
                    chunk = client.recv(length - len(response))
                    self.assertTrue(chunk, "IPv6 DNS/TCP response ended mid-frame")
                    response.extend(chunk)
            self.assertEqual(bytes(response[:2]), b"\x6a\x61")
            self.assertFalse(response[2] & 0x02, "IPv6 TCP fallback remained truncated")
            self.assertEqual(struct.unpack_from("!H", response, 6)[0], 1)
        finally:
            bootstrap.STOP.set()
            udp_server.close()
            tcp_server.close()
            worker.join(timeout=1.0)
            accept_worker.join(timeout=1.0)
            bootstrap.STOP.clear()


if __name__ == "__main__":
    unittest.main(verbosity=2)
