#!/usr/bin/env python3
"""Focused regression tests for the Python DNS emulator parsers/workers."""
import importlib.util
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
