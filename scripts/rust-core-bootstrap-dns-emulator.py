#!/usr/bin/env python3
"""Local DNS bootstrap emulator for the Rust ActiveDoH integration smoke test.

UDP A responses are deliberately truncated to force DNS/TCP fallback. The
"valid" name receives a complete TCP A answer; the "truncated" name receives
a TCP response that still has TC=1 despite carrying an A record; the "malformed"
name advertises an Authority RR that is absent from the packet; the "extended"
name carries an OPT record with a nonzero Extended RCODE. The Rust resolver
must accept only the complete answer with a zero effective RCODE.
"""
import os
import signal
import socket
import struct
import threading
import time

HOST = "127.0.0.1"
PORT = 53
IPV6_BOOTSTRAP_ADDRESS = "2606:4700:4700::1111"
STOP = threading.Event()


def parse_query(packet):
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
    end = offset + 4
    return ".".join(labels), qtype, qclass, end


def make_response(
    query,
    parsed,
    *,
    truncated,
    include_a,
    include_aaaa=False,
    malformed_authority=False,
    extended_rcode=False,
):
    name, qtype, qclass, question_end = parsed
    if qclass != 1:
        include_a = False
        include_aaaa = False
    flags = 0x8000 | (struct.unpack_from("!H", query, 2)[0] & 0x0100) | 0x0080
    if truncated:
        flags |= 0x0200
    answer = b""
    answer_count = 0
    if include_a and qtype == 1:
        address = {
            "secondary.bootstrap-audit.invalid": "1.0.0.1",
            "quad.bootstrap-audit.invalid": "1.0.0.2",
        }.get(name, "1.1.1.1")
        answer = (
            b"\xC0\x0C"
            + struct.pack("!HHIH", 1, 1, 60, 4)
            + socket.inet_aton(address)
        )
        answer_count = 1
    elif include_aaaa and qtype == 28 and name == "ipv6.bootstrap-audit.invalid":
        answer = (
            b"\xC0\x0C"
            + struct.pack("!HHIH", 28, 1, 60, 16)
            + socket.inet_pton(socket.AF_INET6, IPV6_BOOTSTRAP_ADDRESS)
        )
        answer_count = 1
    authority_count = 1 if malformed_authority else 0
    additional = b""
    if extended_rcode:
        # Root-owned OPT with Extended RCODE=1 and no options.
        additional = b"\x00" + struct.pack("!HHIH", 41, 1232, 0x01000000, 0)
    additional_count = 1 if extended_rcode else 0
    header = query[:2] + struct.pack(
        "!HHHHH", flags, 1, answer_count, authority_count, additional_count
    )
    return header + query[12:question_end] + answer + additional

def recv_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("short DNS/TCP frame")
        data.extend(chunk)
    return bytes(data)


def log_transport(
    transport,
    name,
    qtype,
    truncated,
    malformed_authority=False,
    extended_rcode=False,
    dropped=False,
    delayed=False,
    duplicate=False,
):
    if dropped:
        state = "dropped"
    elif delayed:
        state = "delayed-TC" if truncated else "delayed"
    elif duplicate:
        state = "duplicate-TC" if truncated else "duplicate"
    elif extended_rcode:
        state = "extended-rcode"
    elif malformed_authority:
        state = "malformed-authority"
    else:
        state = "TC" if truncated else "complete"
    print(f"{transport} {name} qtype={qtype} response={state}", flush=True)

def delayed_udp_send(sock, response, peer, name, qtype):
    time.sleep(0.5)
    try:
        sock.sendto(response, peer)
    except OSError:
        return
    log_transport("UDP", name, qtype, True, delayed=True)


def udp_worker(sock):
    sock.settimeout(0.2)
    while not STOP.is_set():
        try:
            packet, peer = sock.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError:
            return
        parsed = parse_query(packet)
        if parsed is None:
            continue
        name, qtype, _, _ = parsed
        if name == "ipv6.bootstrap-audit.invalid":
            response = make_response(
                packet,
                parsed,
                truncated=False,
                include_a=False,
                include_aaaa=(qtype == 28),
            )
            try:
                sock.sendto(response, peer)
            except OSError:
                return
            log_transport("UDP", name, qtype, False)
            continue
        if name == "loss.bootstrap-audit.invalid" and qtype == 1:
            # Simulate one lost bootstrap UDP datagram: deliberately do not
            # send a response, allowing the resolver deadline to expire.
            log_transport("UDP", name, qtype, False, dropped=True)
            continue
        if name == "delay.bootstrap-audit.invalid" and qtype == 1:
            # Let concurrent candidates complete first, then deliver this
            # truncated response to exercise out-of-order UDP arrival.
            response = make_response(packet, parsed, truncated=True, include_a=False)
            print(f"UDP {name} qtype={qtype} response=scheduled", flush=True)
            threading.Thread(
                target=delayed_udp_send,
                args=(sock, response, peer, name, qtype),
                daemon=True,
            ).start()
            continue
        if name == "duplicate.bootstrap-audit.invalid" and qtype == 1:
            # Send the same TC datagram twice; the resolver should consume one
            # response and continue with TCP fallback without poisoning state.
            response = make_response(packet, parsed, truncated=True, include_a=False)
            try:
                sock.sendto(response, peer)
                log_transport("UDP", name, qtype, True)
                time.sleep(0.02)
                sock.sendto(response, peer)
            except OSError:
                continue
            log_transport("UDP", name, qtype, True, duplicate=True)
            continue
        # Force TCP fallback for A. AAAA returns an ordinary empty NOERROR.
        truncated = qtype == 1
        response = make_response(packet, parsed, truncated=truncated, include_a=False)
        try:
            sock.sendto(response, peer)
        except OSError:
            return
        log_transport("UDP", name, qtype, truncated)


def tcp_client(conn):
    try:
        conn.settimeout(2)
        length = struct.unpack("!H", recv_exact(conn, 2))[0]
        if length < 12:
            return
        query = recv_exact(conn, length)
        parsed = parse_query(query)
        if parsed is None:
            return
        name, qtype, _, _ = parsed
        malformed_authority = name.startswith("malformed.") and qtype == 1
        extended_rcode = name.startswith("extended.") and qtype == 1
        include_aaaa = name == "ipv6.bootstrap-audit.invalid" and qtype == 28
        if qtype != 1:
            truncated = False
            include_a = False
        elif name.startswith("truncated."):
            # This intentionally malformed TCP response must not be accepted.
            truncated = True
            include_a = True
        else:
            truncated = False
            include_a = True
        response = make_response(
            query,
            parsed,
            truncated=truncated,
            include_a=include_a,
            include_aaaa=include_aaaa,
            malformed_authority=malformed_authority,
            extended_rcode=extended_rcode,
        )
        conn.sendall(struct.pack("!H", len(response)) + response)
        log_transport(
            "TCP", name, qtype, truncated, malformed_authority, extended_rcode
        )
    except (OSError, ValueError, struct.error, ConnectionError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def tcp_accept_worker(sock):
    sock.settimeout(0.2)
    while not STOP.is_set():
        try:
            conn, _ = sock.accept()
        except socket.timeout:
            continue
        except OSError:
            return
        threading.Thread(target=tcp_client, args=(conn,), daemon=True).start()


def stop_handler(_signum, _frame):
    STOP.set()


def main():
    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)

    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    for sock in (udp, tcp):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp.bind((HOST, PORT))
    tcp.bind((HOST, PORT))
    tcp.listen(32)
    tcp.settimeout(0.2)

    ipv6_udp = None
    ipv6_tcp = None
    if os.environ.get("BOOTSTRAP_IPV6") == "1":
        ipv6_udp = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        ipv6_tcp = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        for sock in (ipv6_udp, ipv6_tcp):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        ipv6_udp.bind(("::1", PORT))
        ipv6_tcp.bind(("::1", PORT))
        ipv6_tcp.listen(32)

    pid_file = os.environ.get("BOOTSTRAP_PID_FILE")
    if pid_file:
        with open(pid_file, "w", encoding="ascii") as stream:
            stream.write(str(os.getpid()))

    threading.Thread(target=udp_worker, args=(udp,), daemon=True).start()
    if ipv6_udp is not None and ipv6_tcp is not None:
        threading.Thread(target=udp_worker, args=(ipv6_udp,), daemon=True).start()
        threading.Thread(target=tcp_accept_worker, args=(ipv6_tcp,), daemon=True).start()
        print("BOOTSTRAP_DNS_EMULATOR_IPV6_READY", flush=True)
    print("BOOTSTRAP_DNS_EMULATOR_READY", flush=True)
    try:
        while not STOP.is_set():
            try:
                conn, _ = tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=tcp_client, args=(conn,), daemon=True).start()
    finally:
        STOP.set()
        udp.close()
        tcp.close()
        if ipv6_udp is not None:
            ipv6_udp.close()
        if ipv6_tcp is not None:
            ipv6_tcp.close()



if __name__ == "__main__":
    main()
