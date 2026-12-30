# SPDX-License-Identifier: MPL-2.0
"""Loopback-only TUN supervisor and packet-up regression test (Linux)."""
import array
import base64
import json
import queue
import select
import socket
import struct
import subprocess
import sys
import threading
import uuid
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


MTU = 1380
V4 = (socket.inet_aton("10.7.0.1"), socket.inet_aton("1.1.1.1"))
V6 = tuple(socket.inet_pton(socket.AF_INET6, a)
           for a in ("fd00:7872::1", "2606:4700:4700::1111"))


class PacketUp(BaseHTTPRequestHandler):
    # Buffer GET headers until the first upload. Hold the response open to
    # exercise eviction of live UDP sessions.
    def do_GET(self):
        if self.path == "/subscription":
            assert self.headers["Host"] == f"{self.server.host}:{self.server.server_port}"
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"test-subscription")
            return
        assert self.headers["Host"] == self.server.host
        if "X-Data-0" in self.headers:
            parts = []
            while (part := self.headers.get(f"X-Data-{len(parts)}")) is not None:
                assert 0 < len(part) <= 256
                parts.append(part)
            body = base64.urlsafe_b64decode("".join(parts) + "===")
            assert 0 < len(body) <= 1024
            if len(body) == 1024:
                self.server.full_packet = True
            self.accept_upload(body)
            return
        if getattr(self.server, "empty_get", None):
            opened, closed = self.server.empty_get
            self.server.empty_get = None
            self.send_response(200)
            self.end_headers()
            opened.set()
            self.connection.settimeout(4)
            assert self.connection.recv(1) == b""
            closed.set()
            return
        session = self.path.split("/")[-1]
        uploads = self.server.uploads.setdefault(session, queue.Queue())
        first = uploads.get(timeout=5)
        assert first[:18] == bytes(18)
        cmd, port, atyp = struct.unpack_from("!BHB", first, 18)
        dst = {1: V4[1], 3: V6[1]}[atyp]
        assert first[22:22 + len(dst)] == dst
        assert (cmd, port) in ((2, 53), (2, 443), (1, 443), (1, 8080))
        data = first[22 + len(dst):]
        if cmd == 2:
            # One VLESS frame may span multiple packet-up POSTs.
            size = struct.unpack_from("!H", data)[0] + 2
            while len(data) < size:
                data += uploads.get(timeout=5)
            assert len(data) == size
            # Oversized reply, followed by a valid datagram on the same stream.
            over = MTU - 48 + 1 if atyp == 3 else 1600
            data = struct.pack("!H", over) + bytes(over) + data
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"\x00\x00" + data)
        if cmd == 2 and data.endswith(b"-first"):
            self.wfile.write(uploads.get(timeout=5))
        if data == b"socks":
            # Keep the download alive across both upload socket lifetimes.
            for expected in (b"idle", b"again"):
                assert uploads.get(timeout=5) == expected
                self.wfile.write(expected)
        if cmd == 2 or data == b"tcp-echo":
            self.connection.settimeout(15)
            self.connection.recv(1)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert 0 < len(body) <= 512
        self.accept_upload(body)

    def accept_upload(self, body):
        session, seq = self.path.split("/")[-2:]
        assert int(seq) == self.server.sequence.get(session, 0)
        self.server.sequence[session] = int(seq) + 1
        if body.endswith(b"socks"):
            self.keepalive_session = session
        self.send_response(200)
        self.send_header("Content-Length", "0")
        if getattr(self, "keepalive_session", None) == session:
            self.send_header("Connection", "keep-alive")
        self.end_headers()
        if body == b"idle":
            # Reuse a healthy socket, then simulate an idle timeout. Queue
            # the echo only after FIN so the next send needs no sleep.
            assert self.keepalive_session == session
            self.connection.shutdown(socket.SHUT_WR)
            self.close_connection = True
        self.server.uploads.setdefault(session, queue.Queue()).put(body)

    def log_message(self, *args):
        pass


def checksum(data):
    data += bytes(len(data) % 2)
    total = sum(v for (v,) in struct.iter_unpack("!H", data))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def pseudo(pair, proto, size):
    return b"".join(pair) + struct.pack("!HH", proto, size)


def packet(pair, proto, segment, ext=None):
    segment = bytearray(segment)
    check = checksum(pseudo(pair, proto, len(segment)) + segment)
    struct.pack_into("!H", segment, 6 if proto == 17 else 16, check or 0xffff)
    if pair == V4:
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 0, 0, 64, proto, 0, *pair)
        return ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:] + segment
    if ext:
        proto, header = ext
        segment = header + segment
    return struct.pack("!IHBB16s16s", 6 << 28, len(segment), proto, 64, *pair) + segment


def receive(client, pair, proto):
    reply = client.recv(2048)
    assert len(reply) <= MTU
    if pair == V4:
        assert reply[0] == 0x45 and reply[9] == proto and checksum(reply[:20]) == 0
        assert struct.unpack_from("!H", reply, 2)[0] == len(reply)
        assert reply[12:20] == pair[1] + pair[0]
        seg = reply[20:]
    else:
        assert reply[0] >> 4 == 6 and reply[6] == proto and reply[7] > 0
        assert struct.unpack_from("!H", reply, 4)[0] == len(reply) - 40
        assert reply[8:40] == pair[1] + pair[0]
        seg = reply[40:]
    assert checksum(pseudo(pair[::-1], proto, len(seg)) + seg) == 0
    return seg


def udp(port, data, destination=53):
    return struct.pack("!HHHH", port, destination, 8 + len(data), 0) + data


def check_udp(client, block_quic):
    # The per-server block should affect neither DNS below nor TCP/443 above.
    for pair in (V4, V6):
        data = bytes(range(240)) * 5
        client.send(packet(pair, 17, udp(33000, data, 443)))
        if block_quic:
            assert not select.select([client], [], [], 0.2)[0], "UDP/443 was forwarded"
        else:
            reply = receive(client, pair, 17)
            assert reply[:4] == struct.pack("!HH", 443, 33000) and reply[8:] == data

    # These must not produce flows, replies, or interfere with the next packet.
    bad = udp(33333, b"invalid")
    for ext in ((44, bytes([17, 0, 0, 1]) + bytes(4)), (60, bytes([17, 8]) + bytes(6)),
                (60, bytes([17, 0, 1, 15]) + bytes(4)), (43, bytes([17, 0, 0, 1]) + bytes(4))):
        client.send(packet(V6, 17, bad, ext))
    client.send(packet(V6, 17, bad)[:-1])
    client.send(packet(V6, 17, bad + b"x"))
    client.send(packet(V4, 17, bad)[:-1])
    client.send(packet(V6, 17, udp(33333, bytes(MTU - 47))))
    for port in range(31000, 31011):
        for pair in (V4, V6):
            data = struct.pack("!H", port) + b"query"
            ext = None
            if port == 31000:
                data = bytes(MTU - (48 if pair == V6 else 28))
            if port == 31001 and pair == V6:
                # Hop-by-hop, atomic fragment, destination options, then UDP.
                ext = (0, b"\x2c" + bytes(7) + b"\x3c" + bytes(7) + b"\x11" + bytes(7))
            client.send(packet(pair, 17, udp(port, data), ext))
            reply = receive(client, pair, 17)
            assert reply[:6] == struct.pack("!HHH", 53, port, 8 + len(data))
            assert reply[6:8] != bytes(2) and reply[8:] == data

    # Several replacements may be draining at once. A second packet for
    # the same pending flow must retain its port and position in the queue.
    ports = range(32001, 32005)
    received = {port: [] for port in ports}
    for port in ports:
        for suffix in (b"-first", b"-second"):
            client.send(packet(V4, 17, udp(port, struct.pack("!H", port) + suffix)))
    for _ in range(2 * len(ports)):
        reply = receive(client, V4, 17)
        port = struct.unpack_from("!H", reply, 2)[0]
        assert reply[8:10] == struct.pack("!H", port)
        received[port].append(reply[10:])
    assert all(items == [b"-first", b"-second"] for items in received.values())


def tcp(port, seq, ack, flags, data=b""):
    return struct.pack("!HHIIBBHHH", 32000, port, seq, ack, 0x50, flags, 8192, 0, 0) + data


def check_empty_fin(client, server):
    # Wait until the download exists before closing the empty upload.
    # No VLESS request was sent, so a response can never arrive.
    opened, closed = server.empty_get = threading.Event(), threading.Event()
    client.send(packet(V4, 6, tcp(8443, 101, 0, 2)))
    synack = receive(client, V4, 6)
    assert synack[13] == 0x12
    seq, ack = struct.unpack_from("!II", synack, 4)
    client.send(packet(V4, 6, tcp(8443, ack, seq + 1, 0x10)))
    assert opened.wait(3)
    client.send(packet(V4, 6, tcp(8443, ack, seq + 1, 0x11)))
    assert closed.wait(2), "empty TCP half-close retained the download"
    while True:
        reply = receive(client, V4, 6)
        assert not reply[13] & 4
        if reply[13] & 1:
            client.send(packet(V4, 6, tcp(8443, ack + 1, seq + 2, 0x10)))
            return


def check_tcp(client):
    # Tear down each half-open connection. This exceeds the old 24-port table
    # without exceeding the concurrent backlog.
    for i in range(32):
        pair, port = (V4, V6)[i % 2], 8000 + i
        client.send(packet(pair, 6, tcp(port, 101, 0, 2)))
        synack = receive(client, pair, 6)
        assert synack[:4] == struct.pack("!HH", port, 32000) and synack[13] == 0x12
        client.send(packet(pair, 6, tcp(port, 102, 0, 4)))

    for pair in (V4, V6):
        ext = (60, b"\x06" + bytes(7)) if pair == V6 else None
        client.send(packet(pair, 6, tcp(443, 101, 0, 2), ext))
        synack = receive(client, pair, 6)
        assert synack[13] == 0x12 and synack[:4] == struct.pack("!HH", 443, 32000)
        assert synack[20:24] == struct.pack("!BBH", 2, 4, MTU - (60 if pair == V6 else 40))
        server_seq, ack = struct.unpack_from("!II", synack, 4)
        assert ack == 102
        data = b"tcp-echo"
        client.send(packet(pair, 6, tcp(443, ack, server_seq + 1, 0x10)))
        # A FIN accompanying a real upload must still allow the echo back.
        fin = int(pair == V4)
        client.send(packet(pair, 6, tcp(443, ack, server_seq + 1, 0x18 | fin, data)))
        while True:
            seg = receive(client, pair, 6)
            assert seg[13] & 0x10 and not seg[13] & 0x04
            assert struct.unpack_from("!II", seg, 4) == (server_seq + 1, ack + len(data) + fin)
            payload = seg[(seg[12] >> 4) * 4:]
            if payload:
                assert payload == data
                break
        client.send(packet(pair, 6, tcp(443, ack + len(data) + fin, 0, 4)))


def check_proxies(http, socks):
    # The HTTP proxy must preserve the authority in Host but send the
    # unbracketed IPv6 destination as 16 binary bytes in VLESS.
    endpoint = (http["listen"], http["port"])
    with socket.create_connection(endpoint, timeout=3) as sock:
        sock.sendall(b"CONNECT [2606:4700:4700::1111]:443 HTTP/1.1\r\n\r\n")
        response = sock.makefile("rb")
        assert response.readline().startswith(b"HTTP/1.1 200")
        assert response.readline() == b"\r\n"
        sock.sendall(b"connect")
        assert response.read() == b"connect"
        response.close()
    with socket.create_connection(endpoint, timeout=3) as sock:
        sock.sendall(b"GET http://[2606:4700:4700::1111]:8080/test HTTP/1.1\r\n\r\n")
        with sock.makefile("rb") as response:
            assert response.read() == (b"GET /test HTTP/1.1\r\nHost: [2606:4700:4700::1111]:8080"
                                       b"\r\nConnection: close\r\n\r\n")
    with socket.create_connection(endpoint, timeout=3) as sock:
        sock.sendall(b"CONNECT [::1]junk:443 HTTP/1.1\r\n\r\n")
        assert sock.recv(256).startswith(b"HTTP/1.1 400")
    with socket.create_connection((socks["listen"], socks["port"]), timeout=3) as sock:
        with sock.makefile("rb") as response:
            sock.sendall(bytes([5, 1, 0]))
            assert response.read(2) == bytes([5, 0])
            sock.sendall(bytes([5, 1, 0, 4]) + V6[1] + struct.pack("!H", 443))
            assert response.read(10) == bytes([5, 0, 0, 1]) + bytes(6)
            for payload in (b"socks", b"idle", b"again"):
                sock.sendall(payload)
                assert response.read(len(payload)) == payload
            assert response.read() == b""


def deny_socket(channel, inbound):
    # Before API 21, only an affirmative VpnService.protect reply may let
    # a worker connect. Refuse the initial XHTTP download socket.
    with socket.create_connection((inbound["listen"], inbound["port"]), timeout=3) as sock:
        sock.sendall(b"CONNECT example.org:443 HTTP/1.1\r\n\r\n")
        with sock.makefile("rb") as response:
            assert response.readline().startswith(b"HTTP/1.1 200")
            assert response.readline() == b"\r\n"
            request, ancillary, _, _ = channel.recvmsg(1, socket.CMSG_SPACE(4))
            assert request == b"\x02" and len(ancillary) == 1
            level, kind, data = ancillary[0]
            assert (level, kind) == (socket.SOL_SOCKET, socket.SCM_RIGHTS)
            with socket.socket(fileno=struct.unpack("i", data)[0]) as outbound:
                assert outbound.getsockname()[1] == 0
                channel.sendall(b"\x00")
                assert response.read() == b""
                assert outbound.getsockname()[1] == 0


def check(core, profile, missing_fd=False, busy=False, protect=False, low_memory=False, server=None):
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket(socket.AF_UNIX))
        name = "nekocore-" + uuid.uuid4().hex
        listener.bind("\0" + name)
        listener.listen(1)
        listener.settimeout(3)
        client, tun = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        stack.enter_context(client)
        stack.enter_context(tun)
        client.settimeout(3)
        cmd = [core, "run", "--tun-socket", name]
        if low_memory:
            cmd.extend(["--max-conns", "6"])
        process = subprocess.Popen(cmd)
        try:
            channel = stack.enter_context(listener.accept()[0])
            channel.settimeout(3)
            if missing_fd:
                channel.sendall(b"\x01")
            else:
                channel.sendmsg([b"\x02" if protect else b"\x01"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                            array.array("i", [tun.fileno()]))])
                tun.close()
                data = json.dumps(profile).encode()
                channel.sendall(struct.pack("!II", MTU, len(data)) + data)
            if missing_fd or busy:
                assert channel.recv(1) == b""
                assert process.wait(3) == 1
                return
            assert channel.recv(1) == b"\x01"
            if protect:
                deny_socket(channel, profile["inbounds"][1])
                channel.close()
                assert process.wait(3) == 0
                return
            if server is not None:
                check_empty_fin(client, server)
            check_proxies(*profile["inbounds"][1:])
            check_tcp(client)
            check_udp(client, "routing" in profile)
            dns = profile["inbounds"][0]
            ipv6 = dns["listen"] == "::1"
            # The root DNS relay has an independent 16-slot table.
            with ExitStack() as clients:
                for i in range(19):
                    sock = clients.enter_context(socket.socket(
                        socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM))
                    sock.settimeout(3)
                    query = bytes([i]) * (1290 if i == 0 else 1)
                    sock.sendto(query, (dns["listen"], dns["port"]))
                    # This relay can deliver datagrams larger than the TUN MTU.
                    assert sock.recv(2048) == bytes(MTU - 47 if ipv6 else 1600)
                    assert sock.recv(2048) == query
            channel.close()
            assert process.wait(3) == 0
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


class IPv6Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6


def main(core):
    # Synthetic IPv6 TUN checks also work on machines with IPv6 disabled.
    try:
        server = IPv6Server(("::1", 0), PacketUp)
    except OSError:
        server = ThreadingHTTPServer(("127.0.0.1", 0), PacketUp)
    with server:
        host = server.server_address[0]
        server.host = "[::1]" if host == "::1" else host
        server.uploads = {}
        server.sequence = {}
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://{server.host}:{server.server_port}/subscription"
        assert subprocess.check_output([core, "sub", url], timeout=5) == b"test-subscription"
        # Android device fields must never reach arbitrary subscription hosts.
        for endpoint in (url, "https://127.0.0.1/", "https://sub.kawaiinekos.com:8443/"):
            rejected = subprocess.run([core, "sub", "--android", "--ca", "unused", "-A", "test"],
                                      input=(endpoint + "\nfixture\n4.4.2\nTest\n").encode(),
                                      capture_output=True, timeout=3)
            assert rejected.returncode == 1 and not rejected.stdout
            assert b"invalid device subscription endpoint" in rejected.stderr
        with ExitStack() as ports:
            inbounds = []
            for proto in ("dokodemo-door", "http", "socks"):
                busy = ports.enter_context(socket.socket(server.address_family))
                busy.bind((host, 0))
                busy.listen(1)
                inbounds.append({"protocol": proto, "port": busy.getsockname()[1], "listen": host})
            resolver = "2606:4700:4700::1111" if host == "::1" else "1.1.1.1"
            inbounds[0]["settings"] = {"address": resolver, "port": 53}
            profile = {
                "inbounds": inbounds,
                "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
                    "address": host, "port": server.server_port,
                    "users": [{"id": str(uuid.UUID(int=0))}]}]},
                    "streamSettings": {"network": "xhttp", "security": "none",
                                       "xhttpSettings": {"mode": "packet-up",
                                                         "scMaxEachPostBytes": 512}}}],
            }
            check(core, profile, missing_fd=True)
            check(core, profile, busy=True)
        check(core, profile, protect=True)
        check(core, profile, server=server)
        # A 1290-byte DNS datagram must span packets, each split into
        # numbered base64 headers. The per-field limit is not a POST limit.
        server.full_packet = False
        profile["outbounds"][0]["streamSettings"]["xhttpSettings"].update(
            uplinkHTTPMethod="GET", uplinkDataPlacement="header",
            scMaxEachPostBytes=1024, uplinkChunkSize=256,
            xPaddingObfsMode=True, xPaddingBytes="100-100", xPaddingMethod="tokenish")
        # Lite's low-memory mode has six UDP slots. All 22 IPv4/IPv6 flows
        # must receive their first reply without a client retry.
        profile["routing"] = {"rules": [{"type": "field", "network": "udp", "port": "443",
                                         "outboundTag": "block"}]}
        check(core, profile, low_memory=True)
        assert server.full_packet
        server.shutdown()
    print("tun_integration ok")


if __name__ == "__main__":
    main(sys.argv[1])
