#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""End-to-end loopback integration test: nekocore (client) <-> nekoserver (server)."""
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


def free_port(udp=False):
    st = socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, st) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open in time")


class TcpEchoServer(threading.Thread):
    def __init__(self, greeting=b""):
        super().__init__(daemon=True)
        self.greeting = greeting
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.running = True

    def run(self):
        self.sock.settimeout(0.2)
        while self.running:
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve_conn, args=(c,), daemon=True).start()

    def _serve_conn(self, c):
        with c:
            if self.greeting:
                c.sendall(self.greeting)
            while True:
                data = c.recv(16384)
                if not data:
                    break
                c.sendall(data)

    def stop(self):
        self.running = False
        self.sock.close()


class UdpEchoServer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.running = True

    def run(self):
        self.sock.settimeout(0.2)
        while self.running:
            try:
                data, addr = self.sock.recvfrom(65535)
                self.sock.sendto(data, addr)
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self):
        self.running = False
        self.sock.close()


class MockFallbackDest(threading.Thread):
    """Receives unauthenticated REALITY probes and echoes a known marker."""
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.running = True
        self.seen = []

    def run(self):
        self.sock.settimeout(0.2)
        while self.running:
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve_conn, args=(c,), daemon=True).start()

    def _serve_conn(self, c):
        with c, c.makefile("rb") as reader:
            # The proxy can forward its initial five bytes before the rest.
            data = reader.read(16)
            self.seen.append(data)
            if data:
                c.sendall(b"FALLBACK-OK:" + data)

    def stop(self):
        self.running = False
        self.sock.close()


def socks5_tcp_echo(socks_port, target_host, target_port, payload, greeting=b""):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=5.0) as s:
        s.settimeout(5.0)
        s.sendall(b"\x05\x01\x00")
        assert s.recv(2) == b"\x05\x00"
        if all(c in "0123456789." for c in target_host):
            addr = b"\x01" + socket.inet_aton(target_host)
        else:
            hb = target_host.encode()
            addr = b"\x03" + bytes([len(hb)]) + hb
        s.sendall(b"\x05\x01\x00" + addr + struct.pack("!H", target_port))
        hdr = s.recv(4)
        assert len(hdr) == 4 and hdr[1] == 0, f"socks5 connect failed: {hdr!r}"
        if hdr[3] == 1:
            s.recv(6)
        elif hdr[3] == 4:
            s.recv(18)
        elif hdr[3] == 3:
            ln = s.recv(1)[0]
            s.recv(ln + 2)
        if greeting:
            assert s.recv(len(greeting), socket.MSG_WAITALL) == greeting
        s.sendall(payload)
        got = b""
        while len(got) < len(payload):
            chunk = s.recv(len(payload) - len(got))
            if not chunk:
                break
            got += chunk
        return got


def socks5_udp_echo(socks_port, target_port, payload):
    with socket.create_connection(("127.0.0.1", socks_port), timeout=5.0) as ctrl:
        ctrl.settimeout(5.0)
        ctrl.sendall(b"\x05\x01\x00")
        assert ctrl.recv(2) == b"\x05\x00"
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        rep = ctrl.recv(10)
        assert len(rep) == 10 and rep[1] == 0, f"socks5 udp assoc failed: {rep!r}"
        relay_port = struct.unpack("!H", rep[8:10])[0]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.settimeout(5.0)
            pkt = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", target_port) + payload
            u.sendto(pkt, ("127.0.0.1", relay_port))
            resp, _ = u.recvfrom(65535)
            return resp[10:]


def read_rss_kib(pid):
    try:
        with open(f"/proc/{pid}/status", "r") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0


def unix_api_call(sock_path, method, path, body=None):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(5.0)
        addr = ("\0" + sock_path[1:]).encode() if sock_path.startswith("@") else sock_path
        s.connect(addr)
        payload = json.dumps(body).encode() if body is not None else b""
        req = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: localhost\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode() + payload
        s.sendall(req)
        raw = b""
        while True:
            chunk = s.recv(16384)
            if not chunk:
                break
            raw += chunk
    head, _, rbody = raw.partition(b"\r\n\r\n")
    status = int(head.split(b"\r\n", 1)[0].split()[1])
    return status, json.loads(rbody.decode())


def check_smux_read_ahead(client_bin, td, uuid):
    """Two smux frames in one HTTPUpgrade read must not need a third packet."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(4)
        sp = free_port()
        path = os.path.join(td, "smux-read-ahead.json")
        outbound = {
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": listener.getsockname()[1],
                                    "users": [{"id": uuid}]}]},
            "streamSettings": {"network": "httpupgrade", "security": "none"},
            "multiplex": {"enabled": True, "protocol": "smux"},
        }
        with open(path, "w") as f:
            json.dump({"outbounds": [outbound]}, f)
        cli = subprocess.Popen([client_bin, "run", "-c", path, "-l", f"127.0.0.1:{sp}", "-q"])
        try:
            wait_port(sp)
            with socket.create_connection(("127.0.0.1", sp), timeout=4) as app:
                app.sendall(b"\x05\x01\x00")
                assert app.recv(2, socket.MSG_WAITALL) == b"\x05\x00"
                app.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50")
                assert app.recv(10, socket.MSG_WAITALL)[:2] == b"\x05\x00"
                with listener.accept()[0] as peer, peer.makefile("rb") as reader:
                    peer.settimeout(4)
                    while reader.readline() not in (b"\r\n", b""):
                        pass
                    peer.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                                 b"Upgrade: websocket\r\n\r\n")
                    # VLESS domain request, sing-mux session header, then smux SYN.
                    header = reader.read(23)
                    assert header[21] == 2
                    reader.read(header[22] + 2)
                    ver, cmd, _, sid = struct.unpack("<BBHI", reader.read(8))
                    assert (ver, cmd) == (2, 0)
                    # Batch the VLESS reply, stream status and server greeting.
                    status = struct.pack("<BBHI", 2, 2, 1, sid) + b"\0"
                    greeting = struct.pack("<BBHI", 2, 2, 5, sid) + b"hello"
                    peer.sendall(b"\0\0" + status + greeting)
                    assert app.recv(5, socket.MSG_WAITALL) == b"hello"
        finally:
            cli.terminate()
            cli.wait(timeout=5)


def main():
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <nekocore> <nekoserver>", file=sys.stderr)
        sys.exit(2)
    client_bin, server_bin = sys.argv[1], sys.argv[2]

    # 1. Test keygen
    kg = subprocess.check_output([server_bin, "keygen"], text=True)
    kv = dict(line.split(":", 1) for line in kg.strip().splitlines())
    priv = kv["PrivateKey"].strip()
    pub = kv["PublicKey"].strip()
    uuid = kv["UUID"].strip()
    short_id = kv["ShortId"].strip()
    assert len(priv) == 43 and len(pub) == 43 and len(uuid) == 36 and len(short_id) == 16
    print(f"  keygen: OK (pub={pub[:10]}... sid={short_id})")

    # 1b. Test vlessenc keygen (X25519 + ML-KEM-768 PQ pairs)
    ve_out = subprocess.check_output([server_bin, "vlessenc"], text=True)
    ve_decs, ve_encs = [], []
    for line in ve_out.splitlines():
        if line.startswith('"decryption": "'):
            ve_decs.append(line.split('"')[3])
        elif line.startswith('"encryption": "'):
            ve_encs.append(line.split('"')[3])
    assert len(ve_decs) == 2 and len(ve_encs) == 2, f"unexpected vlessenc output: {ve_out}"
    # Use fast custom padding (100-64-128) and random mode for CI speed & XorConn coverage
    venc_x_dec = ve_decs[0].replace(".native.600s.", ".random.600s.100-64-128.")
    venc_x_enc = ve_encs[0].replace(".native.0rtt.", ".random.0rtt.100-64-128.")
    venc_pq_dec = ve_decs[1].replace(".native.600s.", ".random.600s.100-64-128.")
    venc_pq_enc = ve_encs[1].replace(".native.0rtt.", ".random.0rtt.100-64-128.")
    print("  vlessenc keygen (X25519 + ML-KEM-768): OK")

    tcp_echo = TcpEchoServer()
    banner = TcpEchoServer(b"ready\r\n")
    udp_echo = UdpEchoServer()
    fb_dest = MockFallbackDest()
    tcp_echo.start()
    banner.start()
    udp_echo.start()
    fb_dest.start()

    p_reality = free_port()
    p_tls_xhttp = free_port()
    p_xhttp_h1 = free_port()
    p_ws = free_port()
    p_hu = free_port()
    p_grpc = free_port()
    p_venc_tcp = free_port()
    p_venc_ws = free_port()
    p_venc_xhttp = free_port()

    with tempfile.TemporaryDirectory() as td:
        cert_path = os.path.join(td, "server.crt")
        key_path = os.path.join(td, "server.key")
        subprocess.check_call(
            [
                "openssl", "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-days", "1",
                "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-keyout", key_path, "-out", cert_path,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        srv_cfg = {
            "inbounds": [
                {
                    "tag": "reality-xhttp",
                    "listen": "127.0.0.1",
                    "port": p_reality,
                    "protocol": "vless",
                    "settings": {"clients": [{"id": uuid, "email": "alice"}]},
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "reality",
                        "xhttpSettings": {"path": "/x"},
                        "realitySettings": {
                            "dest": f"127.0.0.1:{fb_dest.port}",
                            "serverNames": ["example.com"],
                            "privateKey": priv,
                            "shortIds": [short_id],
                            "maxTimeDiff": 60000,
                        },
                    },
                },
                {
                    "tag": "tls-xhttp",
                    "listen": "127.0.0.1",
                    "port": p_tls_xhttp,
                    "protocol": "vless",
                    "settings": {"clients": [{"id": uuid}]},
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "tls",
                        "xhttpSettings": {"path": "/tls"},
                        "tlsSettings": {
                            "certificates": [
                                {"certificateFile": cert_path, "keyFile": key_path}
                            ]
                        },
                    },
                },
                {
                    "tag": "xhttp-plain",
                    "listen": "127.0.0.1",
                    "port": p_xhttp_h1,
                    "protocol": "vless",
                    "settings": {"clients": [{"id": uuid}]},
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "none",
                        "xhttpSettings": {"path": "/pk"},
                    },
                },
                {
                    "tag": "ws-in",
                    "listen": "127.0.0.1",
                    "port": p_ws,
                    "protocol": "vless",
                    "settings": {"clients": [{"id": uuid}]},
                    "streamSettings": {
                        "network": "ws",
                        "security": "none",
                        "wsSettings": {"path": "/ws"},
                    },
                },
                {
                    "tag": "hu-in",
                    "listen": "127.0.0.1",
                    "port": p_hu,
                    "protocol": "vless",
                    "settings": {"clients": [{"id": uuid}]},
                    "streamSettings": {
                        "network": "httpupgrade",
                        "security": "none",
                        "httpupgradeSettings": {"path": "/hu"},
                    },
                },
                {
                    "tag": "grpc-in",
                    "listen": "127.0.0.1",
                    "port": p_grpc,
                    "protocol": "vless",
                    "settings": {"clients": [{"id": uuid}]},
                    "streamSettings": {
                        "network": "grpc",
                        "security": "none",
                        "grpcSettings": {"serviceName": "NekoSvc"},
                    },
                },
                {
                    "tag": "venc-tcp",
                    "listen": "127.0.0.1",
                    "port": p_venc_tcp,
                    "protocol": "vless",
                    "settings": {"decryption": venc_x_dec, "clients": [{"id": uuid}]},
                    "streamSettings": {"network": "tcp", "security": "none"},
                },
                {
                    "tag": "venc-ws",
                    "listen": "127.0.0.1",
                    "port": p_venc_ws,
                    "protocol": "vless",
                    "settings": {"decryption": venc_pq_dec, "clients": [{"id": uuid}]},
                    "streamSettings": {
                        "network": "ws",
                        "security": "none",
                        "wsSettings": {"path": "/venc-ws"},
                    },
                },
                {
                    "tag": "venc-xhttp",
                    "listen": "127.0.0.1",
                    "port": p_venc_xhttp,
                    "protocol": "vless",
                    "settings": {"decryption": venc_pq_dec, "clients": [{"id": uuid}]},
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "none",
                        "xhttpSettings": {"path": "/venc-xh"},
                    },
                },
            ],
            "routing": {
                "rules": [
                    {"domain": ["full:blocked.local"], "outboundTag": "block"},
                ]
            },
        }
        raw_ports = {security: free_port() for security in ("none", "tls", "reality")}
        for security, port in raw_ports.items():
            stream = {"network": "tcp", "security": security}
            if security == "tls":
                stream["tlsSettings"] = {"certificates": [
                    {"certificateFile": cert_path, "keyFile": key_path}]}
            elif security == "reality":
                stream["realitySettings"] = {
                    "dest": f"127.0.0.1:{fb_dest.port}", "serverNames": ["example.com"],
                    "privateKey": priv, "shortIds": [short_id]}
            srv_cfg["inbounds"].append({
                "tag": "raw-" + security, "listen": "127.0.0.1", "port": port,
                "protocol": "vless", "settings": {"clients": [{"id": uuid}]},
                "streamSettings": stream})
        srv_cfg_path = os.path.join(td, "server.json")
        with open(srv_cfg_path, "w") as f:
            json.dump(srv_cfg, f)

        # 2. Validate -test mode
        subprocess.check_call([server_bin, "-test", "-c", srv_cfg_path], stdout=subprocess.DEVNULL)
        print("  server -test: OK")

        api_sock = os.path.join(td, "nekoserver-api.sock")
        srv = subprocess.Popen(
            [server_bin, "run", "-c", "stdin", "--api-socket", api_sock],
            stdin=subprocess.PIPE,
        )
        srv.stdin.write(json.dumps(srv_cfg).encode())
        srv.stdin.close()
        try:
            for p in (p_reality, p_tls_xhttp, p_xhttp_h1, p_ws, p_hu, p_grpc,
                      p_venc_tcp, p_venc_ws, p_venc_xhttp, *raw_ports.values()):
                wait_port(p)
            idle_rss = read_rss_kib(srv.pid)

            # 2b. Verify Unix-socket Control API: sys/stats, dynamic addUser, removeUser
            st, sys_stats = unix_api_call(api_sock, "GET", "/sys/stats")
            assert st == 200 and sys_stats["alloc"] > 0 and sys_stats["numGoroutine"] >= 1
            print(f"  control API /sys/stats: OK (alloc={sys_stats['alloc']/1024/1024:.2f} MiB)")

            # 3. Test REALITY active-probe fallback (raw non-REALITY bytes -> mock dest!)
            with socket.create_connection(("127.0.0.1", p_reality), timeout=5.0) as probe:
                probe.settimeout(5.0)
                probe.sendall(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
                expected = b"FALLBACK-OK:GET / HTTP/1.1\r\n"
                with probe.makefile("rb") as reader:
                    resp = reader.read(len(expected))
                assert resp == expected, f"fallback failed: {resp!r}"
            print("  REALITY active-probe fallback: OK")

            def run_client_case(name, outbound, check_udp=True, check_block=False,
                            extra_args=None, parallel=1, expect_reject=False, server_first=False):
                sp = free_port()
                ccfg = {
                    "inbounds": [
                        {
                            "listen": "127.0.0.1",
                            "port": sp,
                            "protocol": "socks",
                            "settings": {"udp": True},
                        }
                    ],
                    "outbounds": [outbound],
                }
                cpath = os.path.join(td, f"client_{name}.json")
                with open(cpath, "w") as f:
                    json.dump(ccfg, f)
                cmd = [client_bin, "run", "-c", cpath, "-q"] + (extra_args or [])
                cli = subprocess.Popen(cmd)
                try:
                    wait_port(sp)
                    if expect_reject:
                        try:
                            got = socks5_tcp_echo(sp, "127.0.0.1", tcp_echo.port, b"denied")
                        except (ConnectionResetError, BrokenPipeError, AssertionError):
                            got = b""
                        assert got == b"", f"expected reject for {name}, got {got!r}"
                        print(f"  {name} (rejected): OK")
                        return
                    if parallel > 1:
                        errs = []
                        def worker(idx):
                            try:
                                msg = (f"mux-{idx}-" * 256).encode()
                                got = socks5_tcp_echo(sp, "127.0.0.1", tcp_echo.port, msg)
                                assert got == msg, f"mux {idx} mismatch"
                            except Exception as exc:
                                errs.append(exc)
                        threads = [threading.Thread(target=worker, args=(i,)) for i in range(parallel)]
                        for t in threads:
                            t.start()
                        for t in threads:
                            t.join()
                        assert not errs, f"{name} parallel errors: {errs}"
                    else:
                        msg = (f"hello-{name}-" * 512).encode()
                        echo = banner if server_first else tcp_echo
                        got = socks5_tcp_echo(sp, "127.0.0.1", echo.port, msg, echo.greeting)
                        assert got == msg, f"{name} TCP mismatch ({len(got)} vs {len(msg)})"
                    if check_udp:
                        umsg = f"udp-{name}-payload-12345".encode()
                        ugot = socks5_udp_echo(sp, udp_echo.port, umsg)
                        assert ugot == umsg, f"{name} UDP mismatch: {ugot!r}"
                    if check_block:
                        got_blk = socks5_tcp_echo(sp, "blocked.local", tcp_echo.port, b"ping")
                        assert got_blk == b"", f"expected blocked.local to close, got {got_blk!r}"
                    extra = f"x{parallel} mux" if parallel > 1 else "TCP"
                    print(f"  {name} ({extra}{'+UDP' if check_udp else ''}{'+block' if check_block else ''}): OK")
                finally:
                    cli.terminate()
                    cli.wait(timeout=5)

            for security, port in raw_ports.items():
                stream = {"network": "tcp" if security == "none" else "raw",
                          "security": security}
                if security == "tls":
                    stream["tlsSettings"] = {"serverName": "localhost"}
                    stream["sockopt"] = {"tls_fragment": "record"}
                elif security == "reality":
                    stream["realitySettings"] = {
                        "serverName": "example.com", "publicKey": pub, "shortId": short_id}
                run_client_case("raw-" + security, {
                    "protocol": "vless", "settings": {"vnext": [{
                        "address": "127.0.0.1", "port": port, "users": [{"id": uuid}]}]},
                    "streamSettings": stream,
                }, extra_args=["--ca", cert_path] if security == "tls" else [], server_first=True)

            # 3a. Multi-target VLESS XUDP (cmd=3 Cone NAT) over plain TCP (non-Vision)
            def _xrx(sock, n):
                out = bytearray()
                while len(out) < n:
                    chunk = sock.recv(n - len(out))
                    assert chunk, f"xudp short read {len(out)}/{n}"
                    out.extend(chunk)
                return bytes(out)

            udp_echo2 = UdpEchoServer()
            udp_echo2.start()
            try:
                uuid_bytes = bytes.fromhex(uuid.replace("-", ""))
                sid = 0x4242
                with socket.create_connection(("127.0.0.1", raw_ports["none"]), timeout=5) as xs:
                    xs.settimeout(5)
                    # VLESS header: ver=0, uuid(16), addons=0, cmd=3 (MUX/XUDP)
                    xs.sendall(b"\x00" + uuid_bytes + b"\x00\x03")
                    # XUDP New (status=1, opt=1, net=2, port1, IPv4 127.0.0.1, 8B GlobalID) + payload1
                    m1 = struct.pack("!HBBBHB", sid, 1, 1, 2, udp_echo.port, 1) + socket.inet_aton("127.0.0.1") + b"\x11\x22\x33\x44\x55\x66\x77\x88"
                    p1 = b"xudp-target-one"
                    xs.sendall(struct.pack("!H", len(m1)) + m1 + struct.pack("!H", len(p1)) + p1)
                    # Expect VLESS ok {0,0}
                    assert _xrx(xs, 2) == b"\x00\x00"
                    # Expect XUDP Keep reply with sid and source 127.0.0.1:udp_echo.port
                    rmlen = struct.unpack("!H", _xrx(xs, 2))[0]
                    rmeta = _xrx(xs, rmlen)
                    rsid, rstat, ropt = struct.unpack("!HBB", rmeta[:4])
                    assert rsid == sid and rstat == 2 and (ropt & 1) == 1
                    assert rmeta[4] == 2 and struct.unpack("!H", rmeta[5:7])[0] == udp_echo.port
                    assert rmeta[7] == 1 and socket.inet_ntoa(rmeta[8:12]) == "127.0.0.1"
                    rplen = struct.unpack("!H", _xrx(xs, 2))[0]
                    assert _xrx(xs, rplen) == p1
                    # Send XUDP KeepAlive (status=4, opt=0) + Keep to SECOND UDP echo port (Cone NAT)
                    ka = struct.pack("!HBB", sid, 4, 0)
                    xs.sendall(struct.pack("!H", len(ka)) + ka)
                    m2 = struct.pack("!HBBBHB", sid, 2, 1, 2, udp_echo2.port, 1) + socket.inet_aton("127.0.0.1")
                    p2 = b"xudp-target-two-cone"
                    xs.sendall(struct.pack("!H", len(m2)) + m2 + struct.pack("!H", len(p2)) + p2)
                    rmlen2 = struct.unpack("!H", _xrx(xs, 2))[0]
                    rmeta2 = _xrx(xs, rmlen2)
                    rsid2, rstat2, ropt2 = struct.unpack("!HBB", rmeta2[:4])
                    assert rsid2 == sid and rstat2 == 2 and (ropt2 & 1) == 1
                    assert rmeta2[4] == 2 and struct.unpack("!H", rmeta2[5:7])[0] == udp_echo2.port
                    rplen2 = struct.unpack("!H", _xrx(xs, 2))[0]
                    assert _xrx(xs, rplen2) == p2
                    # Send XUDP End (status=3, opt=0)
                    endf = struct.pack("!HBB", sid, 3, 0)
                    xs.sendall(struct.pack("!H", len(endf)) + endf)
                print("  vless-xudp (cmd=3 multi-target Cone NAT + KeepAlive): OK")
            finally:
                udp_echo2.stop()

            # 3b. XTLS-Vision (TLS 1.3 & REALITY): TCP + server-first banner + XUDP + inner TLS 1.3 direct splice
            import ssl as _ssl
            class Tls13EchoServer(threading.Thread):
                def __init__(self, cert, key):
                    super().__init__(daemon=True)
                    self.ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
                    self.ctx.minimum_version = _ssl.TLSVersion.TLSv1_3
                    self.ctx.load_cert_chain(cert, key)
                    self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    self.sock.bind(("127.0.0.1", 0))
                    self.sock.listen(16)
                    self.port = self.sock.getsockname()[1]
                    self.running = True

                def run(self):
                    self.sock.settimeout(0.2)
                    while self.running:
                        try:
                            c, _ = self.sock.accept()
                        except socket.timeout:
                            continue
                        except OSError:
                            break
                        threading.Thread(target=self._serve, args=(c,), daemon=True).start()

                def _serve(self, c):
                    try:
                        with self.ctx.wrap_socket(c, server_side=True) as sc:
                            while True:
                                d = sc.recv(16384)
                                if not d:
                                    break
                                sc.sendall(d)
                    except OSError:
                        c.close()

                def stop(self):
                    self.running = False
                    self.sock.close()

            inner_tls_echo = Tls13EchoServer(cert_path, key_path)
            inner_tls_echo.start()
            try:
                for security in ("tls", "reality"):
                    port = raw_ports[security]
                    stream = {"network": "tcp", "security": security}
                    if security == "tls":
                        stream["tlsSettings"] = {"serverName": "localhost"}
                    else:
                        stream["realitySettings"] = {
                            "serverName": "example.com", "publicKey": pub, "shortId": short_id,
                            "noPq": True,
                        }
                    vision_ob = {
                        "protocol": "vless",
                        "settings": {"vnext": [{
                            "address": "127.0.0.1", "port": port,
                            "users": [{"id": uuid, "flow": "xtls-rprx-vision"}],
                        }]},
                        "streamSettings": stream,
                    }
                    extra = ["--ca", cert_path] if security == "tls" else ["--tls-record-fragment"]
                    run_client_case("vision-" + security, vision_ob, check_udp=True,
                                    extra_args=extra, server_first=True)

                    # Inner TLS 1.3 through Vision (triggers CommandPaddingDirect raw TCP splice!)
                    vsp = free_port()
                    vcpath = os.path.join(td, f"client_vision_tls13_{security}.json")
                    with open(vcpath, "w") as f:
                        json.dump({
                            "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": vsp,
                                          "protocol": "socks"}],
                            "outbounds": [vision_ob],
                        }, f)
                    vcli = subprocess.Popen([client_bin, "run", "-c", vcpath, "-q"] + extra)
                    try:
                        wait_port(vsp)
                        with socket.create_connection(("127.0.0.1", vsp), timeout=5) as s:
                            s.sendall(b"\x05\x01\x00")
                            assert s.recv(2) == b"\x05\x00"
                            s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") +
                                      struct.pack("!H", inner_tls_echo.port))
                            rep = s.recv(10)
                            assert len(rep) == 10 and rep[1] == 0
                            cctx = _ssl.create_default_context(cafile=cert_path)
                            cctx.minimum_version = _ssl.TLSVersion.TLSv1_3
                            with cctx.wrap_socket(s, server_hostname="localhost") as ts:
                                payload = (f"vision-tls13-direct-{security}-" * 2048).encode()
                                ts.sendall(payload)
                                got = bytearray()
                                while len(got) < len(payload):
                                    chunk = ts.recv(16384)
                                    assert chunk, f"short inner TLS read ({len(got)}/{len(payload)})"
                                    got.extend(chunk)
                                assert bytes(got) == payload
                        print(f"  vision-{security} (inner TLS 1.3 direct splice {len(payload)}B): OK")
                    finally:
                        vcli.terminate()
                        vcli.wait(timeout=5)
            finally:
                inner_tls_echo.stop()

            check_smux_read_ahead(client_bin, td, uuid)
            # 3c. sing-mux (smux v2) over REALITY TCP (unpadded + 16-op padded), WS, HTTPUpgrade, plain TCP
            run_client_case(
                "smux-reality",
                {
                    "protocol": "vless",
                    "settings": {"vnext": [{
                        "address": "127.0.0.1", "port": raw_ports["reality"],
                        "users": [{"id": uuid}],
                    }]},
                    "streamSettings": {
                        "network": "tcp", "security": "reality",
                        "realitySettings": {
                            "serverName": "example.com", "publicKey": pub, "shortId": short_id,
                        },
                    },
                    "multiplex": {"enabled": True, "protocol": "smux", "padding": False,
                                  "max_connections": 2, "max_streams": 32},
                },
                check_udp=True,
                check_block=True,
                parallel=20,
                server_first=True,
            )
            run_client_case(
                "smux-reality-padded",
                {
                    "protocol": "vless",
                    "settings": {"vnext": [{
                        "address": "127.0.0.1", "port": raw_ports["reality"],
                        "users": [{"id": uuid}],
                    }]},
                    "streamSettings": {
                        "network": "tcp", "security": "reality",
                        "realitySettings": {
                            "serverName": "example.com", "publicKey": pub, "shortId": short_id,
                        },
                    },
                    "multiplex": {"enabled": True, "protocol": "smux", "padding": True},
                },
                check_udp=True,
                check_block=True,
                parallel=10,
                server_first=True,
            )
            run_client_case(
                "smux-ws-padded",
                {
                    "protocol": "vless",
                    "settings": {"vnext": [{
                        "address": "127.0.0.1", "port": p_ws, "users": [{"id": uuid}],
                    }]},
                    "streamSettings": {
                        "network": "ws", "security": "none",
                        "wsSettings": {"path": "/ws", "host": "ws.local"},
                    },
                },
                check_udp=True,
                parallel=8,
                extra_args=["--smux-padding"],
            )
            run_client_case(
                "smux-httpupgrade",
                {
                    "protocol": "vless",
                    "settings": {"vnext": [{
                        "address": "127.0.0.1", "port": p_hu, "users": [{"id": uuid}],
                    }]},
                    "streamSettings": {
                        "network": "httpupgrade", "security": "none",
                        "httpupgradeSettings": {"path": "/hu", "host": "hu.local"},
                    },
                },
                check_udp=True,
                parallel=8,
                extra_args=["--smux"],
            )

            # 4. REALITY + XHTTP stream-one (20 concurrent muxed streams + UDP + server block rule)
            run_client_case(
                "reality-xhttp-stream-one",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {"address": "127.0.0.1", "port": p_reality, "users": [{"id": uuid}]}
                        ]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "reality",
                        "xhttpSettings": {"path": "/x", "mode": "stream-one"},
                        "realitySettings": {
                            "serverName": "example.com",
                            "publicKey": pub,
                            "shortId": short_id,
                        },
                    },
                },
                check_udp=True,
                check_block=True,
                parallel=20,
            )

            # 5. Unauthorized UUID rejected cleanly
            run_client_case(
                "wrong-uuid",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {
                                "address": "127.0.0.1",
                                "port": p_reality,
                                "users": [{"id": "00000000-0000-0000-0000-000000000000"}],
                            }
                        ]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "reality",
                        "xhttpSettings": {"path": "/x", "mode": "stream-one"},
                        "realitySettings": {
                            "serverName": "example.com",
                            "publicKey": pub,
                            "shortId": short_id,
                        },
                    },
                },
                expect_reject=True,
            )

            # 6. Standard TLS (with --ca verification + maxVersion 1.2 + Lumia 720 UA!) + XHTTP
            run_client_case(
                "tls12-xhttp-lumia",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {"address": "127.0.0.1", "port": p_tls_xhttp, "users": [{"id": uuid}]}
                        ]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "tls",
                        "xhttpSettings": {
                            "path": "/tls",
                            "mode": "packet-up",
                            "headers": {
                                "User-Agent": "Mozilla/5.0 (Windows Phone 10.0; Android 6.0.1; NOKIA; Lumia 720) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/52.0.2743.116 Mobile Safari/537.36 Edge/15.15254"
                            },
                        },
                        "tlsSettings": {
                            "serverName": "localhost",
                            "alpn": ["h2"],
                            "maxVersion": "1.2",
                        },
                    },
                },
                check_udp=True,
                extra_args=["--ca", cert_path],
            )

            run_client_case(
                "reality-xhttp-stream-up",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {"address": "127.0.0.1", "port": p_reality, "users": [{"id": uuid}]}
                        ]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "reality",
                        "xhttpSettings": {"path": "/x", "mode": "stream-up"},
                        "realitySettings": {
                            "serverName": "example.com",
                            "publicKey": pub,
                            "shortId": short_id,
                        },
                    },
                },
                check_udp=True,
            )

            # 7. REALITY + XHTTP packet-up (H2)
            run_client_case(
                "reality-xhttp-packet-up-h2",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {"address": "127.0.0.1", "port": p_reality, "users": [{"id": uuid}]}
                        ]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "reality",
                        "xhttpSettings": {"path": "/x", "mode": "packet-up"},
                        "realitySettings": {
                            "serverName": "example.com",
                            "publicKey": pub,
                            "shortId": short_id,
                        },
                    },
                },
                check_udp=True,
            )

            # 6. Plain XHTTP packet-up (HTTP/1.1)
            run_client_case(
                "xhttp-packet-up-h1",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {"address": "127.0.0.1", "port": p_xhttp_h1, "users": [{"id": uuid}]}
                        ]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "none",
                        "xhttpSettings": {"path": "/pk", "mode": "packet-up"},
                    },
                },
                check_udp=True,
            )

            # 7. WebSocket
            run_client_case(
                "ws",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{"address": "127.0.0.1", "port": p_ws, "users": [{"id": uuid}]}]
                    },
                    "streamSettings": {
                        "network": "ws",
                        "security": "none",
                        "wsSettings": {"path": "/ws"},
                    },
                },
                check_udp=True,
            )

            # 8. HTTPUpgrade
            run_client_case(
                "httpupgrade",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{"address": "127.0.0.1", "port": p_hu, "users": [{"id": uuid}]}]
                    },
                    "streamSettings": {
                        "network": "httpupgrade",
                        "security": "none",
                        "httpupgradeSettings": {"path": "/hu"},
                    },
                },
                check_udp=True,
            )

            # 9. gRPC
            run_client_case(
                "grpc",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{"address": "127.0.0.1", "port": p_grpc, "users": [{"id": uuid}]}]
                    },
                    "streamSettings": {
                        "network": "grpc",
                        "security": "none",
                        "grpcSettings": {"serviceName": "NekoSvc"},
                    },
                },
                check_udp=True,
            )

            # 9b. VLESS Encryption (mlkem768x25519plus random + 0-RTT) over TCP, WS+smux, XHTTP
            run_client_case(
                "vless-enc-tcp-x25519",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "127.0.0.1",
                            "port": p_venc_tcp,
                            "users": [{"id": uuid, "encryption": venc_x_enc}],
                        }]
                    },
                    "streamSettings": {"network": "tcp", "security": "none"},
                },
                check_udp=True,
                parallel=6,
                server_first=True,
            )
            run_client_case(
                "vless-enc-ws-pq-smux",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "127.0.0.1",
                            "port": p_venc_ws,
                            "users": [{"id": uuid, "encryption": venc_pq_enc}],
                        }]
                    },
                    "streamSettings": {
                        "network": "ws",
                        "security": "none",
                        "wsSettings": {"path": "/venc-ws"},
                    },
                    "multiplex": {"enabled": True, "protocol": "smux", "padding": True},
                },
                check_udp=True,
                parallel=6,
            )
            run_client_case(
                "vless-enc-xhttp-pq",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "127.0.0.1",
                            "port": p_venc_xhttp,
                            "users": [{"id": uuid, "encryption": venc_pq_enc}],
                        }]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "none",
                        "xhttpSettings": {"path": "/venc-xh", "mode": "packet-up"},
                    },
                },
                check_udp=True,
            )
            # Wrong encryption key rejected
            run_client_case(
                "vless-enc-wrong-key",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "127.0.0.1",
                            "port": p_venc_tcp,
                            "users": [{"id": uuid, "encryption": venc_pq_enc}],
                        }]
                    },
                    "streamSettings": {"network": "tcp", "security": "none"},
                },
                expect_reject=True,
            )

            # 10. Dynamic user add/remove + per-user / inbound / outbound stats via Control API
            dyn_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            st, res = unix_api_call(
                api_sock,
                "POST",
                "/handler/users/add",
                {"users": [{"tag": "reality-xhttp", "username": "bob", "uuid": dyn_uuid}]},
            )
            assert st == 200 and res["added"] == 1
            run_client_case(
                "dynamic-user-bob",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {"address": "127.0.0.1", "port": p_reality, "users": [{"id": dyn_uuid}]}
                        ]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "reality",
                        "xhttpSettings": {"path": "/x", "mode": "stream-one"},
                        "realitySettings": {
                            "serverName": "example.com",
                            "publicKey": pub,
                            "shortId": short_id,
                        },
                    },
                },
                check_udp=False,
            )
            st, ustats = unix_api_call(api_sock, "GET", "/stats/users?reset=true")
            assert st == 200
            by_user = {u["username"]: u for u in ustats["users"]}
            assert "alice" in by_user and by_user["alice"]["uplink"] > 0 and by_user["alice"]["downlink"] > 0
            assert "bob" in by_user and by_user["bob"]["uplink"] > 0 and by_user["bob"]["downlink"] > 0

            st, istats = unix_api_call(api_sock, "GET", "/stats/inbounds")
            assert st == 200 and any(i["inbound"] == "reality-xhttp" and i["uplink"] > 0 for i in istats["inbounds"])
            st, ostats = unix_api_call(api_sock, "GET", "/stats/outbounds")
            assert st == 200 and any(o["outbound"] == "direct" and o["downlink"] > 0 for o in ostats["outbounds"])
            st, bob_ip = unix_api_call(api_sock, "GET", "/stats/online/bob")
            assert st == 200 and "127.0.0.1" in bob_ip["ips"]

            # Remove bob dynamically and verify rejection
            st, rem = unix_api_call(
                api_sock,
                "POST",
                "/handler/users/remove",
                {"users": [{"tag": "reality-xhttp", "username": "bob"}]},
            )
            assert st == 200 and rem["removed"] == 1
            run_client_case(
                "dynamic-user-bob-removed",
                {
                    "protocol": "vless",
                    "settings": {
                        "vnext": [
                            {"address": "127.0.0.1", "port": p_reality, "users": [{"id": dyn_uuid}]}
                        ]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "reality",
                        "xhttpSettings": {"path": "/x", "mode": "stream-one"},
                        "realitySettings": {
                            "serverName": "example.com",
                            "publicKey": pub,
                            "shortId": short_id,
                        },
                    },
                },
                expect_reject=True,
            )
            print("  control API (dynamic add/remove + user/inbound/outbound/online stats): OK")

            peak_rss = read_rss_kib(srv.pid)
            print(f"  nekoserver RSS: idle={idle_rss/1024:.2f} MiB, post-test={peak_rss/1024:.2f} MiB")

            # 12. 2-hop VLESS outbound chaining + leastPing balancer dead-node failover
            # Edge nekoserver routes via bridge_balancer [DEAD_BRIDGE, LIVE_XHTTP_PACKET_UP_H2]
            # -> main nekoserver (p_tls_xhttp) -> tcp_echo + udp_echo!
            p_edge = free_port()
            p_dead = free_port()
            edge_cfg = {
                "inbounds": [
                    {
                        "tag": "edge-in",
                        "listen": "127.0.0.1",
                        "port": p_edge,
                        "protocol": "vless",
                        "settings": {"clients": [{"id": uuid, "email": "edge-user"}]},
                        "streamSettings": {
                            "network": "xhttp",
                            "security": "none",
                            "xhttpSettings": {"path": "/edge"},
                        },
                    }
                ],
                "outbounds": [
                    {"tag": "DIRECT", "protocol": "freedom"},
                    {
                        "tag": "BRIDGE_DEAD",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [{"address": "127.0.0.1", "port": p_dead, "users": [{"id": uuid}]}]
                        },
                        "streamSettings": {
                            "network": "xhttp",
                            "security": "tls",
                            "tlsSettings": {"alpn": ["h2"], "serverName": "localhost", "allowInsecure": True},
                            "xhttpSettings": {"mode": "packet-up", "path": "/tls"},
                        },
                    },
                    {
                        "tag": "BRIDGE_LIVE",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [{"address": "127.0.0.1", "port": p_tls_xhttp, "users": [{"id": uuid}]}]
                        },
                        "streamSettings": {
                            "network": "xhttp",
                            "security": "tls",
                            "tlsSettings": {"alpn": ["h2"], "serverName": "localhost", "allowInsecure": True},
                            "xhttpSettings": {
                                "mode": "packet-up",
                                "host": "localhost",
                                "path": "/tls",
                                "headers": {"User-Agent": "BridgeTest/1.0"},
                            },
                        },
                    },
                ],
                "routing": {
                    "balancers": [
                        {
                            "tag": "bridge_balancer",
                            "selector": ["BRIDGE_DEAD", "BRIDGE_LIVE"],
                            "strategy": {"type": "leastPing"},
                            "fallbackTag": "BRIDGE_DEAD",
                        }
                    ],
                    "rules": [
                        {"type": "field", "network": "tcp,udp", "balancerTag": "bridge_balancer"}
                    ],
                },
            }
            edge_api = os.path.join(td, "edge-api.sock")
            edge_srv = subprocess.Popen(
                [server_bin, "run", "-c", "stdin", "--api-socket", edge_api],
                stdin=subprocess.PIPE,
            )
            edge_srv.stdin.write(json.dumps(edge_cfg).encode())
            edge_srv.stdin.close()
            try:
                wait_port(p_edge)
                run_client_case(
                    "vless-chain-balancer-failover",
                    {
                        "protocol": "vless",
                        "settings": {
                            "vnext": [{"address": "127.0.0.1", "port": p_edge, "users": [{"id": uuid}]}]
                        },
                        "streamSettings": {
                            "network": "xhttp",
                            "security": "none",
                            "xhttpSettings": {"path": "/edge", "mode": "packet-up"},
                        },
                    },
                    check_udp=True,
                )
                st, e_ostats = unix_api_call(edge_api, "GET", "/stats/outbounds")
                assert st == 200 and any(
                    o["outbound"] == "BRIDGE_LIVE" and o["uplink"] > 0 and o["downlink"] > 0
                    for o in e_ostats["outbounds"]
                ), f"expected BRIDGE_LIVE traffic, got {e_ostats}"
                print("  2-hop VLESS chain + balancer failover stats (BRIDGE_LIVE): OK")
            finally:
                edge_srv.terminate()
                edge_srv.wait(timeout=5)
        finally:
            srv.terminate()
            srv.wait(timeout=5)
            tcp_echo.stop()
            banner.stop()
            udp_echo.stop()
            fb_dest.stop()

    print("All nekocore <-> nekoserver integration tests passed!")


if __name__ == "__main__":
    main()
