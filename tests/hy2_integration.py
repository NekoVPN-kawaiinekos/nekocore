# SPDX-License-Identifier: MPL-2.0
"""Hysteria 2 interop with a local sing-box or nekoserver. All sockets use loopback."""
import concurrent.futures
import errno
import json
import os
from pathlib import Path
import selectors
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

from reality_integration import Echo, LOCAL, bench_streams, connect, process, transfer


def wait_udp(peer, port):
    for _ in range(120):
        assert peer.poll() is None, "sing-box stopped"
        with socket.socket(type=socket.SOCK_DGRAM) as probe:
            try:
                probe.bind((LOCAL, port))
            except OSError as exc:
                if exc.errno == errno.EADDRINUSE:
                    return
                raise
        time.sleep(0.05)
    raise RuntimeError("Hysteria 2 listener did not start")


class DatagramEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


def udp_transfer(proc, proxy_port, dest_port):
    with connect(proc, proxy_port) as control, socket.socket(type=socket.SOCK_DGRAM) as sock:
        control.sendall(b"\5\1\0")
        assert control.recv(2) == b"\5\0"
        control.sendall(b"\5\3\0\1" + bytes(6))
        reply = control.recv(10)
        assert reply[:4] == b"\5\0\0\1", reply
        proxy = (LOCAL, int.from_bytes(reply[-2:], "big"))
        sock.settimeout(4)
        head = b"\0\0\0\1" + socket.inet_aton(LOCAL) + struct.pack("!H", dest_port)
        for size in (32, 1400, 3000, 7):
            packet = head + os.urandom(size)
            sock.sendto(packet, proxy)
            assert sock.recv(4096) == packet, size


def reject(proc, port, dest):
    with connect(proc, port) as sock:
        sock.sendall(f"CONNECT {LOCAL}:{dest} HTTP/1.1\r\n\r\n".encode())
        reader = sock.makefile("rb")
        assert reader.readline().startswith(b"HTTP/1.1 200 ")
        assert reader.readline() == b"\r\n"
        sock.sendall(b"must not echo")
        try:
            assert reader.read(1) == b""
        except ConnectionResetError:
            pass
        reader.close()
        assert proc.poll() is None


def half_close(proc, http, body, drain_first=False):
    """Wait for the upload FIN at the destination before sending any reply."""
    with socket.socket() as dest, connect(proc, http) as sock, sock.makefile("rb") as reader:
        dest.bind((LOCAL, 0))
        dest.listen(1)
        dest.settimeout(4)
        sock.sendall(f"CONNECT {LOCAL}:{dest.getsockname()[1]} HTTP/1.1\r\n\r\n".encode())
        assert reader.readline().startswith(b"HTTP/1.1 200 ")
        assert reader.readline() == b"\r\n"
        sock.sendall(body)
        if not drain_first:
            sock.shutdown(socket.SHUT_WR)
        with dest.accept()[0] as peer, peer.makefile("rb") as upload:
            peer.settimeout(4)
            assert upload.read(len(body)) == body
            if drain_first:
                # All data has already reached the peer. FIN needs its own frame.
                sock.shutdown(socket.SHUT_WR)
            assert upload.read(1) == b""
            peer.sendall(b"reply:" + body)
        assert reader.read() == b"reply:" + body


def run(binary, path, server_bin=None):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", "test.key", "-out", "test.pem"], cwd=path, check=True,
                   stderr=subprocess.PIPE)
    addr = (LOCAL, 0)
    with socketserver.ThreadingTCPServer(addr, Echo) as tcp, socketserver.UDPServer(addr, DatagramEcho) as udp:
        for listener in (tcp, udp):
            threading.Thread(target=listener.serve_forever, daemon=True).start()
        with socket.socket(type=socket.SOCK_DGRAM) as a, socket.socket() as b, socket.socket() as d:
            for sock in (a, b, d):
                sock.bind(addr)
            port, http, socks = (sock.getsockname()[1] for sock in (a, b, d))
        password = "test+pass:word"
        if server_bin:
            server = {"inbounds": [
                {"protocol": "hysteria", "listen": LOCAL, "port": port,
                 "settings": {"clients": [{"auth": password}]},
                 "streamSettings": {"security": "tls", "tlsSettings": {
                     "certificateFile": "test.pem", "keyFile": "test.key"}}}],
                "outbounds": [{"protocol": "freedom"}]}
        else:
            server = {"log": {"disabled": True}, "inbounds": [
                {"type": "hysteria2", "listen": LOCAL, "listen_port": port,
                 "users": [{"name": "local", "password": password}],
                 "tls": {"enabled": True, "certificate_path": "test.pem", "key_path": "test.key"}}]}
        (path / "server.json").write_text(json.dumps(server))
        peer_bin = server_bin or os.environ.get("SING_BOX", "sing-box")
        with process([peer_bin, "run", "-c", "server.json"], path) as peer:
            wait_udp(peer, port)
            for case in ("valid", "password", "hostname", "untrusted"):
                stream = {"network": "hysteria", "security": "tls",
                          "hysteriaSettings": {"version": 2, "auth": "wrong" if case == "password" else password},
                          "tlsSettings": {"serverName": "invalid.test" if case == "hostname" else "localhost"}}
                client = {"inbounds": [
                    {"listen": LOCAL, "port": http, "protocol": "http"},
                    {"listen": LOCAL, "port": socks, "protocol": "socks", "settings": {"udp": True}}],
                    "outbounds": [{"protocol": "hysteria", "streamSettings": stream,
                                   "settings": {"address": LOCAL, "port": port, "version": 2}}]}
                (path / "client.json").write_text(json.dumps(client))
                args = [binary, "run", "-c", "client.json", "-v"]
                if server_bin:
                    args.extend(["--max-conns", "12"])  # Exercise the 32 KiB upload ring.
                if case != "untrusted":
                    args.extend(["--ca", "test.pem"])
                with process(args, path) as proc:
                    if case == "valid":
                        if server_bin:
                            half_close(proc, http, b"tcp-echo")
                            half_close(proc, http, b"")
                            half_close(proc, http, b"already sent", drain_first=True)
                            half_close(proc, http, os.urandom(96 * 1024 + 17))
                            print("hy2 TCP half-close ok", flush=True)
                        with concurrent.futures.ThreadPoolExecutor(4) as pool:
                            jobs = [pool.submit(transfer, proc, http, tcp.server_address[1]) for _ in range(3)]
                            jobs.append(pool.submit(udp_transfer, proc, socks, udp.server_address[1]))
                            for job in jobs:
                                job.result()
                        bench_streams(proc, http, tcp.server_address[1], "Hy2")
                        # Shutdown must release both idle local sockets and
                        # active streams before destroying their shared QUIC state.
                        with connect(proc, http) as active, connect(proc, socks) as idle:
                            active.sendall(f"CONNECT {LOCAL}:{tcp.server_address[1]} HTTP/1.1\r\n\r\n".encode())
                            assert active.recv(256).startswith(b"HTTP/1.1 200 ")
                            proc.terminate()
                            assert proc.wait(timeout=4) == 0
                            assert idle.recv(1) == b""
                    else:
                        reject(proc, http, tcp.server_address[1])
                print("hy2", case, "ok", flush=True)

        if server_bin:
            run_salamander_and_hopping(binary, path, server_bin, tcp, udp)
            run_brutal_pacing(binary, path, server_bin, tcp, udp)
            run_0rtt_resumption(binary, path, server_bin, tcp, udp)


class MultiPortUdpRelay:
    """Emulates nftables/iptables DNAT + conntrack across multiple UDP ports."""

    def __init__(self, target_port, count=3):
        self.target = (LOCAL, target_port)
        self.sel = selectors.DefaultSelector()
        self.front = []
        self.ports = []
        self.flows = {}  # (front_port, client_addr) -> upstream_sock
        self.seen_ports = set()
        self._stop = threading.Event()
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((LOCAL, 0))
            s.setblocking(False)
            p = s.getsockname()[1]
            self.front.append(s)
            self.ports.append(p)
            self.sel.register(s, selectors.EVENT_READ, ("front", p))
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            for key, _ in self.sel.select(timeout=0.05):
                kind = key.data[0]
                if kind == "front":
                    front_port = key.data[1]
                    try:
                        data, caddr = key.fileobj.recvfrom(4096)
                    except OSError:
                        continue
                    self.seen_ports.add(front_port)
                    fkey = (front_port, caddr)
                    up = self.flows.get(fkey)
                    if up is None:
                        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        up.bind((LOCAL, 0))
                        up.setblocking(False)
                        self.flows[fkey] = up
                        self.sel.register(up, selectors.EVENT_READ, ("up", key.fileobj, caddr))
                    try:
                        up.sendto(data, self.target)
                    except OSError:
                        pass
                else:
                    front_sock, caddr = key.data[1], key.data[2]
                    try:
                        data, _ = key.fileobj.recvfrom(4096)
                        front_sock.sendto(data, caddr)
                    except OSError:
                        pass

    def close(self):
        self._stop.set()
        self._thread.join(timeout=2)
        for s in list(self.front) + list(self.flows.values()):
            try:
                self.sel.unregister(s)
            except Exception:
                pass
            s.close()
        self.sel.close()


def run_salamander_and_hopping(binary, path, server_bin, tcp, udp):
    addr = (LOCAL, 0)
    with socket.socket(type=socket.SOCK_DGRAM) as a, socket.socket() as b, socket.socket() as d:
        for sock in (a, b, d):
            sock.bind(addr)
        port, http, socks = (sock.getsockname()[1] for sock in (a, b, d))
    password = "test+pass:word"
    sal_pw = "salamander-test-secret"
    server = {"inbounds": [
        {"protocol": "hysteria", "listen": LOCAL, "port": port,
         "settings": {"clients": [{"auth": password}]},
         "streamSettings": {
             "network": "hysteria", "security": "tls",
             "hysteriaSettings": {"version": 2, "obfs": {"type": "salamander",
                                                         "salamander": {"password": sal_pw}}},
             "finalmask": {"udp": [{"type": "header-dtls"}]},
             "tlsSettings": {"certificateFile": "test.pem", "keyFile": "test.key"}}}],
        "outbounds": [{"protocol": "freedom"}]}
    (path / "server-sal.json").write_text(json.dumps(server))

    with process([server_bin, "run", "-c", "server-sal.json"], path) as peer:
        wait_udp(peer, port)
        relay = MultiPortUdpRelay(port, count=3)
        try:
            ports_spec = ",".join(str(p) for p in relay.ports)
            stream_ok = {
                "network": "hysteria", "security": "tls",
                "hysteriaSettings": {
                    "version": 2, "auth": password, "hopInterval": 1,
                    "obfs": {"type": "salamander", "salamander": {"password": sal_pw}},
                },
                "finalmask": {"udp": [{"type": "header-dtls"}]},
                "tlsSettings": {"serverName": "localhost"},
            }
            client_ok = {
                "inbounds": [
                    {"listen": LOCAL, "port": http, "protocol": "http"},
                    {"listen": LOCAL, "port": socks, "protocol": "socks", "settings": {"udp": True}}],
                "outbounds": [{"protocol": "hysteria", "streamSettings": stream_ok,
                               "settings": {"address": LOCAL, "port": relay.ports[0],
                                            "ports": ports_spec, "version": 2}}]}
            (path / "client-sal.json").write_text(json.dumps(client_ok))
            with process([binary, "run", "-c", "client-sal.json", "--ca", "test.pem", "-v"], path) as proc:
                half_close(proc, http, b"sal-half-close")
                for i in range(6):
                    transfer(proc, http, tcp.server_address[1])
                    udp_transfer(proc, socks, udp.server_address[1])
                    if i < 5:
                        time.sleep(0.45)
                assert len(relay.seen_ports) >= 2, f"expected port hop across >=2 ports, saw {relay.seen_ports}"
                print(f"hy2 salamander + header-dtls + port-hopping ok (ports={sorted(relay.seen_ports)})", flush=True)

            # Wrong Salamander password must fail cleanly without disrupting server.
            stream_bad = dict(stream_ok)
            stream_bad["hysteriaSettings"] = {
                "version": 2, "auth": password,
                "obfs": {"type": "salamander", "salamander": {"password": "wrong-salamander-pw"}},
            }
            client_bad = {
                "inbounds": [{"listen": LOCAL, "port": http, "protocol": "http"}],
                "outbounds": [{"protocol": "hysteria", "streamSettings": stream_bad,
                               "settings": {"address": LOCAL, "port": port, "version": 2}}]}
            (path / "client-sal-bad.json").write_text(json.dumps(client_bad))
            with process([binary, "run", "-c", "client-sal-bad.json", "--ca", "test.pem"], path) as proc:
                reject(proc, http, tcp.server_address[1])
            print("hy2 salamander wrong-password rejected ok", flush=True)
        finally:
            relay.close()


def paced_echo(proc, http, dest_port, nbytes):
    payload = os.urandom(nbytes)
    t0 = time.monotonic()
    with connect(proc, http) as sock:
        sock.settimeout(15)
        sock.sendall(f"CONNECT {LOCAL}:{dest_port} HTTP/1.1\r\n\r\n".encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(256)
            assert chunk
            buf += chunk
        assert buf.startswith(b"HTTP/1.1 200 ")
        extra = buf.split(b"\r\n\r\n", 1)[1]
        def writer():
            sock.sendall(payload)
            sock.shutdown(socket.SHUT_WR)
        t = threading.Thread(target=writer, daemon=True)
        t.start()
        got = bytearray(extra)
        while len(got) < len(payload):
            chunk = sock.recv(16384)
            if not chunk:
                break
            got.extend(chunk)
        t.join(timeout=10)
        assert bytes(got) == payload, f"echo mismatch: {len(got)} vs {len(payload)}"
    return time.monotonic() - t0


def run_brutal_pacing(binary, path, server_bin, tcp, udp):
    addr = (LOCAL, 0)
    with socket.socket(type=socket.SOCK_DGRAM) as a, socket.socket() as b, socket.socket() as d:
        for sock in (a, b, d):
            sock.bind(addr)
        port, http, socks = (sock.getsockname()[1] for sock in (a, b, d))
    password = "brutal+test:pw"
    # Cap both directions to 4 Mbps (500 KB/s) on the server via Hysteria-CC-RX
    # negotiation while client asks for 20 Mbps; negotiated rate must be 4 Mbps.
    server = {"inbounds": [
        {"protocol": "hysteria", "listen": LOCAL, "port": port,
         "settings": {"clients": [{"auth": password}]},
         "streamSettings": {
             "network": "hysteria", "security": "tls",
             "finalmask": {"quicParams": {
                 "congestion": "brutal",
                 "brutalUp": "4 mbps",
                 "brutalDown": "4 mbps",
             }},
             "tlsSettings": {"certificateFile": "test.pem", "keyFile": "test.key"}}}],
        "outbounds": [{"protocol": "freedom"}]}
    (path / "server-brutal.json").write_text(json.dumps(server))

    with process([server_bin, "run", "-c", "server-brutal.json", "-v"], path) as peer:
        wait_udp(peer, port)
        client = {
            "inbounds": [
                {"listen": LOCAL, "port": http, "protocol": "http"},
                {"listen": LOCAL, "port": socks, "protocol": "socks", "settings": {"udp": True}}],
            "outbounds": [{"protocol": "hysteria",
                           "settings": {"address": LOCAL, "port": port, "version": 2},
                           "streamSettings": {
                               "network": "hysteria", "security": "tls",
                               "hysteriaSettings": {"version": 2, "auth": password},
                               "finalmask": {"quicParams": {
                                   "congestion": "brutal",
                                   "brutalUp": "20 mbps",
                                   "brutalDown": "20 mbps",
                               }},
                               "tlsSettings": {"serverName": "localhost"}}}]}
        (path / "client-brutal.json").write_text(json.dumps(client))
        with process([binary, "run", "-c", "client-brutal.json", "--ca", "test.pem", "-v"], path) as proc:
            udp_transfer(proc, socks, udp.server_address[1])
            # 750 KB echoed at 500 KB/s (4 Mbps) should take ~1.5s (definitely >= 1.0s and < 6.0s).
            dt = paced_echo(proc, http, tcp.server_address[1], 750 * 1024)
            rate_mbps = (750 * 1024 * 8.0) / (dt * 1e6)
            assert dt >= 0.95, f"brutal pacing did not throttle: 750KB took only {dt:.3f}s ({rate_mbps:.1f} Mbps)"
            assert dt <= 6.0, f"brutal pacing stalled: 750KB took {dt:.3f}s ({rate_mbps:.1f} Mbps)"
            print(f"hy2 brutal pacing ok (750 KiB echo in {dt:.2f}s, ~{rate_mbps:.2f} Mbps vs 4 Mbps cap)", flush=True)

        # Client --quic-cc bbr override must bypass Brutal pacing and run at full loopback speed.
        with process([binary, "run", "-c", "client-brutal.json", "--ca", "test.pem", "--quic-cc", "bbr"], path) as proc:
            transfer(proc, http, tcp.server_address[1])
            print("hy2 --quic-cc bbr fallback ok", flush=True)


def run_0rtt_resumption(binary, path, server_bin, tcp, udp):
    addr = (LOCAL, 0)
    with socket.socket(type=socket.SOCK_DGRAM) as a, socket.socket() as b, socket.socket() as d:
        for sock in (a, b, d):
            sock.bind(addr)
        port, http, socks = (sock.getsockname()[1] for sock in (a, b, d))
    password = "0rtt+test:pw"
    server = {"inbounds": [
        {"protocol": "hysteria", "listen": LOCAL, "port": port,
         "settings": {"clients": [{"auth": password}]},
         "streamSettings": {
             "network": "hysteria", "security": "tls",
             "tlsSettings": {"certificateFile": "test.pem", "keyFile": "test.key"}}}],
        "outbounds": [{"protocol": "freedom"}]}
    (path / "server-0rtt.json").write_text(json.dumps(server))
    client = {
        "inbounds": [
            {"listen": LOCAL, "port": http, "protocol": "http"},
            {"listen": LOCAL, "port": socks, "protocol": "socks", "settings": {"udp": True}}],
        "outbounds": [{"protocol": "hysteria",
                       "settings": {"address": LOCAL, "port": port, "version": 2},
                       "streamSettings": {
                           "network": "hysteria", "security": "tls",
                           "hysteriaSettings": {"version": 2, "auth": password},
                           "tlsSettings": {"serverName": "localhost"}}}]}
    (path / "client-0rtt.json").write_text(json.dumps(client))

    cli_log = path / "hy2-0rtt-cli.log"
    srv1_log = path / "hy2-0rtt-srv1.log"
    srv2_log = path / "hy2-0rtt-srv2.log"
    env = dict(os.environ, NEKOCORE_QUIC_IDLE_MS="800")

    with open(cli_log, "wb") as clf, open(srv1_log, "wb") as s1f:
        srv1 = subprocess.Popen([server_bin, "run", "-c", "server-0rtt.json", "-v"],
                                cwd=path, stderr=s1f, stdout=subprocess.DEVNULL)
        cli = subprocess.Popen([binary, "run", "-c", "client-0rtt.json", "--ca", "test.pem", "-v"],
                               cwd=path, env=env, stderr=clf, stdout=subprocess.DEVNULL)
        srv2 = None
        try:
            wait_udp(srv1, port)
            # Phase 1: Initial 1-RTT handshake -> server issues TLS 1.3 ticket
            transfer(cli, http, tcp.server_address[1])
            udp_transfer(cli, socks, udp.server_address[1])

            # Phase 2: Let QUIC idle timeout fire -> reconnect must use & accept 0-RTT
            time.sleep(1.3)
            transfer(cli, http, tcp.server_address[1])
            udp_transfer(cli, socks, udp.server_address[1])

            # Phase 3: Restart server on same port (fresh ticket key) -> 0-RTT rejected,
            # client must transparently fall back to 1-RTT and succeed.
            srv1.terminate()
            srv1.wait(timeout=5)
            time.sleep(1.3)
            with open(srv2_log, "wb") as s2f:
                srv2 = subprocess.Popen([server_bin, "run", "-c", "server-0rtt.json", "-v"],
                                        cwd=path, stderr=s2f, stdout=subprocess.DEVNULL)
                wait_udp(srv2, port)
                transfer(cli, http, tcp.server_address[1])
                udp_transfer(cli, socks, udp.server_address[1])

                # Phase 4: Next idle reconnect to srv2 must succeed with 0-RTT again
                time.sleep(1.3)
                transfer(cli, http, tcp.server_address[1])
                srv2.terminate()
                srv2.wait(timeout=5)
                srv2 = None
        finally:
            cli.terminate()
            try:
                cli.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cli.kill()
            if srv1.poll() is None:
                srv1.terminate()
                srv1.wait(timeout=5)
            if srv2 is not None and srv2.poll() is None:
                srv2.terminate()
                srv2.wait(timeout=5)

    clog = cli_log.read_text(errors="replace")
    s1log = srv1_log.read_text(errors="replace")
    s2log = srv2_log.read_text(errors="replace")
    assert clog.count("hy2: 0-RTT accepted by server") >= 2, f"expected >=2 hy2 0-RTT accepts:\n{clog}"
    assert "hy2: 0-RTT rejected by server" in clog, f"expected hy2 0-RTT rejection fallback:\n{clog}"
    assert "hy2 0-RTT accepted" in s1log, f"expected srv1 0-RTT rx:\n{s1log}"
    assert "hy2 0-RTT accepted" in s2log, f"expected srv2 0-RTT rx:\n{s2log}"
    print("hy2 0-RTT resumption + server-restart rejection fallback ok", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]).resolve(), Path(tmp), Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None)
