# SPDX-License-Identifier: MPL-2.0
"""Hysteria 2 interop with a local sing-box or nekoserver. All sockets use loopback."""
import concurrent.futures
import errno
import json
import os
from pathlib import Path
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


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]).resolve(), Path(tmp), Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None)
