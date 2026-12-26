# SPDX-License-Identifier: MPL-2.0
"""Exercise REALITY stream-one against a local Xray process. All sockets use loopback."""
import concurrent.futures
import contextlib
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

LOCAL = "127.0.0.1"


class Target(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            with self.server.tls.wrap_socket(self.request, server_side=True) as tls:
                tls.settimeout(4)
                tls.recv(1024)
        except OSError:
            pass  # The test TLS target only participates in handshake setup.


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        if os.getenv("NK_BENCH_MIB"):
            self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        while data := self.request.recv(16384):
            self.request.sendall(data)


@contextlib.contextmanager
def process(args, path):
    with subprocess.Popen(args, cwd=path, stdout=subprocess.DEVNULL) as proc:
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()


def connect(proc, port):
    for _ in range(120):
        assert proc.poll() is None, "test process stopped"
        try:
            return socket.create_connection((LOCAL, port), timeout=12)
        except ConnectionRefusedError:
            time.sleep(0.05)
    raise RuntimeError("listener did not start")


def transfer(client, http_port, echo_port):
    with connect(client, http_port) as sock:
        sock.sendall(f"CONNECT {LOCAL}:{echo_port} HTTP/1.1\r\n\r\n".encode())
        reader = sock.makefile("rb")
        assert reader.readline().startswith(b"HTTP/1.1 200 ")
        assert reader.readline() == b"\r\n"
        for size in (1, 1500, 256 * 1024 + 17, 7):
            body = os.urandom(size)
            sock.sendall(body)
            reply = reader.read(size)
            assert reply == body, (len(reply), size)
        reader.close()


def bench_streams(proc, port, dest, label):
    """Optional loopback throughput over established, multiplexed streams."""
    mib = int(os.getenv("NK_BENCH_MIB", "0"))
    if mib <= 0:
        return
    with contextlib.ExitStack() as stack:
        streams = []
        for _ in range(4):
            sock = stack.enter_context(connect(proc, port))
            sock.sendall(f"CONNECT {LOCAL}:{dest} HTTP/1.1\r\n\r\n".encode())
            reader = stack.enter_context(sock.makefile("rb"))
            assert reader.readline().startswith(b"HTTP/1.1 200 ")
            assert reader.readline() == b"\r\n"
            sock.sendall(b"x")
            assert reader.read(1) == b"x"
            streams.append((sock, reader, os.urandom(65536)))

        def send(stream):
            sock, _, data = stream
            for _ in range(mib * 16):
                sock.sendall(data)

        def receive(stream):
            _, reader, data = stream
            for _ in range(mib * 16):
                assert reader.read(len(data)) == data

        # Keep both directions busy without a round trip per block.
        with concurrent.futures.ThreadPoolExecutor(2 * len(streams)) as pool:
            start = time.perf_counter()
            jobs = [pool.submit(fn, stream) for stream in streams for fn in (receive, send)]
            for job in jobs:
                job.result()
            elapsed = time.perf_counter() - start
        print(f"{label} 4 streams, {8*mib} MiB in {elapsed:.3f}s "
              f"({8*mib/elapsed:.1f} MiB/s, upload + echo)", flush=True)


def run(binary, xray, path):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=localhost", "-keyout", "test.key", "-out", "test.pem"],
                   cwd=path, check=True, stderr=subprocess.PIPE)
    keys = subprocess.check_output([xray, "x25519"], text=True).splitlines()
    private, public = [line.split(": ", 1)[1] for line in keys[:2]]
    user = str(uuid.uuid4())
    addr = (LOCAL, 0)
    with socketserver.ThreadingTCPServer(addr, Target) as target, socketserver.ThreadingTCPServer(addr, Echo) as echo:
        target.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        target.tls.minimum_version = ssl.TLSVersion.TLSv1_3
        target.tls.set_alpn_protocols(["h2"])
        target.tls.load_cert_chain(path / "test.pem", path / "test.key")
        for listener in (target, echo):
            threading.Thread(target=listener.serve_forever, daemon=True).start()
        with socket.socket() as a, socket.socket() as b:
            a.bind(addr)
            b.bind(addr)
            server_port, http_port = a.getsockname()[1], b.getsockname()[1]
        transport = {"network": "xhttp", "security": "reality",
                     "xhttpSettings": {"mode": "stream-one", "path": "/test/"}}
        server = {"inbounds": [{"listen": LOCAL, "port": server_port, "protocol": "vless",
                  "settings": {"decryption": "none", "clients": [{"id": user}]},
                  "streamSettings": {**transport, "realitySettings": {
                      "target": f"{LOCAL}:{target.server_address[1]}", "serverNames": ["localhost"],
                      "privateKey": private, "shortIds": ["1234"]}}}],
                  "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [
                      {"action": "allow", "network": "tcp", "ip": [LOCAL], "port": echo.server_address[1]},
                      {"action": "block"}]}}]}
        (path / "server.json").write_text(json.dumps(server))
        with process([xray, "run", "-c", "server.json"], path) as server_process:
            connect(server_process, server_port).close()
            for mode in ("stream-one", "auto"):
                stream = {**transport, "xhttpSettings": {"path": "test?x=1", "mode": mode},
                          "realitySettings": {"serverName": "localhost", "shortId": "1234",
                                              "password" if mode == "auto" else "publicKey": public}}
                profile = {"inbounds": [{"listen": LOCAL, "port": http_port, "protocol": "http"}],
                           "outbounds": [{"protocol": "vless", "settings": {"vnext": [
                               {"address": LOCAL, "port": server_port, "users": [{"id": user}]}]},
                               "streamSettings": stream}]}
                (path / "client.json").write_text(json.dumps(profile))
                with process([binary, "run", "-c", "client.json"], path) as client:
                    transfer(client, http_port, echo.server_address[1])
                    # Exercise concurrent multiplexed streams over the shared H2 connection.
                    errs = []
                    def worker():
                        try:
                            transfer(client, http_port, echo.server_address[1])
                        except Exception as exc:
                            errs.append(exc)
                    threads = [threading.Thread(target=worker) for _ in range(4)]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join()
                    assert not errs, errs
                    bench_streams(client, http_port, echo.server_address[1], f"REALITY {mode}")
            print("reality_integration ok")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]).resolve(), os.environ.get("XRAY", "xray"), Path(tmp))
