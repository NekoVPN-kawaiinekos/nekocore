# SPDX-License-Identifier: MPL-2.0
"""Offline HTTPS proxy tests using separate, temporary browser and origin roots."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import select
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading


def certificates(path, name, hostname="localhost"):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=path, check=True, stderr=subprocess.PIPE)

    root = name + "-ca"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            "-subj", "/CN=" + root, "-keyout", root + ".key", "-out", root + ".pem",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + hostname,
            "-keyout", name + ".key", "-out", name + ".csr")
    (path / "ext").write_text("subjectAltName=DNS:" + hostname + "\n"
                              "basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
                              "authorityKeyIdentifier=keyid:always\nsubjectKeyIdentifier=hash\n")
    openssl("x509", "-req", "-days", "1", "-in", name + ".csr", "-CA", root + ".pem",
            "-CAkey", root + ".key", "-CAcreateserial", "-extfile", "ext", "-out", name + ".pem")


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        assert self.connection.version() == "TLSv1.3"
        assert self.connection.selected_alpn_protocol() == "http/1.1"
        assert "Proxy-Authorization" not in self.headers
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@contextmanager
def origin(path, cert="remote", version=ssl.TLSVersion.TLSv1_3):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = version
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(path / (cert + ".pem"), path / (cert + ".key"))
    names = []
    ctx.set_servername_callback(lambda sock, name, context: names.append(name))
    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server.server_port, names
        finally:
            server.shutdown()


@contextmanager
def bridge(binary, path, target, ca="remote", via=None):
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    command = [binary, "--port", str(port), "--site", f"localhost:{target}", "--cert", "local.pem",
               "--key", "local.key", "--ca", ca + "-ca.pem"]
    if via:
        command += ["--via", str(via)]
    with subprocess.Popen(command, cwd=path, stderr=subprocess.PIPE, text=True) as proc:
        try:
            line = proc.stderr.readline()
            assert f"listening on 127.0.0.1:{port}" in line, line
            yield port
            assert proc.poll() is None
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def check_status(port, request, status):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(request + b"\r\nHost: localhost\r\n\r\n")
        actual = sock.makefile("rb").readline()
        assert actual.startswith(f"HTTP/1.1 {status} ".encode()), actual


def roundtrip(path, port, target):
    context = ssl.create_default_context(cafile=str(path / "local-ca.pem"))
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    client = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=8)
    client.set_tunnel("localhost", target, headers={"Proxy-Authorization": "unused"})
    try:
        for size in (19, 256 * 1024 + 97, 1):
            body = os.urandom(size)
            client.request("POST", "/test", body)
            response = client.getresponse()
            assert response.status == 200 and response.read() == body
            assert client.sock.version() == "TLSv1.2"
    finally:
        client.close()


class LocalProxy(socketserver.StreamRequestHandler):
    def handle(self):
        self.server.request = self.rfile.readline()
        while self.rfile.readline() not in (b"\r\n", b""):
            pass
        if not self.server.forward:
            self.wfile.write(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            return
        with socket.create_connection(("127.0.0.1", self.server.forward), timeout=5) as origin:
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            routes = {origin: self.connection, self.connection: origin}
            while ready := select.select(list(routes), [], [], 5)[0]:
                for src in ready:
                    data = src.recv(16384)
                    if not data:
                        return
                    routes[src].sendall(data)


def check(binary, path):
    certificates(path, "local")
    certificates(path, "remote")
    certificates(path, "wrong", "wrong.test")
    for opts in (["--key", "remote.key"], ["--site", "wrong.test"], ["--insecure"],
                 ["--site", "*.test"], ["--port", "0"], ["--via", "38810"]):
        trial = subprocess.run([binary, "--site", "localhost", "--cert", "local.pem",
                                "--key", "local.key", *opts], cwd=path, stderr=subprocess.PIPE, timeout=5)
        assert trial.returncode == 1, (opts, trial.stderr)
    with origin(path) as (target, names), bridge(binary, path, target) as port:
        for request in (b"GET / HTTP/1.1", b"CONNECT other.test:443 HTTP/1.1",
                        b"CONNECT localhost:0 HTTP/1.1", b"CONNECT localhost:443\0 HTTP/1.1"):
            check_status(port, request, 403)
        assert not names
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda _: roundtrip(path, port, target), range(4)))
        assert names == ["localhost"] * 4
        with socketserver.TCPServer(("127.0.0.1", 0), LocalProxy) as proxy:
            proxy.forward = 0
            threading.Thread(target=proxy.handle_request, daemon=True).start()
            with bridge(binary, path, target, via=proxy.server_address[1]) as chained:
                check_status(chained, f"CONNECT localhost:{target} HTTP/1.1".encode(), 502)
            assert proxy.request == f"CONNECT localhost:{target} HTTP/1.1\r\n".encode()
            assert len(names) == 4  # No direct fallback if a configured proxy refuses.
            proxy.forward = target
            threading.Thread(target=proxy.handle_request, daemon=True).start()
            with bridge(binary, path, target, via=proxy.server_address[1]) as chained:
                roundtrip(path, chained, target)
            assert names == ["localhost"] * 5
    for cert, ca, version in (("remote", "local", ssl.TLSVersion.TLSv1_3),
                              ("wrong", "wrong", ssl.TLSVersion.TLSv1_3),
                              ("remote", "remote", ssl.TLSVersion.TLSv1_2)):
        with origin(path, cert, version) as (target, _), bridge(binary, path, target, ca) as port:
            check_status(port, f"CONNECT localhost:{target} HTTP/1.1".encode(), 502)
    print("bridge_integration ok")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(sys.argv[1]).resolve(), Path(tmp))
