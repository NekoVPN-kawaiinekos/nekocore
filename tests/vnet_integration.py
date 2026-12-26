# SPDX-License-Identifier: MPL-2.0
"""Run only in a disposable Linux network namespace with /dev/net/tun and NET_ADMIN."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

SIZE = 128 * 1024


class PacketEcho(BaseHTTPRequestHandler):
    def do_POST(self):
        session = self.path.split("/")[-2]
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.uploads.setdefault(session, queue.Queue()).put(data)
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        session = self.path.split("/")[-1]
        uploads = self.server.uploads.setdefault(session, queue.Queue())
        first = uploads.get(timeout=10)
        header = {1: 26, 3: 38}[first[21]]
        self.send_response(200)
        self.end_headers()
        self.wfile.write(bytes(2) + first[header:])
        received = len(first) - header
        while received < SIZE:
            chunk = uploads.get(timeout=10)
            self.wfile.write(chunk)
            received += len(chunk)

    def log_message(self, *args):
        pass


def run(binary, path, server):
    name = "nkt" + uuid.uuid4().hex[:8]
    cfg = {"inbounds": [{"protocol": "tun", "settings": {"name": name, "MTU": 1400}}],
           "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
               "address": "127.0.0.1", "port": server.server_port, "users": [{"id": str(uuid.uuid4())}]}]},
               "streamSettings": {"network": "xhttp", "xhttpSettings": {
                   "mode": "packet-up", "scMaxEachPostBytes": 16384}}}]}
    (path / "vnet.json").write_text(json.dumps(cfg))
    with subprocess.Popen([binary, "run", "-c", "vnet.json"], cwd=path) as child:
        try:
            for _ in range(150):
                assert child.poll() is None
                if Path("/sys/class/net", name).exists():
                    break
                time.sleep(0.02)
            subprocess.run(["ip", "link", "set", "dev", name, "mtu", "1400", "up"], check=True)
            for address in ("198.18.0.1/30", "fd00:abcd::1/126"):
                args = ["nodad"] if ":" in address else []
                subprocess.run(["ip", "addr", "add", address, "dev", name, *args], check=True)
            for ip in ("198.18.0.2", "fd00:abcd::2"):
                route = subprocess.check_output(["ip", "route", "get", ip], text=True)
                assert f"dev {name} " in route
                with socket.create_connection((ip, 443), timeout=10) as client:
                    payload = os.urandom(SIZE)
                    client.sendall(payload)
                    with client.makefile("rb") as reader:
                        assert reader.read(SIZE) == payload
                    print("TUN echo", ip, SIZE, "OK")
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                raise


if __name__ == "__main__":
    with ThreadingHTTPServer(("127.0.0.1", 0), PacketEcho) as server, tempfile.TemporaryDirectory() as tmp:
        server.uploads = {}
        threading.Thread(target=server.serve_forever, daemon=True).start()
        run(Path(sys.argv[1]).resolve(), Path(tmp), server)
        server.shutdown()
