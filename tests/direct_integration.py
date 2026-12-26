# SPDX-License-Identifier: MPL-2.0
"""Stress the actual HTTP -> DIRECT relay with local sockets only."""
import concurrent.futures
import json
import os
from pathlib import Path
import socket
import socketserver
import sys
import tempfile
import threading
import time

from reality_integration import LOCAL, connect, process


class Peer(socketserver.BaseRequestHandler):
    def handle(self):
        # Wait for the upload FIN before replying. This exercises half-close
        # and both directions under backpressure without a send/send deadlock.
        self.request.settimeout(15)
        probe = self.request.recv(73, socket.MSG_WAITALL)
        if len(probe) != 73:
            return
        self.request.sendall(probe)
        body = bytearray()
        while data := self.request.recv(65536):
            body.extend(data)
        if body:
            self.request.sendall(body)


class Server(socketserver.ThreadingTCPServer):
    request_queue_size = 128
    daemon_threads = True


def run(binary, path, count):
    with Server((LOCAL, 0), Peer) as target, socket.socket() as reserve:
        threading.Thread(target=target.serve_forever, daemon=True).start()
        reserve.bind((LOCAL, 0))
        port = reserve.getsockname()[1]
        reserve.close()
        cfg = {"inbounds": [{"listen": LOCAL, "port": port, "protocol": "http"}],
               "outbounds": [{"protocol": "vless", "settings": {"vnext": [{
                   "address": LOCAL, "port": 1,
                   "users": [{"id": "7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e"}]}]},
                   "streamSettings": {"network": "ws"}}],
               "routing": {"rules": [{"type": "field", "network": "tcp", "outboundTag": "direct"}]}}
        (path / "direct.json").write_text(json.dumps(cfg))
        with process([binary, "run", "-c", "direct.json"], path) as proc:
            header = f"CONNECT {LOCAL}:{target.server_address[1]} HTTP/1.1\r\n\r\n".encode()
            def report():
                status = Path(f"/proc/{proc.pid}/status")
                if status.exists():
                    print("Established:", ", ".join(line.strip() for line in
                          status.read_text().splitlines() if line.startswith(("Threads:", "VmRSS:"))))

            barrier = threading.Barrier(count, action=report, timeout=15)
            first_byte = []

            def exchange(index):
                with connect(proc, port) as s, s.makefile("rb") as reader:
                    body = bytes([index]) * (4 * 1024 * 1024 if not index else 512 * 1024 + index)
                    started = time.perf_counter()
                    s.sendall(header + body[:73])
                    assert reader.readline().startswith(b"HTTP/1.1 200 ")
                    assert reader.readline() == b"\r\n"
                    assert reader.read(1) == body[:1]
                    first_byte.append((time.perf_counter() - started) * 1000)
                    assert reader.read(72) == body[1:73]
                    barrier.wait()
                    s.sendall(body[73:])
                    s.shutdown(socket.SHUT_WR)
                    if not index:
                        time.sleep(0.1)
                    assert reader.read() == body[73:], index
                    return len(body)

            with concurrent.futures.ThreadPoolExecutor(count) as pool:
                start = time.perf_counter()
                total = sum(pool.map(exchange, range(count)))
                elapsed = time.perf_counter() - start
            first_byte.sort()
            print(f"TTFB p50 {first_byte[(count-1)//2]:.2f} ms, "
                  f"p99 {first_byte[(99*count-1)//100]:.2f} ms")
            print(f"DIRECT {count} connections, {2 * total / 1048576:.1f} MiB in {elapsed:.3f}s "
                  f"({2 * total / 1048576 / elapsed:.1f} MiB/s including setup and slow reader)")
            with connect(proc, port) as s:
                s.sendall(header + b"keep open")
                assert s.recv(256).startswith(b"HTTP/1.1 200 ")
                status = Path(f"/proc/{proc.pid}/status")
                if status.exists():
                    for line in status.read_text().splitlines():
                        if line.startswith("VmHWM:"):
                            print("Peak RSS before shutdown:", line.split(":", 1)[1].strip())
                proc.terminate()
                assert proc.wait(timeout=4) == 0


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]).resolve(), Path(tmp), int(os.getenv("NK_TEST_CONNECTIONS", "50")))
