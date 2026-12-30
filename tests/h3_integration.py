# SPDX-License-Identifier: MPL-2.0
"""XHTTP over HTTP/3 (QUIC) end-to-end tests: nekocore <-> nekoserver on loopback."""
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

from reality_integration import Echo, LOCAL, connect, process, transfer


class DatagramEcho(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


def wait_udp(peer, port):
    for _ in range(120):
        assert peer.poll() is None, "nekoserver stopped"
        with socket.socket(type=socket.SOCK_DGRAM) as probe:
            try:
                probe.bind((LOCAL, port))
            except OSError as exc:
                if exc.errno == errno.EADDRINUSE:
                    return
                raise
        time.sleep(0.05)
    raise RuntimeError("H3 UDP listener did not start")


def wait_tcp(peer, port):
    for _ in range(120):
        assert peer.poll() is None, "nekoserver stopped"
        try:
            with socket.create_connection((LOCAL, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("TCP listener did not start")


def free_port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind((LOCAL, 0))
        return s.getsockname()[1]


def udp_transfer(proc, proxy_port, dest_port):
    with connect(proc, proxy_port) as control, socket.socket(type=socket.SOCK_DGRAM) as sock:
        control.sendall(b"\5\1\0")
        assert control.recv(2) == b"\5\0"
        control.sendall(b"\5\3\0\1" + bytes(6))
        reply = control.recv(10)
        assert reply[:4] == b"\5\0\0\1", reply
        proxy = (LOCAL, int.from_bytes(reply[-2:], "big"))
        sock.settimeout(5)
        head = b"\0\0\0\1" + socket.inet_aton(LOCAL) + struct.pack("!H", dest_port)
        for size in (32, 1200, 7):
            packet = head + os.urandom(size)
            sock.sendto(packet, proxy)
            assert sock.recv(4096) == packet, size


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
        assert buf.startswith(b"HTTP/1.1 200 "), buf
        extra = buf.split(b"\r\n\r\n", 1)[1]
        def writer():
            sock.sendall(payload)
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


def run(binary, server_bin, path):
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
         "-keyout", "test.key", "-out", "test.pem"],
        cwd=path, check=True, stderr=subprocess.PIPE,
    )

    # Generate a real ML-KEM-768 VLESS Encryption pair via nekoserver vlessenc
    ve_out = subprocess.check_output([str(server_bin), "vlessenc"], text=True)
    dec_pq = enc_pq = None
    in_pq = False
    for line in ve_out.splitlines():
        if "ML-KEM-768" in line:
            in_pq = True
        elif in_pq and '"decryption":' in line:
            dec_pq = line.split(":", 1)[1].strip().strip('"')
        elif in_pq and '"encryption":' in line:
            enc_pq = line.split(":", 1)[1].strip().strip('"')
            break
    assert dec_pq and enc_pq, ve_out

    uuid = "11111111-2222-3333-4444-555555555555"
    with socketserver.ThreadingTCPServer((LOCAL, 0), Echo) as tcp, \
         socketserver.UDPServer((LOCAL, 0), DatagramEcho) as udp:
        for srv in (tcp, udp):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        tcp_port = tcp.server_address[1]
        udp_port = udp.server_address[1]

        p_h3_only = free_port(socket.SOCK_DGRAM)
        p_h3_pq = free_port(socket.SOCK_DGRAM)
        p_h3_mask = free_port(socket.SOCK_DGRAM)
        p_dual = free_port(socket.SOCK_STREAM)

        server_cfg = {
            "inbounds": [
                {
                    "tag": "xhttp-h3",
                    "listen": LOCAL, "port": p_h3_only, "protocol": "vless",
                    "settings": {"clients": [{"id": uuid, "email": "h3@test"}]},
                    "streamSettings": {
                        "network": "xhttp", "security": "tls",
                        "xhttpSettings": {"path": "/x3"},
                        "tlsSettings": {
                            "alpn": ["h3"],
                            "certificates": [{"certificateFile": "test.pem", "keyFile": "test.key"}],
                        },
                    },
                },
                {
                    "tag": "xhttp-h3-pq",
                    "listen": LOCAL, "port": p_h3_pq, "protocol": "vless",
                    "settings": {
                        "clients": [{"id": uuid, "email": "pq@test"}],
                        "decryption": dec_pq,
                    },
                    "streamSettings": {
                        "network": "xhttp", "security": "tls",
                        "xhttpSettings": {"path": "/pq3"},
                        "tlsSettings": {
                            "alpn": ["h3"],
                            "certificates": [{"certificateFile": "test.pem", "keyFile": "test.key"}],
                        },
                    },
                },
                {
                    "tag": "xhttp-h3-mask",
                    "listen": LOCAL, "port": p_h3_mask, "protocol": "vless",
                    "settings": {"clients": [{"id": uuid, "email": "mask@test"}]},
                    "streamSettings": {
                        "network": "xhttp", "security": "tls",
                        "xhttpSettings": {"path": "/m3"},
                        "finalmask": {
                            "udp": [{"type": "header-dtls"}],
                            "quicParams": {
                                "congestion": "force-brutal",
                                "brutalUp": "4 mbps",
                            },
                        },
                        "tlsSettings": {
                            "alpn": ["h3"],
                            "certificates": [{"certificateFile": "test.pem", "keyFile": "test.key"}],
                        },
                    },
                },
                {
                    "tag": "xhttp-dual",
                    "listen": LOCAL, "port": p_dual, "protocol": "vless",
                    "settings": {"clients": [{"id": uuid, "email": "dual@test"}]},
                    "streamSettings": {
                        "network": "xhttp", "security": "tls",
                        "xhttpSettings": {"path": "/dual"},
                        "tlsSettings": {
                            "alpn": ["h3", "h2"],
                            "certificates": [{"certificateFile": "test.pem", "keyFile": "test.key"}],
                        },
                    },
                },
            ],
            "outbounds": [{"protocol": "freedom"}],
        }
        (path / "server.json").write_text(json.dumps(server_cfg))

        with process([server_bin, "run", "-c", "server.json", "-v"], path) as srv_proc:
            wait_udp(srv_proc, p_h3_only)
            wait_udp(srv_proc, p_h3_pq)
            wait_udp(srv_proc, p_h3_mask)
            wait_tcp(srv_proc, p_dual)
            wait_udp(srv_proc, p_dual)

            # 1. stream-one, stream-up, packet-up (body + header data) over HTTP/3
            for name, xopts in [
                ("h3-stream-one", {"path": "/x3", "mode": "stream-one"}),
                ("h3-stream-up", {"path": "/x3", "mode": "stream-up"}),
                ("h3-packet-up", {"path": "/x3", "mode": "packet-up"}),
                ("h3-packet-up-hdr", {
                    "path": "/x3", "mode": "packet-up",
                    "uplinkHTTPMethod": "GET", "uplinkDataPlacement": "header",
                }),
            ]:
                http_p = free_port()
                socks_p = free_port()
                cli_cfg = {
                    "inbounds": [
                        {"listen": LOCAL, "port": http_p, "protocol": "http"},
                        {"listen": LOCAL, "port": socks_p, "protocol": "socks", "settings": {"udp": True}},
                    ],
                    "outbounds": [{
                        "protocol": "vless",
                        "settings": {"vnext": [{"address": LOCAL, "port": p_h3_only,
                                                "users": [{"id": uuid}]}]},
                        "streamSettings": {
                            "network": "xhttp", "security": "tls",
                            "xhttpSettings": xopts,
                            "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]},
                        },
                    }],
                }
                (path / f"{name}.json").write_text(json.dumps(cli_cfg))
                with process([binary, "run", "-c", f"{name}.json", "--ca", "test.pem"], path) as proc:
                    with concurrent.futures.ThreadPoolExecutor(4) as pool:
                        jobs = [pool.submit(transfer, proc, http_p, tcp_port) for _ in range(3)]
                        jobs.append(pool.submit(udp_transfer, proc, socks_p, udp_port))
                        for j in jobs:
                            j.result()
                print(f"  {name} (x3 TCP + UDP): OK", flush=True)

            # 2. VLESS Encryption (ML-KEM-768 PQ) over XHTTP/3 stream-one
            http_p = free_port()
            socks_p = free_port()
            cli_pq = {
                "inbounds": [
                    {"listen": LOCAL, "port": http_p, "protocol": "http"},
                    {"listen": LOCAL, "port": socks_p, "protocol": "socks", "settings": {"udp": True}},
                ],
                "outbounds": [{
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": LOCAL, "port": p_h3_pq,
                                            "users": [{"id": uuid, "encryption": enc_pq}]}]},
                    "streamSettings": {
                        "network": "xhttp", "security": "tls",
                        "xhttpSettings": {"path": "/pq3", "mode": "stream-one"},
                        "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]},
                    },
                }],
            }
            (path / "h3-pq.json").write_text(json.dumps(cli_pq))
            with process([binary, "run", "-c", "h3-pq.json", "--ca", "test.pem"], path) as proc:
                transfer(proc, http_p, tcp_port)
                udp_transfer(proc, socks_p, udp_port)
            print("  h3-vless-enc-pq (TCP + UDP): OK", flush=True)

            # 3. UDP finalmask (header-dtls) + force-brutal (4 Mbps) over XHTTP/3
            http_p = free_port()
            cli_mask = {
                "inbounds": [{"listen": LOCAL, "port": http_p, "protocol": "http"}],
                "outbounds": [{
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": LOCAL, "port": p_h3_mask,
                                            "users": [{"id": uuid}]}]},
                    "streamSettings": {
                        "network": "xhttp", "security": "tls",
                        "xhttpSettings": {"path": "/m3", "mode": "stream-one"},
                        "finalmask": {
                            "udp": [{"type": "header-dtls"}],
                            "quicParams": {"congestion": "force-brutal", "brutalUp": "4 mbps"},
                        },
                        "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]},
                    },
                }],
            }
            (path / "h3-mask.json").write_text(json.dumps(cli_mask))
            with process([binary, "run", "-c", "h3-mask.json", "--ca", "test.pem"], path) as proc:
                dt = paced_echo(proc, http_p, tcp_port, 600 * 1024)
                mbps = (600 * 1024 * 8.0) / (dt * 1e6)
                assert 0.75 <= dt <= 6.0, f"unexpected brutal h3 dt={dt:.2f}s ({mbps:.2f} Mbps)"
                print(f"  h3-finalmask-brutal (600 KiB in {dt:.2f}s, ~{mbps:.2f} Mbps vs 4 Mbps): OK", flush=True)

            # 4. Dual TCP H2 + UDP H3 on the same nekoserver port
            for proto in ("h3", "h2"):
                http_p = free_port()
                cli_dual = {
                    "inbounds": [{"listen": LOCAL, "port": http_p, "protocol": "http"}],
                    "outbounds": [{
                        "protocol": "vless",
                        "settings": {"vnext": [{"address": LOCAL, "port": p_dual,
                                                "users": [{"id": uuid}]}]},
                        "streamSettings": {
                            "network": "xhttp", "security": "tls",
                            "xhttpSettings": {"path": "/dual", "mode": "stream-one"},
                            "tlsSettings": {"serverName": "localhost", "alpn": [proto]},
                        },
                    }],
                }
                (path / f"dual-{proto}.json").write_text(json.dumps(cli_dual))
                with process([binary, "run", "-c", f"dual-{proto}.json", "--ca", "test.pem"], path) as proc:
                    transfer(proc, http_p, tcp_port)
            print("  h3+h2 dual-stack same-port inbound: OK", flush=True)

        # 5. QUIC 0-RTT resumption + server-restart rejection recovery over XHTTP/3
        p_0rtt = free_port(socket.SOCK_DGRAM)
        http_p = free_port()
        socks_p = free_port()
        srv_0rtt_cfg = {
            "inbounds": [{
                "tag": "xhttp-h3-0rtt",
                "listen": LOCAL, "port": p_0rtt, "protocol": "vless",
                "settings": {"clients": [{"id": uuid, "email": "0rtt@test"}]},
                "streamSettings": {
                    "network": "xhttp", "security": "tls",
                    "xhttpSettings": {"path": "/z3"},
                    "tlsSettings": {
                        "alpn": ["h3"],
                        "certificates": [{"certificateFile": "test.pem", "keyFile": "test.key"}],
                    },
                },
            }],
            "outbounds": [{"protocol": "freedom"}],
        }
        cli_0rtt_cfg = {
            "inbounds": [
                {"listen": LOCAL, "port": http_p, "protocol": "http"},
                {"listen": LOCAL, "port": socks_p, "protocol": "socks", "settings": {"udp": True}},
            ],
            "outbounds": [{
                "protocol": "vless",
                "settings": {"vnext": [{"address": LOCAL, "port": p_0rtt,
                                        "users": [{"id": uuid}]}]},
                "streamSettings": {
                    "network": "xhttp", "security": "tls",
                    "xhttpSettings": {"path": "/z3", "mode": "stream-one"},
                    "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]},
                },
            }],
        }
        (path / "srv-0rtt.json").write_text(json.dumps(srv_0rtt_cfg))
        (path / "cli-0rtt.json").write_text(json.dumps(cli_0rtt_cfg))

        cli_log = path / "h3-0rtt-cli.log"
        srv1_log = path / "h3-0rtt-srv1.log"
        srv2_log = path / "h3-0rtt-srv2.log"
        env = dict(os.environ, NEKOCORE_QUIC_IDLE_MS="800")

        with open(cli_log, "wb") as clf, open(srv1_log, "wb") as s1f:
            srv1 = subprocess.Popen([server_bin, "run", "-c", "srv-0rtt.json", "-v"],
                                    cwd=path, stderr=s1f, stdout=subprocess.DEVNULL)
            cli = subprocess.Popen([binary, "run", "-c", "cli-0rtt.json", "--ca", "test.pem", "-v"],
                                   cwd=path, env=env, stderr=clf, stdout=subprocess.DEVNULL)
            srv2 = None
            try:
                wait_udp(srv1, p_0rtt)
                # Phase 1: Initial 1-RTT handshake -> ticket + 0-RTT TP cached
                transfer(cli, http_p, tcp_port)
                udp_transfer(cli, socks_p, udp_port)

                # Phase 2: Idle timeout -> reconnect must use & accept 0-RTT
                time.sleep(1.3)
                transfer(cli, http_p, tcp_port)
                udp_transfer(cli, socks_p, udp_port)

                # Phase 3: Restart server (fresh ticket key) -> 0-RTT rejected,
                # client must cleanly rebuild H3 & retry on 1-RTT without failing the transfer!
                srv1.terminate()
                srv1.wait(timeout=5)
                time.sleep(1.3)
                with open(srv2_log, "wb") as s2f:
                    srv2 = subprocess.Popen([server_bin, "run", "-c", "srv-0rtt.json", "-v"],
                                            cwd=path, stderr=s2f, stdout=subprocess.DEVNULL)
                    wait_udp(srv2, p_0rtt)
                    transfer(cli, http_p, tcp_port)
                    udp_transfer(cli, socks_p, udp_port)

                    # Phase 4: Next idle reconnect to srv2 must succeed with 0-RTT again
                    time.sleep(1.3)
                    transfer(cli, http_p, tcp_port)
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
        assert clog.count("h3: 0-RTT accepted by server") >= 2, f"expected >=2 h3 0-RTT accepts:\n{clog}"
        assert "h3: 0-RTT rejected by server" in clog, f"expected h3 0-RTT rejection fallback:\n{clog}"
        assert "h3 0-RTT accepted" in s1log, f"expected srv1 h3 0-RTT rx:\n{s1log}"
        assert "h3 0-RTT accepted" in s2log, f"expected srv2 h3 0-RTT rx:\n{s2log}"
        print("  h3 0-RTT resumption + server-restart rejection fallback: OK", flush=True)

    print("All XHTTP over HTTP/3 integration tests passed!", flush=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(tmp))
