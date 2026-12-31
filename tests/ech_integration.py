#!/usr/bin/env python3
"""End-to-end integration tests for TLS 1.3 ECH (RFC 9849) in nekocore & nekoserver:
  1. nekocore ech-keygen CLI
  2. nekocore <-> nekoserver VLESS+XHTTP/H2 over ECH with a TCP wire-tap verifying:
     - outer public_name appears in plaintext on the wire
     - inner SNI NEVER appears in plaintext on the wire
     - full X.509 CA + inner-SNI verification passes
  3. ECH retry_configs automatic recovery (client starts with stale ECH key, server
     rejects & sends retry_configs, client verifies outer cert, updates cache, retries,
     and tunnels data end-to-end)
  4. VLESS+WS over ECH and VLESS+Vision over ECH
  5. Plain non-ECH client backward compatibility against ECH-enabled nekoserver
"""

import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

UUID = "11111111-2222-3333-4444-555555555555"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def gen_cert(tmpdir, names):
    """Generate an ECDSA P-256 self-signed cert with SANs for `names`."""
    key_path = os.path.join(tmpdir, "server.key")
    cert_path = os.path.join(tmpdir, "server.crt")
    san = ",".join(f"DNS:{n}" for n in names)
    subprocess.check_call(
        [
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-keyout", key_path, "-out", cert_path,
            "-days", "1", "-nodes",
            "-subj", f"/CN={names[0]}",
            "-addext", f"subjectAltName={san}",
            "-addext", "keyUsage=digitalSignature",
            "-addext", "extendedKeyUsage=serverAuth",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert_path, key_path


def run_echo_server(port, stop_ev):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    srv.settimeout(0.2)

    def handle(c):
        try:
            while True:
                d = c.recv(4096)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        finally:
            c.close()

    while not stop_ev.is_set():
        try:
            c, _ = srv.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()
        except socket.timeout:
            continue
        except OSError:
            break
    srv.close()


class WireTapProxy:
    """Transparent TCP forwarder that records all client->server wire bytes."""

    def __init__(self, target_port):
        self.listen_port = free_port()
        self.target_port = target_port
        self.stop_ev = threading.Event()
        self.c2s_bytes = bytearray()
        self.conn_count = 0
        self.lock = threading.Lock()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", self.listen_port))
        self.srv.listen(16)
        self.srv.settimeout(0.2)
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _pipe(self, src, dst, record):
        try:
            while True:
                d = src.recv(8192)
                if not d:
                    break
                if record:
                    with self.lock:
                        self.c2s_bytes.extend(d)
                dst.sendall(d)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def _handle(self, client):
        with self.lock:
            self.conn_count += 1
        try:
            remote = socket.create_connection(("127.0.0.1", self.target_port), timeout=3.0)
        except OSError:
            client.close()
            return
        t1 = threading.Thread(target=self._pipe, args=(client, remote, True), daemon=True)
        t2 = threading.Thread(target=self._pipe, args=(remote, client, False), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        client.close()
        remote.close()

    def _run(self):
        while not self.stop_ev.is_set():
            try:
                c, _ = self.srv.accept()
                threading.Thread(target=self._handle, args=(c,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break
        self.srv.close()

    def close(self):
        self.stop_ev.set()
        self.thread.join(timeout=2.0)


def socks5_echo(socks_port, echo_port, payload):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=5.0)
    s.settimeout(5.0)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", echo_port)
    s.sendall(req)
    rep = s.recv(10)
    assert len(rep) >= 4 and rep[1] == 0, f"SOCKS5 failed: {rep!r}"
    s.sendall(payload)
    got = bytearray()
    while len(got) < len(payload):
        chunk = s.recv(len(payload) - len(got))
        if not chunk:
            break
        got.extend(chunk)
    s.close()
    assert bytes(got) == payload, f"echo mismatch: got {len(got)}/{len(payload)} bytes"


def ech_keygen(client_bin, public_name):
    out = subprocess.check_output([client_bin, "ech-keygen", public_name], text=True)
    m_cfg = re.search(r"echConfigList:\s*(\S+)", out)
    m_key = re.search(r"echServerKeys:\s*(\S+)", out)
    assert m_cfg and m_key, f"unexpected ech-keygen output:\n{out}"
    return m_cfg.group(1), m_key.group(1)


def main():
    if len(sys.argv) < 3:
        print(f"usage: {sys.argv[0]} <nekocore> <nekoserver>")
        sys.exit(2)
    client_bin, server_bin = sys.argv[1], sys.argv[2]

    echo_port = free_port()
    stop_echo = threading.Event()
    threading.Thread(target=run_echo_server, args=(echo_port, stop_echo), daemon=True).start()

    with tempfile.TemporaryDirectory(prefix="nk_ech_test_") as tmpdir:
        outer_name = "outer-public.ech.test"
        inner_name = "secret-inner.ech.test"
        cert_path, key_path = gen_cert(tmpdir, [inner_name, outer_name])

        # 1. Keygen
        ech_cfg_live, ech_keys_live = ech_keygen(client_bin, outer_name)
        ech_cfg_stale, _ = ech_keygen(client_bin, outer_name)
        print("  [1/5] nekocore ech-keygen: OK")

        # Start nekoserver with 3 ECH-enabled inbounds: XHTTP, WS, TCP (Vision)
        srv_xhttp_port = free_port()
        srv_ws_port = free_port()
        srv_vision_port = free_port()
        srv_cfg = {
            "inbounds": [
                {
                    "tag": "xhttp-ech",
                    "listen": "127.0.0.1",
                    "port": srv_xhttp_port,
                    "protocol": "vless",
                    "settings": {"clients": [{"id": UUID, "email": "ech@test"}]},
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "tls",
                        "tlsSettings": {
                            "certificates": [{"certificateFile": cert_path, "keyFile": key_path}],
                            "echServerKeys": ech_keys_live,
                        },
                        "xhttpSettings": {"path": "/ech-xhttp"},
                    },
                },
                {
                    "tag": "ws-ech",
                    "listen": "127.0.0.1",
                    "port": srv_ws_port,
                    "protocol": "vless",
                    "settings": {"clients": [{"id": UUID}]},
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": {
                            "certificates": [{"certificateFile": cert_path, "keyFile": key_path}],
                            "echServerKeys": ech_keys_live,
                        },
                        "wsSettings": {"path": "/ech-ws"},
                    },
                },
                {
                    "tag": "vision-ech",
                    "listen": "127.0.0.1",
                    "port": srv_vision_port,
                    "protocol": "vless",
                    "settings": {"clients": [{"id": UUID, "flow": "xtls-rprx-vision"}]},
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "certificates": [{"certificateFile": cert_path, "keyFile": key_path}],
                            "echServerKeys": ech_keys_live,
                        },
                    },
                },
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        }
        srv_cfg_path = os.path.join(tmpdir, "server.json")
        with open(srv_cfg_path, "w") as f:
            json.dump(srv_cfg, f)

        srv_proc = subprocess.Popen(
            [server_bin, "-c", srv_cfg_path, "-v"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            for p in (srv_xhttp_port, srv_ws_port, srv_vision_port):
                assert wait_port(p), f"nekoserver failed to bind port {p}"

            # 2. XHTTP/H2 over ECH through WireTapProxy
            tap = WireTapProxy(srv_xhttp_port)
            socks_port = free_port()
            cl_cfg = {
                "outbounds": [{
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": tap.listen_port,
                                            "users": [{"id": UUID}]}]},
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": inner_name,
                            "alpn": ["h2"],
                            "echConfigList": ech_cfg_live,
                        },
                        "xhttpSettings": {"mode": "stream-one", "host": inner_name, "path": "/ech-xhttp"},
                    },
                }]
            }
            cl_path = os.path.join(tmpdir, "cl_xhttp.json")
            with open(cl_path, "w") as f:
                json.dump(cl_cfg, f)
            cl_proc = subprocess.Popen(
                [client_bin, "run", "-c", cl_path, "-l", f"127.0.0.1:{socks_port}",
                 "--ca", cert_path, "-v"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            try:
                assert wait_port(socks_port), "nekocore xhttp client failed to start"
                payload = b"ECH-XHTTP-H2-PAYLOAD-" * 200
                socks5_echo(socks_port, echo_port, payload)
                with tap.lock:
                    wire = bytes(tap.c2s_bytes)
                assert outer_name.encode() in wire, "outer public_name missing from wire!"
                assert inner_name.encode() not in wire, "LEAK: inner SNI appeared in plaintext on wire!"
                print("  [2/5] VLESS+XHTTP/H2 over TLS 1.3 ECH (wire-verified, 0 SNI leak): OK")
            finally:
                cl_proc.terminate()
                cl_proc.wait(timeout=3)
                tap.close()

            # 3. ECH retry_configs automatic recovery (stale ECH key -> server rejects & returns retry_configs)
            tap_retry = WireTapProxy(srv_xhttp_port)
            socks_port = free_port()
            cl_cfg["outbounds"][0]["settings"]["vnext"][0]["port"] = tap_retry.listen_port
            cl_cfg["outbounds"][0]["streamSettings"]["tlsSettings"]["echConfigList"] = ech_cfg_stale
            cl_retry_path = os.path.join(tmpdir, "cl_retry.json")
            with open(cl_retry_path, "w") as f:
                json.dump(cl_cfg, f)
            cl_proc = subprocess.Popen(
                [client_bin, "run", "-c", cl_retry_path, "-l", f"127.0.0.1:{socks_port}",
                 "--ca", cert_path, "-v"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            try:
                assert wait_port(socks_port), "nekocore retry client failed to start"
                socks5_echo(socks_port, echo_port, b"ECH-RETRY-RECOVERY-WORKS!" * 50)
                with tap_retry.lock:
                    wire = bytes(tap_retry.c2s_bytes)
                    conns = tap_retry.conn_count
                assert conns >= 2, f"expected >=2 connections (reject + retry), got {conns}"
                assert outer_name.encode() in wire
                assert inner_name.encode() not in wire, "LEAK: inner SNI appeared during retry!"
                print(f"  [3/5] ECH stale-key rejection -> retry_configs auto-recovery ({conns} conns): OK")
            finally:
                cl_proc.terminate()
                cl_proc.wait(timeout=3)
                tap_retry.close()

            # 4. WS + ECH and XTLS-Vision + ECH
            for label, port, net, flow, extra_ss in [
                ("WS", srv_ws_port, "ws", "", {"wsSettings": {"path": "/ech-ws", "host": inner_name}}),
                ("Vision", srv_vision_port, "tcp", "xtls-rprx-vision", {}),
            ]:
                socks_port = free_port()
                user = {"id": UUID}
                if flow:
                    user["flow"] = flow
                ss = {
                    "network": net,
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": inner_name,
                        "echConfigList": ech_cfg_live,
                    },
                }
                ss.update(extra_ss)
                cpath = os.path.join(tmpdir, f"cl_{label}.json")
                with open(cpath, "w") as f:
                    json.dump({"outbounds": [{
                        "tag": "p", "protocol": "vless",
                        "settings": {"vnext": [{"address": "127.0.0.1", "port": port, "users": [user]}]},
                        "streamSettings": ss,
                    }]}, f)
                cp = subprocess.Popen(
                    [client_bin, "run", "-c", cpath, "-l", f"127.0.0.1:{socks_port}",
                     "--ca", cert_path, "-v"],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                )
                try:
                    assert wait_port(socks_port)
                    socks5_echo(socks_port, echo_port, f"ECH-{label}-DATA-".encode() * 120)
                finally:
                    cp.terminate()
                    cp.wait(timeout=3)
            print("  [4/5] VLESS+WS over ECH & VLESS+Vision over ECH: OK")

            # 5. Plain non-ECH client -> ECH-enabled nekoserver (backward compatibility)
            socks_port = free_port()
            cl_plain = {
                "outbounds": [{
                    "tag": "p", "protocol": "vless",
                    "settings": {"vnext": [{"address": "127.0.0.1", "port": srv_xhttp_port,
                                            "users": [{"id": UUID}]}]},
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "tls",
                        "tlsSettings": {"serverName": inner_name, "alpn": ["h2"]},
                        "xhttpSettings": {"mode": "stream-one", "host": inner_name, "path": "/ech-xhttp"},
                    },
                }]
            }
            cpath = os.path.join(tmpdir, "cl_plain.json")
            with open(cpath, "w") as f:
                json.dump(cl_plain, f)
            cp = subprocess.Popen(
                [client_bin, "run", "-c", cpath, "-l", f"127.0.0.1:{socks_port}",
                 "--ca", cert_path, "-v"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            try:
                assert wait_port(socks_port)
                socks5_echo(socks_port, echo_port, b"PLAIN-CLIENT-TO-ECH-SERVER!" * 40)
                print("  [5/5] Non-ECH TLS 1.3 client -> ECH-enabled nekoserver: OK")
            finally:
                cp.terminate()
                cp.wait(timeout=3)

        finally:
            srv_proc.terminate()
            srv_proc.wait(timeout=3)
            stop_echo.set()

    print("ech_integration: ALL PASSED")


if __name__ == "__main__":
    main()
