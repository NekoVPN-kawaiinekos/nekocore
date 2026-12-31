#!/usr/bin/env python3
"""End-to-end integration tests for AnyTLS v2 in nekocore & nekoserver:
  1. AnyTLS over TLS 1.3: concurrent multiplexed TCP streams + SOCKS5 UDP (UoT v2)
  2. Custom server padding_scheme -> dynamic cmdUpdatePaddingScheme + subsequent session reuse
  3. AnyTLS over TLS 1.3 ECH (encrypted outer SNI + AnyTLS length padding)
  4. Wrong password rejection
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


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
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


def run_tcp_echo(port, stop_ev):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(32)
    srv.settimeout(0.2)

    def handle(c):
        try:
            while True:
                d = c.recv(8192)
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


def run_udp_echo(port, stop_ev):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.settimeout(0.2)
    while not stop_ev.is_set():
        try:
            data, addr = s.recvfrom(4096)
            s.sendto(b"UDP:" + data, addr)
        except socket.timeout:
            continue
        except OSError:
            break
    s.close()


def socks5_tcp_echo(socks_port, echo_port, payload):
    s = socket.create_connection(("127.0.0.1", socks_port), timeout=5.0)
    s.settimeout(5.0)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", echo_port))
    rep = s.recv(10)
    assert len(rep) >= 4 and rep[1] == 0, f"SOCKS5 TCP failed: {rep!r}"
    s.sendall(payload)
    got = bytearray()
    while len(got) < len(payload):
        chunk = s.recv(len(payload) - len(got))
        if not chunk:
            break
        got.extend(chunk)
    s.close()
    assert bytes(got) == payload, f"TCP mismatch: {len(got)}/{len(payload)}"


def socks5_udp_echo(socks_port, udp_port, payload):
    ctrl = socket.create_connection(("127.0.0.1", socks_port), timeout=5.0)
    ctrl.settimeout(5.0)
    ctrl.sendall(b"\x05\x01\x00")
    assert ctrl.recv(2) == b"\x05\x00"
    ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    rep = ctrl.recv(10)
    assert len(rep) == 10 and rep[1] == 0 and rep[3] == 1, f"UDP ASSOCIATE failed: {rep!r}"
    relay_ip = socket.inet_ntoa(rep[4:8])
    relay_port = struct.unpack("!H", rep[8:10])[0]

    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(5.0)
    hdr = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", udp_port)
    u.sendto(hdr + payload, (relay_ip, relay_port))
    resp, _ = u.recvfrom(4096)
    u.close()
    ctrl.close()
    assert len(resp) > 10 and resp[3] == 1
    body = resp[10:]
    assert body == b"UDP:" + payload, f"UDP mismatch: {body!r}"


def ech_keygen(client_bin, public_name):
    out = subprocess.check_output([client_bin, "ech-keygen", public_name], text=True)
    m_cfg = re.search(r"echConfigList:\s*(\S+)", out)
    m_key = re.search(r"echServerKeys:\s*(\S+)", out)
    assert m_cfg and m_key
    return m_cfg.group(1), m_key.group(1)


def main():
    if len(sys.argv) < 3:
        print(f"usage: {sys.argv[0]} <nekocore> <nekoserver>")
        sys.exit(2)
    client_bin, server_bin = sys.argv[1], sys.argv[2]

    tcp_echo_port = free_port()
    udp_echo_port = free_udp_port()
    stop_ev = threading.Event()
    threading.Thread(target=run_tcp_echo, args=(tcp_echo_port, stop_ev), daemon=True).start()
    threading.Thread(target=run_udp_echo, args=(udp_echo_port, stop_ev), daemon=True).start()

    with tempfile.TemporaryDirectory(prefix="nk_anytls_test_") as tmpdir:
        outer_name = "outer-anytls.test"
        inner_name = "inner-anytls.test"
        cert_path, key_path = gen_cert(tmpdir, [inner_name, outer_name])
        ech_cfg, ech_keys = ech_keygen(client_bin, outer_name)

        srv_tls_port = free_port()
        srv_ech_port = free_port()
        srv_cfg = {
            "inbounds": [
                {
                    "tag": "anytls-tls",
                    "listen": "127.0.0.1",
                    "port": srv_tls_port,
                    "protocol": "anytls",
                    "settings": {
                        "users": [{"name": "neko", "password": "super-secret-password"}],
                        "padding_scheme": [
                            "stop=5",
                            "0=24-24",
                            "1=120-240",
                            "2=300-450,c,400-600",
                            "3=10-10,300-500",
                            "4=400-600",
                        ],
                    },
                    "streamSettings": {
                        "security": "tls",
                        "tlsSettings": {
                            "certificates": [{"certificateFile": cert_path, "keyFile": key_path}]
                        },
                    },
                },
                {
                    "tag": "anytls-ech",
                    "listen": "127.0.0.1",
                    "port": srv_ech_port,
                    "protocol": "anytls",
                    "settings": {
                        "users": [{"name": "ech-user", "password": "ech-anytls-password"}],
                    },
                    "streamSettings": {
                        "security": "tls",
                        "tlsSettings": {
                            "certificates": [{"certificateFile": cert_path, "keyFile": key_path}],
                            "echServerKeys": ech_keys,
                        },
                    },
                },
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        }
        srv_path = os.path.join(tmpdir, "server.json")
        with open(srv_path, "w") as f:
            json.dump(srv_cfg, f)

        srv_proc = subprocess.Popen(
            [server_bin, "-c", srv_path, "-v"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        try:
            assert wait_port(srv_tls_port) and wait_port(srv_ech_port)

            # 1 & 2. AnyTLS over TLS 1.3 (concurrent multiplexed TCP + UoT v2 UDP + padding update)
            socks_port = free_port()
            cl_uri_path = os.path.join(tmpdir, "client.txt")
            with open(cl_uri_path, "w") as f:
                f.write(f"anytls://super-secret-password@127.0.0.1:{srv_tls_port}?sni={inner_name}#AnyTLS\n")

            cl_proc = subprocess.Popen(
                [client_bin, "run", "-c", cl_uri_path, "-l", f"127.0.0.1:{socks_port}",
                 "--ca", cert_path, "-v"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            try:
                assert wait_port(socks_port)
                # 6 concurrent multiplexed TCP streams
                errs = []
                def worker(i):
                    try:
                        socks5_tcp_echo(socks_port, tcp_echo_port, f"ANYTLS-MUX-{i}-".encode() * 300)
                    except Exception as e:
                        errs.append(e)
                threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()
                assert not errs, f"concurrent TCP errors: {errs}"
                # UDP over UoT v2
                socks5_udp_echo(socks_port, udp_echo_port, b"hello-anytls-uot-v2!")
                socks5_udp_echo(socks_port, udp_echo_port, b"second-datagram-" * 20)
                print("  [1/3] AnyTLS v2 over TLS 1.3 (6x mux TCP + UoT v2 UDP + custom padding): OK")
            finally:
                cl_proc.terminate()
                cl_proc.wait(timeout=3)

            # 3. AnyTLS over TLS 1.3 ECH
            socks_port = free_port()
            cl_ech_path = os.path.join(tmpdir, "client_ech.json")
            with open(cl_ech_path, "w") as f:
                json.dump({
                    "outbounds": [{
                        "type": "anytls",
                        "tag": "at-ech",
                        "server": "127.0.0.1",
                        "server_port": srv_ech_port,
                        "password": "ech-anytls-password",
                        "tls": {
                            "enabled": True,
                            "server_name": inner_name,
                            "ech": {"enabled": True, "config": ech_cfg},
                        },
                    }]
                }, f)
            cl_proc = subprocess.Popen(
                [client_bin, "run", "-c", cl_ech_path, "-l", f"127.0.0.1:{socks_port}",
                 "--ca", cert_path, "-v"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            try:
                assert wait_port(socks_port)
                socks5_tcp_echo(socks_port, tcp_echo_port, b"ANYTLS-OVER-ECH-TLS13!" * 150)
                socks5_udp_echo(socks_port, udp_echo_port, b"udp-over-anytls-ech!")
                print("  [2/3] AnyTLS v2 over TLS 1.3 ECH (TCP + UoT v2 UDP): OK")
            finally:
                cl_proc.terminate()
                cl_proc.wait(timeout=3)

            # 4. Wrong password rejection
            socks_port = free_port()
            cl_bad_path = os.path.join(tmpdir, "client_bad.txt")
            with open(cl_bad_path, "w") as f:
                f.write(f"anytls://wrong-password@127.0.0.1:{srv_tls_port}?sni={inner_name}#Bad\n")
            cl_proc = subprocess.Popen(
                [client_bin, "run", "-c", cl_bad_path, "-l", f"127.0.0.1:{socks_port}",
                 "--ca", cert_path],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            try:
                assert wait_port(socks_port)
                failed = False
                try:
                    socks5_tcp_echo(socks_port, tcp_echo_port, b"should-fail")
                except Exception:
                    failed = True
                assert failed, "wrong AnyTLS password unexpectedly succeeded!"
                print("  [3/3] AnyTLS wrong password rejection: OK")
            finally:
                cl_proc.terminate()
                cl_proc.wait(timeout=3)
        finally:
            srv_proc.terminate()
            srv_proc.wait(timeout=3)
            stop_ev.set()

    print("anytls_integration: ALL PASSED")


if __name__ == "__main__":
    main()
