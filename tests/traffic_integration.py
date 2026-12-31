#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Exercise the same inherited traffic mapping that Lite uses, over loopback."""
import json
import os
import struct
import subprocess
import sys
import tempfile
import threading
from anytls_integration import (free_port, free_udp_port, run_tcp_echo, run_udp_echo,
                                socks5_tcp_echo, socks5_udp_echo, wait_port)


def check(binary, buffered):
    stop = threading.Event()
    port, tcp, udp = free_port(), free_port(), free_udp_port()
    for fn, target in [(run_tcp_echo, tcp), (run_udp_echo, udp)]:
        threading.Thread(target=fn, args=(target, stop), daemon=True).start()
    config = {
        "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": port,
                      "settings": {"udp": True}}],
        "outbounds": [{"type": "anytls", "server": "127.0.0.1", "password": "test"}],
        "routing": {"rules": [{"type": "field", "ip_is_private": True, "outboundTag": "direct"}]},
    }
    env = os.environ.copy()
    if buffered:
        env["NEKOCORE_NO_SPLICE"] = "1"
    with tempfile.NamedTemporaryFile("w") as cfg, tempfile.TemporaryFile() as stats:
        json.dump(config, cfg)
        cfg.flush()
        stats.truncate(12)
        proc = subprocess.Popen([binary, "run", "-c", cfg.name, "--traffic-fd", str(stats.fileno())],
                                pass_fds=(stats.fileno(),), env=env)
        try:
            assert wait_port(port)
            assert struct.unpack("=III", os.pread(stats.fileno(), 12, 0)) == (1, 0, 0)
            socks5_tcp_echo(port, tcp, b"x" * 32769)
            socks5_udp_echo(port, udp, b"payload")
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            stop.set()
        counters = struct.unpack("=III", os.pread(stats.fileno(), 12, 0))
        # The UDP echo server prepends "UDP:" to the reply.
        assert counters == (1, 32780, 32776), counters


if __name__ == "__main__":
    for mode in [False, True]:
        check(sys.argv[1], mode)
    print("traffic_integration ok")
