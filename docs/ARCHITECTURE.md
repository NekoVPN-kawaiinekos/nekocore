# Architecture & Memory

## Code layout

| Area | Files | Notes |
| --- | --- | --- |
| Config & CLI | `main.c`, `config.c`, `json.c`, `arena.c`, `fetch.c`, `util.c` | Single-arena config parsing; freed in one shot |
| Routing & Geo | `geo.c`, `inflate.c` | Xray `.dat`, sing-box `.srs`/`.json`/`.db`, MMDB, SNI/Host sniffer |
| TLS & Crypto | `tls.c`, `tls_openssl.c`, `tls_mbedtls.c`, `tls13.c`, `crypto.c`, `x25519.c`, `mlkem.c` | Custom TLS 1.3 REALITY client with `X25519MLKEM768` |
| Transports | `xhttp.c`, `http.c`, `h2.c`, `h2mux.c`, `ws.c`, `grpc.c`, `vless.c`, `finalmask.c` | VLESS over XHTTP, WS, HTTPUpgrade, gRPC, UDP/TCP masks |
| Hysteria 2 | `hy2.c`, `hy2_tls.c`, `hy2_wire.c` | Single QUIC worker (`ngtcp2` + `nghttp3` + `picotls`) |
| DNSTT / NoizDNS | `dnstt.c`, `dnstt_kcp.c`, `dnstt_noise.c` | Base32/Base36/Hex DNS TXT & DoH, KCP, Noise NK, smux v2 |
| Runtime & TUN | `runtime.c`, `link.c`, `socks5.c`, `udp.c`, `tun.c`, `net.c` | Listeners, worker threads, lwIP dual-stack TUN |

## Data flow

```text
SOCKS5 / HTTP / TPROXY / REDIRECT / TUN (lwIP)
        |
        +--> optional SNI / HTTP Host sniff + nk_router_match()
                |
                +--> block   (drop / close)
                +--> direct  (nk_tcp_connect / nk_udp_connect with SO_MARK)
                +--> proxy   (nk_link -> VLESS / Hysteria 2 / DNSTT)
```

- **Threading:** Each TCP proxy connection uses 96 KiB worker stacks. REALITY `stream-one` shares a multiplexed HTTP/2 pool (`h2mux.c`), Hysteria 2 runs a single QUIC event loop sharing one connection across streams/datagrams, and TUN owns lwIP on one thread with off-thread per-flow workers so slow handshakes never stall packet I/O.
- **REALITY:** Offers `X25519MLKEM768` + plain `X25519`, authenticates via AES-256-GCM encrypted session ID (`HKDF-SHA256` over shared X25519 secret), and verifies the server certificate's Ed25519 key with `HMAC-SHA512`. Prefers `TLS_CHACHA20_POLY1305_SHA256` so devices without AES-NI stay fast.
- **Android VPN IPC:** `--tun-socket <abstract-name>` receives the TUN fd via `SCM_RIGHTS` plus MTU and config JSON, verifies peer UID/PID, and (protocol v2) passes upstream socket fds back for `VpnService.protect()`.

## Memory footprint

Designed to stay well inside 128 MB routers and old phones:

| Workload (static musl / mbedTLS) | Peak RSS |
| --- | --- |
| Minimal config, idle (`-test`) | ~0.5 MB |
| + sing-box `.srs` (20k domains succinct trie + 10k IPv4 CIDRs) | ~1.0 MB (+0.5 MB) |
| + Xray `.dat` (20k loaded domains + 10k IPv4 CIDRs) | ~1.7 MB (+1.1 MB) |
| Live router TUN / REDIRECT (MT7621, 128 MB RAM, VLESS XHTTP / Hy2) | ~4–8 MB |

### Why geofiles stay small

- **IPs** are coalesced into sorted `[from, to]` intervals (8 bytes per IPv4 range, 32 bytes per IPv6 range) and binary-searched.
- **sing-box `.srs` domains** stay in their compact succinct trie directly (~2–4 bytes/domain, zero string unpacking).
- **Xray `.dat` files** are `mmap`'d and scanned once so unused tags allocate nothing; loaded domains live in one flat reversed-string buffer with a sorted offset table.
- **Tuning:** use `--max-conns N` to cap concurrency (XHTTP posts are capped at 16 KiB; worker stacks are 96 KiB).
