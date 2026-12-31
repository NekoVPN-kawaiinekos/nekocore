# nekocore

A small, low-RAM proxy client core written in C99.

Built for places where Go and Rust cores struggle to fit: 128 MB routers, old Android phones, and CPUs without AES hardware. Ships as a static library (`libnekocore.a`) and a single CLI binary (~1.3 MB static musl with TLS + QUIC).

## Features

- **Protocols:** VLESS (TCP + UDP, VLESS Encryption `mlkem768x25519plus`, `xtls-rprx-vision`, `sing-mux`/`smux` v2 + padding), AnyTLS v2 (TLS/ECH/REALITY, dynamic padding scheme, multiplexed TCP + UoT v2 UDP), Hysteria 2 (`QUIC=1`, 0-RTT resumption, Brutal CC + pacing, BBR/Cubic/Reno, Salamander obfs, port hopping `mport`), WireGuard / AmneziaWG, DNSTT / NoizDNS (UDP DNS TXT or DoH)
- **Transports & masking:** Raw TCP, XHTTP (`packet-up`, `stream-up`, `stream-one` with HTTP/2 and HTTP/3/QUIC 0-RTT mux), WebSocket, HTTPUpgrade, gRPC, `finalmask` (UDP mask chains + TCP/TLS `fragment`), automatic Linux TCP BBR (`bbr2` → `bbr`) and `TCP_NOTSENT_LOWAT`
- **TLS:** OpenSSL or mbedTLS, plus built-in TLS 1.3 REALITY and RFC 9849 ECH (Encrypted Client Hello with HPKE X25519, DNS HTTPS RR / DoH fetching, `retry_configs` recovery, and `X25519MLKEM768`; runtime AES-NI/AESCE detection, ChaCha20-Poly1305 friendly)
- **Inbounds:** SOCKS5 (TCP + UDP), HTTP proxy, transparent TCP (`TPROXY` / `REDIRECT`), DNS forwarder, and dual-stack `TUN` (lwIP)
- **Routing & geofiles:** `proxy` / `direct` / `block` rules with TLS SNI & HTTP `Host` sniffing; reads Xray (`geosite.dat`, `geoip.dat`) and sing-box (`.srs` v1–v5, `.json`, `geosite.db`, `geoip.db`)
- **Subscriptions:** Xray JSON (single profile or array) and base64 `vless://`, `anytls://`, `hy2://`, `wireguard://`/`amneziawg://`, `dnstt://`, `noizdns://` share links

See [Performance tuning and measurements](PERFORMANCE.md) for build options, runtime switches and reproducible loopback tests.

## Quick start

```sh
# Linux (OpenSSL)
make

# mbedTLS (recommended for routers & Android)
make TLS=mbedtls

# mbedTLS + Hysteria 2 (outputs build/mbedtls-hy2/nekocore)
make TLS=mbedtls QUIC=1
```

Run a config and test it:

```sh
# Validate config and geofiles without opening sockets
./build/mbedtls-hy2/nekocore run -test -c config.json

# Start listeners from config (defaults to SOCKS5 on 127.0.0.1:10808)
./build/mbedtls-hy2/nekocore run -c config.json

# Quick check
curl --socks5-hostname 127.0.0.1:10808 https://example.com/
```

Fetch and inspect a subscription:

```sh
./build/mbedtls-hy2/nekocore sub 'https://example.com/sub' -A 'Happ/2.15.0' -o sub.json
./build/mbedtls-hy2/nekocore list -c sub.json
./build/mbedtls-hy2/nekocore run -c sub.json -p 0 -l 127.0.0.1:10808
```

## Android network selection

On Android 6 or later, a launcher can pass `Long.toHexString(network.getNetworkHandle())`
in the child environment as `NEKOCORE_ANDROID_NETWORK`. The NDK executable uses
`android_setprocnetwork` at startup for DNS and sockets. An unavailable binding
logs a warning and leaves Android's default routing in effect. Launch a new child
when the selected network changes. Omit the variable for normal platform routing.

## VLESS transport compatibility

Use `network: "tcp"` or `"raw"` in Xray JSON, or `type=tcp` or `type=raw` in a share link.
Raw VLESS supports TCP and length-prefixed UDP over TLS, REALITY and plain TCP.
Use TLS or REALITY on untrusted networks. Plain TCP sends the VLESS request in cleartext.
Raw TCP accepts an empty flow or, with TLS or REALITY, `xtls-rprx-vision` and
`xtls-rprx-vision-udp443`. A Vision link can omit `type`. Other links without
`type` retain the legacy XHTTP default. Xray JSON defaults to TCP when `network`
is absent. VLESS Encryption (`mlkem768x25519plus` in `native`, `xorpub`, or `random` mode,
`1rtt`/`0rtt`, X25519 or ML-KEM-768 keys) works over TCP, XHTTP, WS, HTTPUpgrade, gRPC,
and `sing-mux` without Vision. Custom TCP headers are unsupported.

For peers that support sing-mux, use `multiplex.enabled` with `protocol` set to
`smux` on TCP, WebSocket or HTTPUpgrade without Vision. Legacy Xray `mux`
settings only enable sing-mux with an explicit `protocol` of `smux`. When the
pool reaches its stream limit, new connections can fail until a slot opens.
Existing streams stay connected.

The client also accepts `splithttp` for XHTTP and `websocket` for WS. For XHTTP with
separate `downloadSettings`, the download inherits the upload's TLS fragmentation
settings unless it supplies its own. Set `sockopt.tls_fragment` to `"segment"` or
`"record"` on the relevant stream. The existing `tls_fragment: true` and
`tls_record_fragment: true` flags still work. These settings are optional.

## Server (`nekoserver`)

An opt-in, standalone VLESS and Hysteria 2 server lives under `server/` for low-RAM VPS nodes (~1–9 MiB RSS depending on active inbounds, ~940 KB Alpine/musl LTO binary with QUIC). It is never compiled into `nekocore` or `libnekocore.a`, and skips client-only pieces (lwIP, TUN, SOCKS5, WireGuard, DNSTT).

Supports REALITY (`X25519MLKEM768` + fallback), TLS 1.3 ECH (`echServerKeys` / `tls.ech.key` + `retry_configs`), AnyTLS v2 (`padding_scheme`, multiplexed TCP + UoT v2 UDP), VLESS Encryption (`mlkem768x25519plus` + `0-RTT` ticket cache), standard TLS, plaintext, XTLS-Vision, full multi-target XUDP (Cone NAT across all transports), `sing-mux` (`smux` v2), XHTTP (HTTP/1.1, HTTP/2, and `QUIC=1` HTTP/3 w/ 0-RTT incl. dual-stack `["h3","h2"]`), WS/HTTPUpgrade/gRPC/raw TCP, Hysteria 2 (`QUIC=1`, 0-RTT session tickets, Brutal CC + pacing, Salamander/UDP `finalmask`, UDP GSO/GRO, BBR/Cubic/Reno), chained VLESS outbounds with `leastPing` balancers, automatic TCP BBR + `TCP_NOTSENT_LOWAT`, and a Unix-domain control API (`--api-socket`).

```sh
make server                                # OpenSSL VLESS server
make TLS=openssl QUIC=1 LTO=1 server       # + Hysteria 2 (requires OpenSSL 3.5+)
./build/openssl/nekoserver keygen          # generates REALITY keys, UUID, ShortId
./build/openssl/nekoserver vlessenc        # generates VLESS Encryption X25519 + ML-KEM-768 pairs
./build/openssl/nekoserver -c examples/server-reality-xhttp.json
```

## Documentation

Full docs live on the [Wiki](https://github.com/NekoVPN-kawaiinekos/nekocore/wiki):

- [Building](https://github.com/NekoVPN-kawaiinekos/nekocore/wiki/Building) — Linux, Alpine/musl, static musl router builds (`mipsel`, `mips`, `armv7`, `aarch64`, `x86_64`), and Android NDK
- [Configuration & Routing](https://github.com/NekoVPN-kawaiinekos/nekocore/wiki/Configuration-and-Routing) — CLI flags, inbounds, outbounds, congestion control, and Xray / sing-box geofiles
- [Server](https://github.com/NekoVPN-kawaiinekos/nekocore/wiki/Server) — `nekoserver` setup, REALITY, Hysteria 2, Vision, `smux`, control API, and Alpine/musl VPS builds
- [Architecture & Memory](https://github.com/NekoVPN-kawaiinekos/nekocore/wiki/Architecture-and-Memory) — code layout, protocol notes, and measured RAM usage
- [nekobridge](https://github.com/NekoVPN-kawaiinekos/nekocore/wiki/nekobridge) — optional loopback TLS 1.2 → TLS 1.3 proxy for legacy browsers

## License

Licensed under the [Mozilla Public License 2.0](LICENSE) (`MPL-2.0`).
Third-party components retain their own licenses — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
