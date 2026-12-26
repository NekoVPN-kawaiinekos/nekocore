# nekocore

A small, low-RAM proxy client core written in C99.

Built for places where Go and Rust cores struggle to fit: 128 MB routers, old Android phones, and CPUs without AES hardware. Ships as a static library (`libnekocore.a`) and a single CLI binary (~1.3 MB static musl with TLS + QUIC).

## Features

- **Protocols:** VLESS (TCP + UDP), Hysteria 2 (`QUIC=1`, BBR, Salamander obfs), DNSTT / NoizDNS (UDP DNS TXT or DoH)
- **Transports & masking:** XHTTP (`packet-up`, `stream-up`, `stream-one` with HTTP/2 mux), WebSocket, HTTPUpgrade, gRPC, `finalmask` (UDP mask chains + TCP `fragment`)
- **TLS:** OpenSSL or mbedTLS, plus built-in TLS 1.3 REALITY with `X25519MLKEM768` (ChaCha20-Poly1305 friendly)
- **Inbounds:** SOCKS5 (TCP + UDP), HTTP proxy, transparent TCP (`TPROXY` / `REDIRECT`), DNS forwarder, and dual-stack `TUN` (lwIP)
- **Routing & geofiles:** `proxy` / `direct` / `block` rules with TLS SNI & HTTP `Host` sniffing; reads Xray (`geosite.dat`, `geoip.dat`) and sing-box (`.srs` v1–v5, `.json`, `geosite.db`, `geoip.db`)
- **Subscriptions:** Xray JSON (single profile or array) and base64 `vless://`, `hy2://`, `dnstt://`, `noizdns://` share links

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

## Documentation

Full docs live on the [Wiki](https://github.com/NekoVPN-kawaiinekos/nekocore/wiki):

- [Building](https://github.com/NekoVPN-kawaiinekos/nekocore/wiki/Building) — Linux, static musl router builds (`mipsel`, `mips`, `armv7`, `aarch64`, `x86_64`), and Android NDK
- [Configuration & Routing](https://github.com/NekoVPN-kawaiinekos/nekocore/wiki/Configuration-and-Routing) — CLI flags, inbounds, outbounds, and Xray / sing-box geofiles
- [Architecture & Memory](https://github.com/NekoVPN-kawaiinekos/nekocore/wiki/Architecture-and-Memory) — code layout, protocol notes, and measured RAM usage
- [nekobridge](https://github.com/NekoVPN-kawaiinekos/nekocore/wiki/nekobridge) — optional loopback TLS 1.2 → TLS 1.3 proxy for legacy browsers

## License

Licensed under the [Mozilla Public License 2.0](LICENSE) (`MPL-2.0`).
Third-party components retain their own licenses — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
