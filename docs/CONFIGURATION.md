# Configuration & Routing

`nekocore` accepts Xray-style JSON configs (single object or array of profiles) as well as base64-encoded share links (`vless://`, `hy2://`, `hysteria2://`, `dnstt://`, `noizdns://`). See [examples/local-xhttp.json](../examples/local-xhttp.json) for a minimal example.

## CLI options (`nekocore run`)

| Flag | Description |
| --- | --- |
| `-c <file>` | Config file (JSON or share links) |
| `-test` / `--test` | Validate config & geofiles and exit |
| `-p <n>` | Profile index when config is a JSON array (default `0`) |
| `-t <tag>` | Outbound tag (default: first supported outbound) |
| `-l <host:port>` | Override inbounds with a single SOCKS5 listener |
| `--tun <ifname>` | Open and serve a Linux TUN interface (e.g. `neko0`) |
| `--mtu <n>` | TUN MTU (`1280`–`1500`) |
| `--mark <n>` | Set Linux `SO_MARK` on outbound sockets (loop prevention) |
| `--asset-dir <dir>` | Directory for geofiles (overrides `XRAY_LOCATION_ASSET`) |
| `--ca <pem>` | Extra CA bundle (falls back to `SSL_CERT_FILE`) |
| `--insecure` | Skip TLS certificate verification (ignored by Hysteria 2) |
| `--max-conns <n>` | Max concurrent connections (default `128`) |
| `--http1` | Force HTTP/1.1 instead of HTTP/2 |
| `-v` / `-q` | More / less logging |

## Inbounds

- **`socks`** — SOCKS5 (`CONNECT` + `UDP ASSOCIATE`, optional `password` auth)
- **`http`** — HTTP `CONNECT` and plain HTTP forwarding (optional Basic auth)
- **`dokodemo-door`** — fixed target forwarding (TCP + UDP, useful for DNS), or transparent TCP when `streamSettings.sockopt.tproxy` is `"tproxy"` or `"redirect"`
- **`tun`** — Linux `/dev/net/tun` (`settings.name` / `interfaceName`, `settings.MTU`), or an externally supplied fd via `--tun-fd` / `--tun-socket`

## Outbounds

- **`vless`** — `xhttp` (`packet-up`, `stream-up`, `stream-one` + `xmux` + padding/placement/headers), `ws`, `httpupgrade`, `grpc`, `dnstt` / `noizdns`; security `none`, `tls`, or `reality` (`X25519MLKEM768`)
- **`hysteria`** (v2, requires `QUIC=1`) — QUIC v1 / HTTP/3 auth, BBR, optional `obfs=salamander` and `finalmask.udp` chains; requires a trusted certificate
- **`dnstt` / `noizdns`** — standalone DNS tunnel over UDP DNS TXT or DoH (Base32/Base36/Hex, KCP, Noise NK, smux v2)
- **`freedom` / `direct`** and **`blackhole` / `block`** — direct bypass and reject targets for routing rules

Set `streamSettings.sockopt.mark` on an outbound (or pass `--mark`) when running transparent proxy / TUN on Linux routers so outbound and `direct` sockets bypass your redirect rules.

## Routing & Geofiles

Both **Xray `"routing"`** and **sing-box `"route"`** sections are supported (and can be combined). For transparent `TPROXY`, `REDIRECT`, and `TUN` connections where the destination is an IP address, `nekocore` peeks the initial TCP bytes to sniff TLS SNI and HTTP `Host` headers.

Asset files are searched in: `--asset-dir` → `XRAY_LOCATION_ASSET` → config file directory → current directory.

### Xray format (`.dat`)

```json
"routing": {
  "rules": [
    { "type": "field", "ip": ["geoip:private", "geoip:ru"], "outboundTag": "direct" },
    { "type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block" },
    { "type": "field", "domain": ["geosite:category-ru", "domain:example.org"], "outboundTag": "direct" }
  ]
}
```

- Supported domain prefixes: `geosite:<tag>[@attr]`, `ext:<file>:<tag>`, `domain:`, `full:`, `keyword:`, `regexp:`.
- Supported IP prefixes: `geoip:<code>` (`geoip:private` is built-in), `ext:<file>:<code>`, or raw CIDRs.
- `geosite.dat` and `geoip.dat` are streamed via `mmap`: only tags referenced by your rules are decoded into RAM.

### sing-box format (`.srs`, `.json`, `.db`)

```json
"route": {
  "rule_set": [
    { "tag": "ads", "type": "local", "format": "binary", "path": "geosite-ads.srs" },
    { "tag": "ru-ip", "type": "local", "format": "binary", "path": "geoip-ru.srs" }
  ],
  "rules": [
    { "rule_set": ["ads"], "action": "reject" },
    { "rule_set": ["ru-ip"], "outbound": "direct" }
  ],
  "final": "proxy"
}
```

- Binary `.srs` rule-sets (v1–v5) are loaded directly into the native succinct domain trie and merged IP range tables without unpacking strings.
- Source `.json` rule-sets and legacy sing-box `geosite.db` / `geoip.db` (MaxMind MMDB) also work (including via `ext:custom.db:tag` or automatic fallback when `.dat` is absent).

## Unsupported

VMess, Trojan, Shadowsocks, XTLS Vision, XUDP/mux, transparent UDP (`TPROXY` UDP), ICMP tunneling, Hysteria 2 port hopping / Brutal / cert pinning.
