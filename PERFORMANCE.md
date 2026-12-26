# Performance tuning and measurements

## Building for small devices

Size builds (`-Os` or `-Oz`) use `-O2` for selected crypto and checksum
objects. The cross-build scripts also optimize selected mbedTLS objects.
Use a distinct build directory when changing compiler flags. Native
`LTO=1` uses `build-lto` by default and requires an LTO-capable toolchain.

```sh
make -j4 LTO=1 CFLAGS="-Os -Werror" all
bash scripts/build-router-musl.sh armv7-neon out
LTO=1 bash scripts/build-router-musl.sh aarch64-crypto out
```

Only deploy these two specialized binaries on CPUs with the corresponding
extensions. Use `armv7` or `aarch64` for a mixed fleet. Runtime cipher
ordering cannot make an incompatible binary safe to run.

## Defaults and switches

* REALITY, mbedTLS and Hy2 prefer AES-128-GCM on supported CPUs with AES
  and carryless multiplication, otherwise ChaCha20-Poly1305. The peer
  still negotiates the suite. OpenSSL manages its own ordinary TLS order.
  REALITY seals the inner content type separately, saving a 16 KiB staging
  buffer per connection. The hybrid handshake and outer AEAD remain enabled.
* After connection setup, DIRECT and Hy2 TCP socket pairs share a relay
  thread with epoll on Linux and a poll fallback. Linux can use a shared
  nonblocking splice pipe. Only short writes need private pending buffers.
  Setup, authentication, resolution and dialing still use workers. TUN has
  its own poll loop for established DIRECT and multiplexed socket flows.
* Linux Hy2 batches up to 32 datagrams (8 in low-memory mode) and can use
  UDP segmentation for equal-size unmasked packets. Ordinary UDP batches
  receives and sends to individual destinations. Unsupported operations
  fall back to ordinary socket I/O.
* The resolver caches up to 128 successful lookups by host, port and
  socket type. The monotonic lifetime is capped at 60 seconds. The built-in
  DNS fallback can shorten it with DNS TTLs. Failed connects invalidate
  cached destinations.
* lwIP uses fixed pools and a 1 MiB heap. Build with `-DNK_LWIP_LIBC=1`
  in CFLAGS to compare with the libc allocator. Monitor pool pressure on
  workloads with many concurrent TUN flows.

Set these environment variables to `1` before starting the process.

| Variable | Effect |
|---|---|
| `NEKOCORE_PREFER_CHACHA` | Prefer ChaCha even when the CPU advertises AES acceleration. |
| `NEKOCORE_NO_SPLICE` | Use recv/send on the shared relay loop. |
| `NEKOCORE_POLL` | Force poll on that loop. |
| `NEKOCORE_UDP_SINGLE` | Disable UDP batching for comparison. |
| `NEKOCORE_UDP_GRO` | Request Linux UDP GRO for unmasked Hy2 in the normal memory profile. |
| `NEKOCORE_TFO` | Request TCP Fast Open for supported client-first HTTP/H2 connections. |
| `NEKOCORE_H2_LOOP` | Use the experimental shared H2Mux stream pump. TLS writes remain serialized. |
| `NEKOCORE_VNET_HDR` | Try checksum and TCP segmentation offload on a Linux TUN opened by the core. Externally supplied fds retain classic framing. |
| `NEKOCORE_KTLS` | Request Linux kTLS through OpenSSL when available and TCP fragmentation is off. Userspace TLS remains the fallback. |

## Reproducing the tests

Use the same compiler flags for both revisions. For DIRECT, pass either
binary to the new test script. It checks the initial payload, half-close,
a slow reader, byte integrity and shutdown with an active client.

```sh
export CFLAGS="-Os -Werror"
make all test bench dns-cache-test direct-test
make TLS=mbedtls all test bench dns-cache-test bridge-test
python3 tests/direct_integration.py build/openssl/nekocore
NEKOCORE_NO_SPLICE=1 python3 tests/direct_integration.py build/openssl/nekocore

# Local Xray and sing-box binaries must be on PATH for their respective tests.
NK_BENCH_MIB=4 make reality-test
NK_BENCH_MIB=4 NEKOCORE_H2_LOOP=1 make reality-test
NK_BENCH_MIB=4 NEKOCORE_UDP_SINGLE=1 make TLS=mbedtls QUIC=1 hy2-test
NK_BENCH_MIB=4 make TLS=mbedtls QUIC=1 hy2-test
NK_BENCH_MIB=4 NEKOCORE_UDP_GRO=1 make TLS=mbedtls QUIC=1 hy2-test
```

The DNS test uses GNU linker wrappers for the resolver and clock. The
standalone TUN test requires a disposable Linux network namespace with
iproute2, CAP_NET_ADMIN and /dev/net/tun. It configures a temporary interface.

```sh
NEKOCORE_VNET_HDR=1 python3 tests/vnet_integration.py build/openssl/nekocore
```

## Local results

Linux x86-64 Docker, GCC, OpenSSL, `-Os -Werror`. Medians of three runs
per build on loopback with 50 HTTP CONNECT clients, 57 MiB including echoes.
Throughput includes setup and a deliberate 100 ms delay on one reader.
TTFB starts with the CONNECT request and ends at the first echoed byte.
The benchmark reads VmRSS at the client barrier and VmHWM before shutdown.

| DIRECT metric | ed1a858 | Updated |
|---|---:|---:|
| Established process threads | 52 | 3 |
| Established RSS (KiB) | 7,052 | 5,020 |
| Peak RSS before shutdown (KiB) | 7,716 | 5,020 |
| TTFB p50 / p99 (ms) | 23.86 / 35.55 | 24.61 / 33.24 |
| Upload + echo (MiB/s) | 112.8 | 128.5 |
| System calls, separate single strace -D -fc run on core | 13,311 | 10,241 |

Timing varied between runs. In a separate three-run series, throughput
was 122.3 vs 128.3 MiB/s. Use the thread and memory figures as the more
repeatable signal. No router or Android device throughput was measured.

Single loopback samples over four streams with 32 MiB including echoes:

| Transport | Mode | MiB/s |
|---|---|---:|
| Hy2, sing-box | single / batch / batch with GRO requested | 127.6 / 131.0 / 138.9 |
| REALITY, Xray, stream-one | threaded / shared pump | 136.1 / 132.4 |
| REALITY, Xray, auto | threaded / shared pump | 120.4 / 123.0 |

The H2 pump stays opt-in given the mixed results. With mbedTLS on this host,
16 KiB split records measured 468.7 MiB/s for AES-128-GCM and 720.6 MiB/s for
ChaCha20-Poly1305 despite hardware AES support. Run `make TLS=mbedtls bench`
on the target before overriding the preference.

Stripped musl router binaries with Zig 0.14.1, mbedTLS 3.6.8 and QUIC,
without LTO, in bytes:

| Target | ed1a858 | Updated | Growth |
|---|---:|---:|---:|
| mipsel | 1,718,484 | 1,757,908 | 2.29% |
| armv7 | 1,240,024 | 1,277,928 | 3.06% |
| aarch64 | 1,266,056 | 1,295,720 | 2.34% |

Linux TUN testing exercised IPv4 and IPv6 with the virtio header and
segmentation enabled. The test kernel returned ENOENT for the TLS ULP,
so only the kTLS fallback was exercised. The custom REALITY implementation
continues to process records in userspace. There is no direct splice into
encrypted sockets or XTLS Vision mode.
