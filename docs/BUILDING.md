# Building

Requirements: a C99 compiler (C11 for `QUIC=1`), `make`, `pthreads`, and OpenSSL or mbedTLS headers.

## Linux (host)

```sh
make                      # OpenSSL backend
make TLS=mbedtls          # mbedTLS backend
make TLS=mbedtls QUIC=1   # mbedTLS + Hysteria 2 (build/mbedtls-hy2/nekocore)
```

With `QUIC=1`, `scripts/prepare-quic.sh` uses the `third_party/quic/` git submodules if checked out (`git submodule update --init`), or falls back to fetching SHA-256-verified tarballs for `ngtcp2`, `nghttp3`, and `picotls`. mbedTLS must be built with `MBEDTLS_THREADING_C` and `MBEDTLS_THREADING_PTHREAD` enabled.

### Tests

```sh
make test                         # C unit tests (config, crypto, dnstt, geo, h2, h2mux, json, mlkem)
make integration                  # loopback & TUN integration tests (Python 3)
make reality-test                 # loopback Xray REALITY echo test (needs xray on PATH)
make TLS=mbedtls QUIC=1 hy2-test  # loopback sing-box Hy2 test (needs sing-box on PATH)
make TLS=mbedtls bridge-test      # nekobridge TLS 1.2 -> 1.3 tests
```

## Routers (static musl)

`scripts/build-router-musl.sh` cross-compiles a self-contained static musl binary with mbedTLS 3.6.8 and QUIC/Hy2 using [`zig cc`](https://ziglang.org/):

```sh
scripts/build-router-musl.sh mipsel  out/   # MT7621 / Keenetic / Wive-NG / OpenWrt
scripts/build-router-musl.sh mips    out/   # big-endian MIPS
scripts/build-router-musl.sh armv7   out/   # ARMv7hf routers
scripts/build-router-musl.sh aarch64 out/   # ARM64 routers
scripts/build-router-musl.sh x86_64  out/   # x86_64 routers / Linux
```

Set `NEKOCORE_MUSL_QUIC=0` to omit Hysteria 2 for a smaller binary, or build directly with any OpenWrt / musl toolchain:

```sh
make CC=mipsel-openwrt-linux-musl-gcc TLS=mbedtls
```

## Android

`scripts/build-android.sh` cross-compiles a static mbedTLS binary using the Android NDK (fetches and verifies mbedTLS 3.6.8 + QUIC dependencies automatically):

```sh
NEKOCORE_ANDROID_API=21 scripts/build-android.sh "$ANDROID_NDK_HOME" arm64-v8a out/arm64
NEKOCORE_ANDROID_API=19 scripts/build-android.sh "$ANDROID_NDK_HOME" armeabi-v7a out/armv7
NEKOCORE_ANDROID_API=19 scripts/build-android.sh "$ANDROID_NDK_HOME" x86 out/x86
```

- Uses PIE on API 16+ (including API 19 KitKat) and non-PIE when targeting older NDK r15c builds (API 9/14).
- Optional `NEKOCORE_ANDROID_LEGACY_CA=/path/to/root.pem` embeds an extra root CA for API 19–24 devices with outdated system roots.
- Pass `--ca /path/to/roots.pem` (or `SSL_CERT_FILE`) on standalone CLI runs if system CAs are missing.
