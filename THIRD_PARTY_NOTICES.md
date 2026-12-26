# Third-party notices

## mlkem-native

`third_party/mlkem/` contains the portable C sources of
[mlkem-native](https://github.com/pq-code-package/mlkem-native), a fork of the
public-domain Kyber reference implementation.

Copyright (c) The mlkem-native project authors.

Licensed under your choice of Apache-2.0, ISC or MIT. The full license text is
in `third_party/mlkem/LICENSE`.

## lwIP

`third_party/lwip/` contains lwIP 2.2.0 (https://savannah.nongnu.org/projects/lwip/),
Copyright (c) the Swedish Institute of Computer Science and others, licensed
under the BSD 3-clause license. The full text is in
`third_party/lwip/COPYING`. The local changes marked `nekocore patch` in `src/core/`
allow arbitrary VPN destinations in `ipv4/ip4.c` and `ipv6/ip6.c`, preserve
the destination port on one wildcard listener in `tcp_in.c`, and guard an
unused router solicitation variable in `ipv6/nd6.c`. The IPv6 sources come
from the same [2.2.0 release](https://github.com/lwip-tcpip/lwip/tree/STABLE-2_2_0_RELEASE/src/core/ipv6).

## X25519

`src/x25519.c` is a compact C implementation after TweetNaCl (public domain).

## Optional Hysteria 2 dependencies

The QUIC build links these MIT-licensed libraries (tracked as optional git
submodules under `third_party/quic/`, where their license files also live):

* [ngtcp2 1.27.0](https://github.com/ngtcp2/ngtcp2/tree/v1.27.0) provides QUIC.
  The build selects picotls's mbedTLS provider in its TLS adapter.
* [nghttp3 1.20.0](https://github.com/ngtcp2/nghttp3/tree/v1.20.0) provides QPACK decoding.
* [picotls](https://github.com/h2o/picotls/tree/599baf2fed416f9d2acad15eb99b5489c96492ce)
  provides TLS 1.3 using the existing mbedTLS library.

The client implements the [Hysteria 2 protocol](https://v2.hysteria.network/docs/developers/Protocol/).

## TLS and C library backends (linked at build time)

* [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) (Apache-2.0 or GPL-2.0-or-later;
  used under Apache-2.0) when building with `TLS=mbedtls` or via the Android
  build scripts.
* [OpenSSL](https://www.openssl.org/) (Apache-2.0) when building with the default
  `TLS=openssl` backend.
* [musl libc](https://musl.libc.org/) (MIT) when statically linking standalone
  Android ICS/legacy binaries via `scripts/build-android-musl.sh`.

## Protocol references

The wire formats were implemented from the Xray-core sources
(MPL-2.0) and the XTLS REALITY sources (MPL-2.0 / BSD-3-Clause). No source code
from those projects is copied into this repository except where noted above.
