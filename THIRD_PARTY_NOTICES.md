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
`third_party/lwip/COPYING`. One local change is marked `nekocore patch` in
`src/core/ipv4/ip4.c`: the VPN interface accepts packets for every destination.

## X25519

`src/x25519.c` is a compact C implementation after TweetNaCl (public domain).

## Protocol references

The wire formats were implemented from the Xray-core sources
(MPL-2.0) and the XTLS REALITY sources (MPL-2.0 / BSD-3-Clause). No source code
from those projects is copied into this repository except where noted above.
