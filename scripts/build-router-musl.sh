#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Cross-compiles a static musl nekocore binary for Linux routers
# (OpenWrt, KeeneticOS/Entware, Wive-NG, Padavan, etc.).
#
#   scripts/build-router-musl.sh <arch> <output-dir>
#
# Supported <arch>: mipsel, mips, armv7, armv7-neon, aarch64, aarch64-crypto, x86_64
# Uses `zig cc` (set ZIG=/path/to/zig or put zig on PATH) with mbedTLS 3.6.8
# and optional Hysteria 2 QUIC (NEKOCORE_MUSL_QUIC=1, default 1).
set -euo pipefail

ARCH=${1:?usage: build-router-musl.sh <mipsel|mips|armv7|armv7-neon|aarch64|aarch64-crypto|x86_64> <output-dir>}
OUT=${2:?}
ZIG=${ZIG:-zig}
if ! command -v "$ZIG" >/dev/null 2>&1 && [[ ! -x "$ZIG" ]]; then
    echo "Missing zig compiler (set ZIG or install zig on PATH)" >&2
    exit 1
fi
ZIG=$(command -v "$ZIG" 2>/dev/null || echo "$ZIG")
ZIG=$(cd "$(dirname "$ZIG")" && pwd)/$(basename "$ZIG")

MBEDTLS_VERSION=3.6.8
MBEDTLS_SHA256=bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b
MBEDTLS_URL=https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VERSION}/mbedtls-${MBEDTLS_VERSION}.tar.bz2

HERE=$(cd "$(dirname "$0")/.." && pwd)
BUILD=${BUILD_ROOT:-$HERE/router-build}/$ARCH
THREAD_FLAGS="-DMBEDTLS_THREADING_C -DMBEDTLS_THREADING_PTHREAD"
mkdir -p "$BUILD" "$OUT"

case $ARCH in
    mipsel)
        ZIG_TARGET="mipsel-linux-musleabi"
        CPU_FLAGS="-mcpu=mips32r2 -msoft-float"
        ;;
    mips)
        ZIG_TARGET="mips-linux-musleabi"
        CPU_FLAGS="-mcpu=mips32r2 -msoft-float"
        ;;
    armv7)
        ZIG_TARGET="arm-linux-musleabihf"
        CPU_FLAGS="-mcpu=generic+v7a+vfp3d16-d32-neon -mthumb"
        ;;
    armv7-neon)
        ZIG_TARGET="arm-linux-musleabihf"
        CPU_FLAGS="-mcpu=generic+v7a+neon -mthumb"
        ;;
    aarch64-crypto)
        ZIG_TARGET="aarch64-linux-musl"
        # mbedTLS 3.6.8 enables MBEDTLS_AESCE_C in its default config.
        CPU_FLAGS="-mcpu=generic+crypto"
        ;;
    aarch64)
        ZIG_TARGET="aarch64-linux-musl"
        CPU_FLAGS=""
        ;;
    x86_64)
        ZIG_TARGET="x86_64-linux-musl"
        CPU_FLAGS=""
        ;;
    *)
        echo "Unsupported arch '$ARCH' (use mipsel, mips, armv7, armv7-neon, aarch64, aarch64-crypto, x86_64)" >&2
        exit 1
        ;;
esac

WRAP=$BUILD/bin
mkdir -p "$WRAP"
ZIG_Q=$(printf '%q' "$ZIG")
cat > "$WRAP/cc" <<EOF
#!/usr/bin/env bash
exec $ZIG_Q cc -target $ZIG_TARGET $CPU_FLAGS "\$@"
EOF
cat > "$WRAP/ar" <<EOF
#!/usr/bin/env bash
exec $ZIG_Q ar "\$@"
EOF
cat > "$WRAP/ranlib" <<EOF
#!/usr/bin/env bash
exec $ZIG_Q ranlib "\$@"
EOF
chmod +x "$WRAP/cc" "$WRAP/ar" "$WRAP/ranlib"

CC="$WRAP/cc"
AR="$WRAP/ar"
RANLIB="$WRAP/ranlib"
FLAGS="-Os -ffunction-sections -fdata-sections -Wno-date-time"
LINK_FLAGS="-static -Wl,--gc-sections,-s"
JOBS=$(nproc 2>/dev/null || echo 4)

FLAGS+=" -fomit-frame-pointer"
BUILD=$BUILD-perf
if [[ ${LTO:-0} == 1 ]]; then
    BUILD=$BUILD-lto
    FLAGS+=" -flto=thin"
fi
mkdir -p "$BUILD"
SRC=$BUILD/mbedtls-$MBEDTLS_VERSION
if [ ! -d "$SRC" ]; then
    echo "== fetching mbedTLS $MBEDTLS_VERSION"
    TAR_TMP="$BUILD/mbedtls.tar.bz2.$$"
    trap 'rm -f "$TAR_TMP"' EXIT
    curl -fsSL "$MBEDTLS_URL" -o "$TAR_TMP"
    echo "$MBEDTLS_SHA256  $TAR_TMP" | sha256sum -c -
    mv "$TAR_TMP" "$BUILD/mbedtls.tar.bz2"
    tar xjf "$BUILD/mbedtls.tar.bz2" -C "$BUILD"
fi

if [ ! -f "$SRC/library/libmbedtls.a" ]; then
    echo "== building mbedTLS (static musl) for $ARCH"
    make -C "$SRC/library" -f Makefile -f "$HERE/scripts/mbedcrypto.mk" -j"$JOBS" \
        CC="$CC" AR="$AR" RANLIB="$RANLIB" \
        CFLAGS="$FLAGS -std=gnu99 -D_GNU_SOURCE $THREAD_FLAGS"
fi

QUIC_FLAG=${NEKOCORE_MUSL_QUIC:-1}
suffix=
if [[ $QUIC_FLAG == 1 ]]; then
    suffix=-hy2
fi

NK_BUILD=$BUILD/nk
TARGET=$OUT/nekocore-$ARCH
echo "== building ${TARGET##*/} (static musl, QUIC=$QUIC_FLAG) for $ARCH"
make -C "$HERE" -j"$JOBS" all QUIC="$QUIC_FLAG" TLS=mbedtls LTO=0 BUILD="$NK_BUILD" \
    PKG_CONFIG=false \
    CC="$CC" AR="$AR" \
    TLS_CFLAGS="-I$SRC/include" \
    TLS_LIBS="-lmbedtls -lmbedx509 -lmbedcrypto" \
    CFLAGS="$FLAGS $THREAD_FLAGS" \
    LDFLAGS="$LINK_FLAGS -L$SRC/library"

cp "$NK_BUILD/mbedtls$suffix/nekocore" "$TARGET.tmp.$$"
mv "$TARGET.tmp.$$" "$TARGET"
echo "== wrote $TARGET ($(du -h "$TARGET" | cut -f1))"
