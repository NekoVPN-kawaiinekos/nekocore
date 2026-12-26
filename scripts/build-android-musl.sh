#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Cross-compiles a static musl nekocore binary for legacy Android (API 14–18).
#
#   scripts/build-android-musl.sh <abi> <output-dir>
#
# Uses `zig cc` (set ZIG=/path/to/zig or put zig on PATH). The resulting
# <output-dir>/libnekocore_ics.so is a fully static ET_EXEC ELF with no
# PT_INTERP, so it runs on Android 4.0 ICS without a PIE loader or NDK r15c.
set -euo pipefail

ABI=${1:?usage: build-android-musl.sh <abi> <output-dir>}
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
BUILD=$HERE/android-build/$ABI/musl-static
THREAD_FLAGS="-DMBEDTLS_THREADING_C -DMBEDTLS_THREADING_PTHREAD"
mkdir -p "$BUILD" "$OUT"

case $ABI in
    armeabi-v7a)
        ZIG_TARGET="arm-linux-musleabihf"
        CPU_FLAGS="-mcpu=generic+v7a+vfp3d16-d32-neon -mthumb"
        ;;
    x86)
        ZIG_TARGET="x86-linux-musl"
        CPU_FLAGS="-mcpu=i686+sse3"
        ;;
    *) echo "Static musl target supports armeabi-v7a or x86 (got $ABI)" >&2; exit 1 ;;
esac

# Wrapper scripts so Make and sub-makes can pass simple CC/AR/RANLIB paths.
WRAP=$BUILD/bin
mkdir -p "$WRAP"
cat > "$WRAP/cc" <<EOF
#!/usr/bin/env bash
exec "$ZIG" cc -target $ZIG_TARGET $CPU_FLAGS "\$@"
EOF
cat > "$WRAP/ar" <<EOF
#!/usr/bin/env bash
exec "$ZIG" ar "\$@"
EOF
cat > "$WRAP/ranlib" <<EOF
#!/usr/bin/env bash
exec "$ZIG" ranlib "\$@"
EOF
chmod +x "$WRAP/cc" "$WRAP/ar" "$WRAP/ranlib"

CC="$WRAP/cc"
AR="$WRAP/ar"
RANLIB="$WRAP/ranlib"
FLAGS="-Os -ffunction-sections -fdata-sections -Wno-date-time -DNK_ANDROID_MUSL"
LINK_FLAGS="-static -Wl,--gc-sections,-s"
JOBS=$(nproc 2>/dev/null || echo 4)

SRC=$BUILD/mbedtls-$MBEDTLS_VERSION
if [ ! -d "$SRC" ]; then
    echo "== fetching mbedTLS $MBEDTLS_VERSION"
    curl -fsSL "$MBEDTLS_URL" -o "$BUILD/mbedtls.tar.bz2"
    echo "$MBEDTLS_SHA256  $BUILD/mbedtls.tar.bz2" | sha256sum -c -
    tar xjf "$BUILD/mbedtls.tar.bz2" -C "$BUILD"
fi

if [ ! -f "$SRC/library/libmbedtls.a" ]; then
    if [[ $ABI == x86 ]]; then
        for option in MBEDTLS_HAVE_ASM MBEDTLS_AESNI_C MBEDTLS_PADLOCK_C; do
            (cd "$SRC" && python3 scripts/config.py unset "$option")
        done
    fi
    echo "== building mbedTLS (static musl) for $ABI"
    make -C "$SRC" -j"$JOBS" lib \
        CC="$CC" AR="$AR" RANLIB="$RANLIB" \
        CFLAGS="$FLAGS -std=gnu99 -D_GNU_SOURCE $THREAD_FLAGS"
fi

NK_BUILD=$BUILD/nk
if [[ -n ${NEKOCORE_ANDROID_LEGACY_CA:-} ]]; then
    NK_BUILD=$BUILD/nk-lite
    mkdir -p "$NK_BUILD"
    python3 - "$NEKOCORE_ANDROID_LEGACY_CA" "$NK_BUILD/android_ca.h" <<'PYTHON'
import pathlib, ssl, sys
der = ssl.PEM_cert_to_DER_cert(pathlib.Path(sys.argv[1]).read_text())
header = pathlib.Path(sys.argv[2])
text = "static const unsigned char legacy_ca[] = {" + ",".join(map(str, der)) + "};\n"
if not header.exists() or header.read_text() != text:
    header.write_text(text)
PYTHON
    FLAGS+=" -DNK_ANDROID_LEGACY_CA -I$NK_BUILD"
fi

QUIC_FLAG=${NEKOCORE_MUSL_QUIC:-1}
suffix=
if [[ $QUIC_FLAG == 1 ]]; then
    suffix=-hy2
fi

TARGET=$OUT/libnekocore_ics.so
echo "== building ${TARGET##*/} (static musl, QUIC=$QUIC_FLAG) for $ABI"
make -C "$HERE" -j"$JOBS" all QUIC="$QUIC_FLAG" TLS=mbedtls BUILD="$NK_BUILD" \
    CC="$CC" AR="$AR" \
    CFLAGS="$FLAGS -std=c99 -D_GNU_SOURCE -DNK_TLS_MBEDTLS $THREAD_FLAGS -Iinclude -Isrc -Ithird_party/mlkem -Ithird_party/lwip/src/include -I$SRC/include" \
    LDFLAGS="$LINK_FLAGS -L$SRC/library"

cp "$NK_BUILD/mbedtls$suffix/nekocore" "$TARGET"
echo "== wrote $TARGET ($(du -h "$TARGET" | cut -f1))"
