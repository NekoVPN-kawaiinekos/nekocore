#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Cross-compiles nekocore for one Android ABI.
#
#   scripts/build-android.sh <ndk-dir> <abi> <output-dir>
#   NEKOCORE_ANDROID_BRIDGE=1 builds only the standalone nekobridge tool.
#
# The result is <output-dir>/libnekocore.so - an executable renamed so the
# Android package manager extracts it into nativeLibraryDir, where the app can
# exec() it. mbedTLS is downloaded once, pinned by SHA-256, and linked
# statically. The r15c toolchain builds a standalone ARMv7 or x86 command called
# nekocore using the legacy GNU toolchain.
set -euo pipefail

NDK=${1:?usage: build-android.sh <ndk-dir> <abi> <output-dir>}
ABI=${2:?}
OUT=${3:?}
API=${NEKOCORE_ANDROID_API:-24}
NDK=$(cd "$NDK" && pwd)

MBEDTLS_VERSION=3.6.8
MBEDTLS_SHA256=bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b
MBEDTLS_URL=https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VERSION}/mbedtls-${MBEDTLS_VERSION}.tar.bz2

HERE=$(cd "$(dirname "$0")/.." && pwd)
# Threading changes the layout of mbedTLS contexts. Never reuse an archive or
# core object built with the old single-threaded headers.
BUILD=$HERE/android-build/$ABI/api$API-pthread
THREAD_FLAGS="-DMBEDTLS_THREADING_C -DMBEDTLS_THREADING_PTHREAD"
mkdir -p "$BUILD" "$OUT"

case $ABI in
    arm64-v8a)   TRIPLE=aarch64-linux-android ;;
    armeabi-v7a) TRIPLE=armv7a-linux-androideabi ;;
    x86_64)      TRIPLE=x86_64-linux-android ;;
    x86)         TRIPLE=i686-linux-android ;;
    *) echo "unsupported ABI: $ABI" >&2; exit 1 ;;
esac

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)  HOST_TAG=linux-x86_64 ;;
    Darwin-*)      HOST_TAG=darwin-x86_64 ;;
    *)             HOST_TAG=linux-x86_64 ;;
esac
NO_PIE_FLAG=0
if [[ $API == 9 || $API == 14 || ( $API == 19 && -d $NDK/platforms ) ]]; then
    # Pre-Jelly Bean needs a non-PIE executable. Use the platform's own
    # libc stubs so unavailable bionic functions fail at link time.
    case $ABI in
        armeabi-v7a)
            ARCH=arm
            TRIPLE=arm-linux-androideabi
            TOOLCHAIN=$TRIPLE
            CPU_FLAGS="-march=armv7-a -mthumb -mfloat-abi=softfp -mfpu=vfpv3-d16"
            LINK_FLAGS="-Wl,--fix-cortex-a8"
            ;;
        x86)
            BUILD=$BUILD-portable
            mkdir -p "$BUILD"
            ARCH=x86
            TOOLCHAIN=x86
            CPU_FLAGS="-march=i686 -msse3 -mfpmath=sse"
            LINK_FLAGS=""
            ;;
        *) echo "Legacy targets require armeabi-v7a or x86" >&2; exit 1 ;;
    esac
    TOOL=$NDK/toolchains/$TOOLCHAIN-4.9/prebuilt/$HOST_TAG/bin/$TRIPLE
    SYSROOT=$NDK/platforms/android-$API/arch-$ARCH
    if [[ ! -x $TOOL-gcc || ! -f $SYSROOT/usr/lib/libc.so ]]; then
        echo "Missing legacy $ABI toolchain or API $API platform in $NDK" >&2
        exit 1
    fi
    CC=$TOOL-gcc
    AR=$TOOL-ar
    RANLIB=$TOOL-ranlib
    STRIP=$TOOL-strip
    FLAGS="--sysroot=$SYSROOT -isystem $NDK/sysroot/usr/include/$TRIPLE -isystem $NDK/sysroot/usr/include -D__ANDROID_API__=$API"
    FLAGS+=" $CPU_FLAGS -Os -ffunction-sections -fdata-sections"
    LINK_FLAGS+=" -Wl,--gc-sections"
    if [[ $API == 19 ]]; then
        FLAGS+=" -fPIE"
        LINK_FLAGS+=" -pie"
    else
        NO_PIE_FLAG=1
    fi
    TARGET=$OUT/nekocore
else
    TOOLCHAIN=$NDK/toolchains/llvm/prebuilt/$HOST_TAG
    CC=$TOOLCHAIN/bin/${TRIPLE}${API}-clang
    AR=$TOOLCHAIN/bin/llvm-ar
    RANLIB=$TOOLCHAIN/bin/llvm-ranlib
    STRIP=$TOOLCHAIN/bin/llvm-strip
    if [[ ! -x $CC ]]; then
        echo "Missing API $API compiler ($CC). Use Android NDK r25c for Lite." >&2
        exit 1
    fi
    BUILD=$BUILD-clang
    mkdir -p "$BUILD"
    FLAGS="-O2 -ffunction-sections -fdata-sections"
    LINK_FLAGS="-pthread -Wl,--gc-sections,-z,max-page-size=16384"
    if [[ $ABI == armeabi-v7a ]]; then
        FLAGS+=" -mfpu=vfpv3-d16"
    fi
    TARGET=$OUT/libnekocore.so
fi
JOBS=$(nproc 2>/dev/null || echo 4)

FLAGS+=" -fomit-frame-pointer"
BUILD=$BUILD-perf
if [[ ${LTO:-0} == 1 ]]; then
    BUILD=$BUILD-lto
    FLAGS+=" -flto"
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
    if [[ $ABI == x86 && $API -lt 21 ]]; then
        # NDK r15c GCC cannot compile the i386 inline assembly in mbedTLS 3.6.
        # Use the library's portable C configuration on legacy Intel devices.
        for option in MBEDTLS_HAVE_ASM MBEDTLS_AESNI_C MBEDTLS_PADLOCK_C; do
            (cd "$SRC" && python3 scripts/config.py unset "$option")
        done
    fi
    echo "== building mbedTLS for $ABI"
    make -C "$SRC/library" -f Makefile -f "$HERE/scripts/mbedcrypto.mk" -j"$JOBS" \
        CC="$CC" AR="$AR" RANLIB="$RANLIB" \
        CFLAGS="$FLAGS -std=gnu99 -fPIC -D_GNU_SOURCE $THREAD_FLAGS"
fi

# Lite supplies its legacy trust anchor at build time. Keep this separate
# from standalone builds, which should use only their own platform roots.
NK_BUILD=$BUILD/nk
if [[ -n ${NEKOCORE_ANDROID_LEGACY_CA:-} ]]; then
    NK_BUILD=$BUILD/nk-lite
    mkdir -p "$NK_BUILD"
    python3 - "$NEKOCORE_ANDROID_LEGACY_CA" "$NK_BUILD/android_ca.h" "${NEKOCORE_ANDROID_LEGACY_CA_SHA256:-}" <<'PYTHON'
import hashlib, pathlib, ssl, sys
der = ssl.PEM_cert_to_DER_cert(pathlib.Path(sys.argv[1]).read_text())
if not der:
    raise SystemExit("empty legacy CA certificate")
pin = sys.argv[3].strip().lower()
if pin:
    got = hashlib.sha256(der).hexdigest()
    if got != pin:
        raise SystemExit(f"legacy CA SHA-256 mismatch: got {got}, expected {pin}")
header = pathlib.Path(sys.argv[2])
text = "static const unsigned char legacy_ca[] = {" + ",".join(map(str, der)) + "};\n"
if not header.exists() or header.read_text() != text:
    header.write_text(text)
PYTHON
    FLAGS+=" -DNK_ANDROID_LEGACY_CA -I$NK_BUILD"
fi

goal=all
quic=0
suffix=
if [[ $API -ge 19 && ${NEKOCORE_ANDROID_BRIDGE:-0} != 1 ]]; then
    quic=1
    suffix=-hy2
fi
binary=nekocore
if [[ ${NEKOCORE_ANDROID_BRIDGE:-0} == 1 ]]; then
    goal=bridge
    binary=nekobridge
    TARGET=$OUT/$binary
fi
echo "== building ${TARGET##*/} for $ABI"
make -C "$HERE" -j"$JOBS" "$goal" QUIC="$quic" TLS=mbedtls LTO=0 BUILD="$NK_BUILD" \
    NO_PIE="$NO_PIE_FLAG" PKG_CONFIG=false \
    CC="$CC" AR="$AR" \
    TLS_CFLAGS="-I$SRC/include" \
    TLS_LIBS="-lmbedtls -lmbedx509 -lmbedcrypto" \
    CFLAGS="$FLAGS $THREAD_FLAGS" \
    LDFLAGS="$LINK_FLAGS -L$SRC/library -ldl"

cp "$NK_BUILD/mbedtls$suffix/$binary" "$TARGET.tmp.$$"
"$STRIP" "$TARGET.tmp.$$"
mv "$TARGET.tmp.$$" "$TARGET"
echo "== wrote $TARGET"
