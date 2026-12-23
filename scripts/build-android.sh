#!/usr/bin/env bash
# Cross-compiles nekocore for one Android ABI.
#
#   scripts/build-android.sh <ndk-dir> <abi> <output-dir>
#
# The result is <output-dir>/libnekocore.so - an executable renamed so the
# Android package manager extracts it into nativeLibraryDir, where the app can
# exec() it. mbedTLS is downloaded once, pinned by SHA-256, and linked
# statically.
set -euo pipefail

NDK=${1:?usage: build-android.sh <ndk-dir> <abi> <output-dir>}
ABI=${2:?}
OUT=${3:?}
API=${NEKOCORE_ANDROID_API:-24}

MBEDTLS_VERSION=3.6.8
MBEDTLS_SHA256=bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b
MBEDTLS_URL=https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VERSION}/mbedtls-${MBEDTLS_VERSION}.tar.bz2

HERE=$(cd "$(dirname "$0")/.." && pwd)
BUILD=$HERE/android-build/$ABI
mkdir -p "$BUILD" "$OUT"

case $ABI in
    arm64-v8a)   TRIPLE=aarch64-linux-android ;;
    armeabi-v7a) TRIPLE=armv7a-linux-androideabi ;;
    x86_64)      TRIPLE=x86_64-linux-android ;;
    x86)         TRIPLE=i686-linux-android ;;
    *) echo "unsupported ABI: $ABI" >&2; exit 1 ;;
esac

HOST_TAG=linux-x86_64
TOOLCHAIN=$NDK/toolchains/llvm/prebuilt/$HOST_TAG
CC=$TOOLCHAIN/bin/${TRIPLE}${API}-clang
AR=$TOOLCHAIN/bin/llvm-ar
RANLIB=$TOOLCHAIN/bin/llvm-ranlib
STRIP=$TOOLCHAIN/bin/llvm-strip
JOBS=$(nproc 2>/dev/null || echo 4)

SRC=$BUILD/mbedtls-$MBEDTLS_VERSION
if [ ! -d "$SRC" ]; then
    echo "== fetching mbedTLS $MBEDTLS_VERSION"
    curl -fsSL "$MBEDTLS_URL" -o "$BUILD/mbedtls.tar.bz2"
    echo "$MBEDTLS_SHA256  $BUILD/mbedtls.tar.bz2" | sha256sum -c -
    tar xjf "$BUILD/mbedtls.tar.bz2" -C "$BUILD"
fi

if [ ! -f "$SRC/library/libmbedtls.a" ]; then
    echo "== building mbedTLS for $ABI"
    make -C "$SRC" -j"$JOBS" lib \
        CC="$CC" AR="$AR" RANLIB="$RANLIB" \
        CFLAGS="-O2 -fPIC -D_GNU_SOURCE"
fi

echo "== building nekocore for $ABI"
make -C "$HERE" -j"$JOBS" TLS=mbedtls BUILD="$BUILD/nk" \
    CC="$CC" AR="$AR" \
    CFLAGS="-O2 -std=c99 -D_GNU_SOURCE -DNK_TLS_MBEDTLS -Iinclude -Isrc -Ithird_party/mlkem -Ithird_party/lwip/src/include -I$SRC/include" \
    LDFLAGS="-pthread -L$SRC/library"

cp "$BUILD/nk/mbedtls/nekocore" "$OUT/libnekocore.so"
"$STRIP" "$OUT/libnekocore.so"
echo "== wrote $OUT/libnekocore.so"
