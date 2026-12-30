#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Keep sources and objects separate for each target architecture.
# Uses checked-out git submodules under third_party/quic/ when present,
# falling back to SHA-256-verified GitHub tarballs otherwise.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$1"
cd "$1"
TMP_FILES=""
cleanup() {
    for f in $TMP_FILES; do
        rm -f "$f"
    done
}
trap cleanup EXIT
fetch() {
    name=$1
    version=$2
    checksum=$3
    dest=$(basename "$name")
    sub="$ROOT/third_party/quic/$dest"
    if [ -d "$sub/lib" ]; then
        if command -v git >/dev/null 2>&1 && git -C "$sub" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
            head_rev=$(git -C "$sub" rev-parse HEAD)
            want_rev=$(git -C "$sub" rev-parse --verify "${version}^{commit}" 2>/dev/null || true)
            if [ -n "$want_rev" ] && [ "$head_rev" != "$want_rev" ]; then
                echo "prepare-quic: submodule $dest is at $head_rev, expected $want_rev ($version)" >&2
                exit 1
            fi
        fi
        rm -rf "$dest"
        mkdir -p "$dest"
        for sub_dir in lib crypto include; do
            if [ -d "$sub/$sub_dir" ]; then
                cp -R "$sub/$sub_dir" "$dest/$sub_dir"
            fi
        done
    else
        archive="$checksum.tar.gz"
        if [ ! -f "$archive" ]; then
            tmp="$archive.$$"
            TMP_FILES="$TMP_FILES $tmp"
            curl -fsSL --retry 3 "https://codeload.github.com/$name/tar.gz/$version" -o "$tmp"
            echo "$checksum  $tmp" | sha256sum -c -
            mv "$tmp" "$archive"
        else
            echo "$checksum  $archive" | sha256sum -c -
        fi
        rm -rf "$dest"
        mkdir -p "$dest"
        tar -xzf "$archive" --strip-components=1 -C "$dest"
    fi
    if [ $# = 4 ]; then
        header="$dest/lib/includes/$dest/version.h"
        sed -e "s/@PACKAGE_VERSION@/$(echo "$version" | cut -c2-)/g" \
            -e "s/@PACKAGE_VERSION_NUM@/$4/g" "$header.in" >"$header"
    fi
}
fetch ngtcp2/ngtcp2 v1.27.0 d06512282a247c4cceff43e0ccd97f1c911e972ca2da1686461834a2662d6141 0x011b00
fetch ngtcp2/nghttp3 v1.20.0 89798563307de71dedbaedef07680b0019f718420900fc416e4c366f5bbc98e3 0x011400
if [ ! -f nghttp3/lib/sfparse/sfparse.c ]; then
    sf_ver=4b313cfd2e1b389ae632b36dcd50402307289af2
    sf_sum=cc8256a65a03577654941839e100b3d61fe7f7d69f2a08f9b2f17a123b580b4c
    sf_arc="$sf_sum.tar.gz"
    if [ ! -f "$sf_arc" ]; then
        tmp="$sf_arc.$$"
        TMP_FILES="$TMP_FILES $tmp"
        curl -fsSL --retry 3 "https://codeload.github.com/ngtcp2/sfparse/tar.gz/$sf_ver" -o "$tmp"
        echo "$sf_sum  $tmp" | sha256sum -c -
        mv "$tmp" "$sf_arc"
    else
        echo "$sf_sum  $sf_arc" | sha256sum -c -
    fi
    rm -rf nghttp3/lib/sfparse
    mkdir -p nghttp3/lib/sfparse
    tar -xzf "$sf_arc" --strip-components=1 -C nghttp3/lib/sfparse
fi
fetch h2o/picotls 599baf2fed416f9d2acad15eb99b5489c96492ce 9123b3d6e0a058f96c9f7fd9aa19a2429429c4246ddc44843cc8dd1c6472eec4
# Upstream's picotls adapter names the OpenSSL provider's cipher objects.
# Use the matching picotls mbedTLS provider throughout, including initial keys.
TMP_ADAPTER="picotls_adapter.c.$$"
TMP_FILES="$TMP_FILES $TMP_ADAPTER"
sed -e 's@picotls/openssl.h@picotls/mbedtls.h@g' -e 's/ptls_openssl_/ptls_mbedtls_/g' \
    -e 's/#ifdef PTLS_OPENSSL_HAVE_CHACHA20_POLY1305/#ifdef MBEDTLS_CHACHAPOLY_C/g' \
    ngtcp2/crypto/picotls/picotls.c > "$TMP_ADAPTER"
grep -q 'ptls_mbedtls_' "$TMP_ADAPTER"
if grep -q 'ptls_openssl_' "$TMP_ADAPTER"; then
    echo "prepare-quic: unexpected residual ptls_openssl_ symbols in picotls_adapter.c" >&2
    exit 1
fi
mv "$TMP_ADAPTER" picotls_adapter.c
