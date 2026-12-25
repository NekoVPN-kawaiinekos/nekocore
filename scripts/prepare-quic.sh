#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Keep sources and objects separate for each target architecture.
# Uses checked-out git submodules under third_party/quic/ when present,
# falling back to SHA-256-verified GitHub tarballs otherwise.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$1"
cd "$1"
fetch() {
    name=$1
    version=$2
    checksum=$3
    dest=$(basename "$name")
    sub="$ROOT/third_party/quic/$dest"
    if [ -d "$sub/lib" ]; then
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
            curl -fsSL --retry 3 "https://codeload.github.com/$name/tar.gz/$version" -o "$archive.$$"
            mv "$archive.$$" "$archive"
        fi
        echo "$checksum  $archive" | sha256sum -c -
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
fetch h2o/picotls 599baf2fed416f9d2acad15eb99b5489c96492ce 9123b3d6e0a058f96c9f7fd9aa19a2429429c4246ddc44843cc8dd1c6472eec4
# Upstream's picotls adapter names the OpenSSL provider's cipher objects.
# Use the matching picotls mbedTLS provider throughout, including initial keys.
sed -e 's@picotls/openssl.h@picotls/mbedtls.h@g' -e 's/ptls_openssl_/ptls_mbedtls_/g' \
    -e 's/#ifdef PTLS_OPENSSL_HAVE_CHACHA20_POLY1305/#if 1/g' \
    ngtcp2/crypto/picotls/picotls.c > picotls_adapter.c
