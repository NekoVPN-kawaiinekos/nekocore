/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <limits.h>

/* Crypto primitives for the REALITY / TLS 1.3 client, backed by whichever
 * TLS library this build uses. All operations work on raw byte buffers. */

#if defined(NK_TLS_MBEDTLS)

#include <mbedtls/chachapoly.h>
#include <mbedtls/ecp.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/sha256.h>
#include <mbedtls/sha512.h>

int nk_sha256(const void *data, size_t len, uint8_t out[32])
{
    return mbedtls_sha256((const unsigned char *)data, len, out, 0);
}

int nk_sha512(const void *data, size_t len, uint8_t out[64])
{
    return mbedtls_sha512((const unsigned char *)data, len, out, 0);
}

int nk_hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *data, size_t datalen,
                   uint8_t out[32])
{
    return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, keylen, data,
                          datalen, out);
}

int nk_hmac_sha512(const uint8_t *key, size_t keylen, const uint8_t *data, size_t datalen,
                   uint8_t out[64])
{
    return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA512), key, keylen, data,
                          datalen, out);
}

int nk_aead_seal(int alg, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad,
                 size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                 size_t *outlen)
{
    if (alg == NK_AEAD_CHACHA20POLY1305) {
        mbedtls_chachapoly_context ctx;
        mbedtls_chachapoly_init(&ctx);
        int rc = mbedtls_chachapoly_setkey(&ctx, key);
        if (!rc)
            rc = mbedtls_chachapoly_encrypt_and_tag(&ctx, inlen, nonce, aad, aadlen, in, out,
                                                   out + inlen);
        mbedtls_chachapoly_free(&ctx);
        if (rc)
            return -1;
        *outlen = inlen + 16;
        return 0;
    }
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int keybits = alg == NK_AEAD_AES128GCM ? 128 : 256;
    int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, keybits);
    if (!rc)
        rc = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, inlen, nonce, 12, aad,
                                      aadlen, in, out, 16, out + inlen);
    mbedtls_gcm_free(&ctx);
    if (rc)
        return -1;
    *outlen = inlen + 16;
    return 0;
}

int nk_aead_open(int alg, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad,
                 size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                 size_t *outlen)
{
    if (inlen < 16)
        return -1;
    size_t clen = inlen - 16;
    if (alg == NK_AEAD_CHACHA20POLY1305) {
        mbedtls_chachapoly_context ctx;
        mbedtls_chachapoly_init(&ctx);
        int rc = mbedtls_chachapoly_setkey(&ctx, key);
        if (!rc)
            rc = mbedtls_chachapoly_auth_decrypt(&ctx, clen, nonce, aad, aadlen, in + clen, in,
                                                out);
        mbedtls_chachapoly_free(&ctx);
        if (rc)
            return -1;
        *outlen = clen;
        return 0;
    }
    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int keybits = alg == NK_AEAD_AES128GCM ? 128 : 256;
    int rc = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, keybits);
    if (!rc)
        rc = mbedtls_gcm_auth_decrypt(&ctx, clen, nonce, 12, aad, aadlen, in + clen, 16, in, out);
    mbedtls_gcm_free(&ctx);
    if (rc)
        return -1;
    *outlen = clen;
    return 0;
}

struct nk_aead_ctx {
    int alg;
    union {
        mbedtls_chachapoly_context chacha;
        mbedtls_gcm_context gcm;
    } u;
};

nk_aead_ctx *nk_aead_ctx_new(int alg, const uint8_t *key)
{
    nk_aead_ctx *c = (nk_aead_ctx *)calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    c->alg = alg;
    int rc;
    if (alg == NK_AEAD_CHACHA20POLY1305) {
        mbedtls_chachapoly_init(&c->u.chacha);
        rc = mbedtls_chachapoly_setkey(&c->u.chacha, key);
    } else {
        mbedtls_gcm_init(&c->u.gcm);
        rc = mbedtls_gcm_setkey(&c->u.gcm, MBEDTLS_CIPHER_ID_AES, key,
                                alg == NK_AEAD_AES128GCM ? 128 : 256);
    }
    if (rc) {
        nk_aead_ctx_free(c);
        return NULL;
    }
    return c;
}

void nk_aead_ctx_free(nk_aead_ctx *c)
{
    if (!c)
        return;
    if (c->alg == NK_AEAD_CHACHA20POLY1305)
        mbedtls_chachapoly_free(&c->u.chacha);
    else
        mbedtls_gcm_free(&c->u.gcm);
    free(c);
}

int nk_aead_ctx_seal(nk_aead_ctx *c, const uint8_t *nonce, const uint8_t *aad,
                     size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                     size_t *outlen)
{
    int rc;
    if (c->alg == NK_AEAD_CHACHA20POLY1305)
        rc = mbedtls_chachapoly_encrypt_and_tag(&c->u.chacha, inlen, nonce, aad, aadlen, in, out,
                                                out + inlen);
    else
        rc = mbedtls_gcm_crypt_and_tag(&c->u.gcm, MBEDTLS_GCM_ENCRYPT, inlen, nonce, 12, aad,
                                       aadlen, in, out, 16, out + inlen);
    if (rc)
        return -1;
    *outlen = inlen + 16;
    return 0;
}

int nk_aead_ctx_seal_tls13(nk_aead_ctx *c, const uint8_t nonce[12], const uint8_t hdr[5],
                           const uint8_t *data, size_t n, uint8_t type, uint8_t *out,
                           size_t *outlen)
{
    if (!c || n > 16384)
        return -1;
    if (c->alg == NK_AEAD_CHACHA20POLY1305) {
        mbedtls_chachapoly_context *ctx = &c->u.chacha;
        if (mbedtls_chachapoly_starts(ctx, nonce, MBEDTLS_CHACHAPOLY_ENCRYPT) ||
            mbedtls_chachapoly_update_aad(ctx, hdr, 5) ||
            (n && mbedtls_chachapoly_update(ctx, n, data, out)) ||
            mbedtls_chachapoly_update(ctx, 1, &type, out + n) ||
            mbedtls_chachapoly_finish(ctx, out + n + 1))
            return -1;
    } else {
        /* Only the last GCM update may be partial on some backends. */
        mbedtls_gcm_context *ctx = &c->u.gcm;
        size_t tail = n % 16, bulk = n - tail, got = 0, last, final;
        uint8_t block[16];
        if (tail)
            memcpy(block, data + bulk, tail);
        block[tail] = type;
        if (mbedtls_gcm_starts(ctx, MBEDTLS_GCM_ENCRYPT, nonce, 12) ||
            mbedtls_gcm_update_ad(ctx, hdr, 5) ||
            (bulk && mbedtls_gcm_update(ctx, data, bulk, out, bulk, &got)) ||
            got != bulk ||
            mbedtls_gcm_update(ctx, block, tail + 1, out + bulk, 16, &last) ||
            last > tail + 1 ||
            mbedtls_gcm_finish(ctx, out + bulk + last, tail + 1 - last, &final,
                               out + n + 1, 16) || last + final != tail + 1)
            return -1;
    }
    *outlen = n + 17;
    return 0;
}

int nk_aead_ctx_open(nk_aead_ctx *c, const uint8_t *nonce, const uint8_t *aad,
                     size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                     size_t *outlen)
{
    if (inlen < 16)
        return -1;
    size_t clen = inlen - 16;
    int rc;
    if (c->alg == NK_AEAD_CHACHA20POLY1305)
        rc = mbedtls_chachapoly_auth_decrypt(&c->u.chacha, clen, nonce, aad, aadlen, in + clen, in,
                                             out);
    else
        rc = mbedtls_gcm_auth_decrypt(&c->u.gcm, clen, nonce, 12, aad, aadlen, in + clen, 16, in,
                                      out);
    if (rc)
        return -1;
    *outlen = clen;
    return 0;
}

#elif defined(NK_TLS_OPENSSL)

#include <openssl/evp.h>
#include <openssl/hmac.h>

#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

int nk_sha256(const void *data, size_t len, uint8_t out[32])
{
    unsigned int olen = 32;
    return EVP_Digest(data, len, out, &olen, EVP_sha256(), NULL) == 1 ? 0 : -1;
}

int nk_sha512(const void *data, size_t len, uint8_t out[64])
{
    unsigned int olen = 64;
    return EVP_Digest(data, len, out, &olen, EVP_sha512(), NULL) == 1 ? 0 : -1;
}

int nk_hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *data, size_t datalen,
                   uint8_t out[32])
{
    if (keylen > (size_t)INT_MAX)
        return -1;
    unsigned int olen = 32;
    return HMAC(EVP_sha256(), key, (int)keylen, data, datalen, out, &olen) ? 0 : -1;
}

int nk_hmac_sha512(const uint8_t *key, size_t keylen, const uint8_t *data, size_t datalen,
                   uint8_t out[64])
{
    if (keylen > (size_t)INT_MAX)
        return -1;
    unsigned int olen = 64;
    return HMAC(EVP_sha512(), key, (int)keylen, data, datalen, out, &olen) ? 0 : -1;
}

static const EVP_CIPHER *aead_cipher(int alg)
{
    switch (alg) {
    case NK_AEAD_AES128GCM: return EVP_aes_128_gcm();
    case NK_AEAD_AES256GCM: return EVP_aes_256_gcm();
    default: return EVP_chacha20_poly1305();
    }
}

int nk_aead_seal(int alg, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad,
                 size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                 size_t *outlen)
{
    if (aadlen > (size_t)INT_MAX || inlen > (size_t)INT_MAX)
        return -1;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return -1;
    const EVP_CIPHER *cipher = aead_cipher(alg);
    int keylen = alg == NK_AEAD_AES128GCM ? 16 : 32;
    int len = 0, total = 0;
    int rc = -1;
    if (EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1)
        goto out;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1)
        goto out;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1)
        goto out;
    if (aadlen && EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aadlen) != 1)
        goto out;
    len = 0;
    if (inlen && EVP_EncryptUpdate(ctx, out, &len, in, (int)inlen) != 1)
        goto out;
    total = len;
    if (EVP_EncryptFinal_ex(ctx, out + total, &len) != 1)
        goto out;
    total += len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, out + total) != 1)
        goto out;
    *outlen = (size_t)total + 16;
    rc = 0;
out:
    EVP_CIPHER_CTX_free(ctx);
    (void)keylen;
    return rc;
}

int nk_aead_open(int alg, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad,
                 size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                 size_t *outlen)
{
    if (inlen < 16)
        return -1;
    size_t clen = inlen - 16;
    if (aadlen > (size_t)INT_MAX || clen > (size_t)INT_MAX)
        return -1;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx)
        return -1;
    const EVP_CIPHER *cipher = aead_cipher(alg);
    int len = 0, total = 0;
    int rc = -1;
    if (EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1)
        goto out;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1)
        goto out;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1)
        goto out;
    if (aadlen && EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aadlen) != 1)
        goto out;
    len = 0;
    if (clen && EVP_DecryptUpdate(ctx, out, &len, in, (int)clen) != 1)
        goto out;
    total = len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void *)(in + clen)) != 1)
        goto out;
    if (EVP_DecryptFinal_ex(ctx, out + total, &len) != 1)
        goto out;
    total += len;
    *outlen = (size_t)total;
    rc = 0;
out:
    if (rc != 0 && clen)
        nk_memzero(out, clen);
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

struct nk_aead_ctx {
    EVP_CIPHER_CTX *enc;
    EVP_CIPHER_CTX *dec;
};

nk_aead_ctx *nk_aead_ctx_new(int alg, const uint8_t *key)
{
    nk_aead_ctx *c = (nk_aead_ctx *)calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    const EVP_CIPHER *cipher = aead_cipher(alg);
    c->enc = EVP_CIPHER_CTX_new();
    c->dec = EVP_CIPHER_CTX_new();
    if (!c->enc || !c->dec ||
        EVP_EncryptInit_ex(c->enc, cipher, NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(c->enc, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1 ||
        EVP_EncryptInit_ex(c->enc, NULL, NULL, key, NULL) != 1 ||
        EVP_DecryptInit_ex(c->dec, cipher, NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(c->dec, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1 ||
        EVP_DecryptInit_ex(c->dec, NULL, NULL, key, NULL) != 1) {
        nk_aead_ctx_free(c);
        return NULL;
    }
    return c;
}

void nk_aead_ctx_free(nk_aead_ctx *c)
{
    if (!c)
        return;
    if (c->enc)
        EVP_CIPHER_CTX_free(c->enc);
    if (c->dec)
        EVP_CIPHER_CTX_free(c->dec);
    free(c);
}

static int seal_parts(nk_aead_ctx *c, const uint8_t *nonce, const uint8_t *aad,
                     size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                     size_t *outlen, const uint8_t *type)
{
    if (!c || aadlen > (size_t)INT_MAX || inlen > (size_t)INT_MAX)
        return -1;
    int len = 0, total = 0;
    if (EVP_EncryptInit_ex(c->enc, NULL, NULL, NULL, nonce) != 1)
        return -1;
    if (aadlen && EVP_EncryptUpdate(c->enc, NULL, &len, aad, (int)aadlen) != 1)
        return -1;
    len = 0;
    if (inlen && EVP_EncryptUpdate(c->enc, out, &len, in, (int)inlen) != 1)
        return -1;
    total = len;
    if (type) {
        if (EVP_EncryptUpdate(c->enc, out + total, &len, type, 1) != 1)
            return -1;
        total += len;
    }
    if (EVP_EncryptFinal_ex(c->enc, out + total, &len) != 1)
        return -1;
    total += len;
    if (EVP_CIPHER_CTX_ctrl(c->enc, EVP_CTRL_AEAD_GET_TAG, 16, out + total) != 1)
        return -1;
    *outlen = (size_t)total + 16;
    return 0;
}

int nk_aead_ctx_seal(nk_aead_ctx *c, const uint8_t *nonce, const uint8_t *aad,
                     size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                     size_t *outlen)
{
    return seal_parts(c, nonce, aad, aadlen, in, inlen, out, outlen, NULL);
}

int nk_aead_ctx_seal_tls13(nk_aead_ctx *c, const uint8_t nonce[12], const uint8_t hdr[5],
                           const uint8_t *data, size_t n, uint8_t type, uint8_t *out,
                           size_t *outlen)
{
    if (n > 16384)
        return -1;
    return seal_parts(c, nonce, hdr, 5, data, n, out, outlen, &type);
}

int nk_aead_ctx_open(nk_aead_ctx *c, const uint8_t *nonce, const uint8_t *aad,
                     size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                     size_t *outlen)
{
    if (!c || inlen < 16)
        return -1;
    size_t clen = inlen - 16;
    if (aadlen > (size_t)INT_MAX || clen > (size_t)INT_MAX)
        return -1;
    int len = 0, total = 0;
    if (EVP_DecryptInit_ex(c->dec, NULL, NULL, NULL, nonce) != 1)
        return -1;
    if (aadlen && EVP_DecryptUpdate(c->dec, NULL, &len, aad, (int)aadlen) != 1)
        return -1;
    len = 0;
    if (clen && EVP_DecryptUpdate(c->dec, out, &len, in, (int)clen) != 1) {
        nk_memzero(out, clen);
        return -1;
    }
    total = len;
    if (EVP_CIPHER_CTX_ctrl(c->dec, EVP_CTRL_AEAD_SET_TAG, 16, (void *)(in + clen)) != 1 ||
        EVP_DecryptFinal_ex(c->dec, out + total, &len) != 1) {
        if (clen)
            nk_memzero(out, clen);
        return -1;
    }
    total += len;
    *outlen = (size_t)total;
    return 0;
}

#else
#error "no TLS backend selected"
#endif

/* Compact standalone RFC 3174 SHA-1 (used for RFC 6455 Sec-WebSocket-Accept). */
static uint32_t sha1_rol(uint32_t v, unsigned n)
{
    return (v << n) | (v >> (32u - n));
}

static void sha1_block(uint32_t h[5], const uint8_t blk[64])
{
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i * 4] << 24) | ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) | blk[i * 4 + 3];
    }
    for (int i = 16; i < 80; i++)
        w[i] = sha1_rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        uint32_t tmp = sha1_rol(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = sha1_rol(b, 30);
        b = a;
        a = tmp;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

int nk_sha1(const void *data, size_t len, uint8_t out[20])
{
    if (!out || (len && !data))
        return -1;
    uint32_t h[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    const uint8_t *p = (const uint8_t *)data;
    size_t rem = len;
    while (rem >= 64) {
        sha1_block(h, p);
        p += 64;
        rem -= 64;
    }
    uint8_t tail[64];
    memset(tail, 0, sizeof(tail));
    if (rem)
        memcpy(tail, p, rem);
    tail[rem] = 0x80u;
    if (rem >= 56) {
        sha1_block(h, tail);
        memset(tail, 0, sizeof(tail));
    }
    uint64_t bits = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++)
        tail[56 + i] = (uint8_t)(bits >> (56 - i * 8));
    sha1_block(h, tail);
    for (int i = 0; i < 5; i++) {
        out[i * 4] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)h[i];
    }
    return 0;
}

int nk_x25519_keypair(uint8_t pub[32], uint8_t priv[32])
{
    if (nk_rand_bytes(priv, 32) != 0)
        return -1;
    return nk_x25519_base(pub, priv);
}

int nk_x25519_shared(uint8_t out[32], const uint8_t priv[32], const uint8_t peer[32])
{
    if (nk_x25519(out, priv, peer) != 0)
        return -1;
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++)
        acc |= out[i];
    if (acc == 0) {
        nk_memzero(out, 32);
        return -1;
    }
    return 0;
}

int nk_hkdf_extract_sha256(const uint8_t *salt, size_t saltlen, const uint8_t *ikm,
                          size_t ikmlen, uint8_t out[32])
{
    static const uint8_t zero[32];
    if (!salt || saltlen == 0) {
        salt = zero;
        saltlen = sizeof(zero);
    }
    return nk_hmac_sha256(salt, saltlen, ikm, ikmlen, out);
}

int nk_hkdf_expand_sha256(const uint8_t *prk, const uint8_t *info, size_t infolen,
                         uint8_t *out, size_t outlen)
{
    if (outlen > 255u * 32u || infolen > 256u)
        return -1;
    uint8_t t[32];
    uint8_t buf[32 + 256 + 1];
    size_t tlen = 0;
    size_t done = 0;
    uint8_t counter = 1;
    int rc = 0;
    while (done < outlen) {
        size_t o = 0;
        if (tlen) {
            memcpy(buf, t, tlen);
            o += tlen;
        }
        if (infolen) {
            memcpy(buf + o, info, infolen);
            o += infolen;
        }
        buf[o++] = counter++;
        if (nk_hmac_sha256(prk, 32, buf, o, t) != 0) {
            rc = -1;
            break;
        }
        tlen = 32;
        size_t n = outlen - done < 32 ? outlen - done : 32;
        memcpy(out + done, t, n);
        done += n;
    }
    nk_memzero(t, sizeof(t));
    nk_memzero(buf, sizeof(buf));
    return rc;
}

/* ---------- RFC 8032 Ed25519 signature verification (16x16-bit limbs) ---------- */

typedef int64_t ed_gf[16];

static const ed_gf ed_gf0 = { 0 };
static const ed_gf ed_gf1 = { 1 };
static const ed_gf ed_D = { 0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
                            0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203 };
static const ed_gf ed_D2 = { 0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                             0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406 };
static const ed_gf ed_X = { 0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
                            0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169 };
static const ed_gf ed_Y = { 0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                            0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666 };
static const ed_gf ed_I = { 0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
                            0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83 };

static void ed_car(ed_gf o)
{
    for (int i = 0; i < 16; i++) {
        o[i] += 65536;
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536;
    }
}

static void ed_sel(ed_gf p, ed_gf q, int b)
{
    uint64_t mask = (uint64_t)0 - (uint64_t)(b & 1);
    for (int i = 0; i < 16; i++) {
        uint64_t pu = (uint64_t)p[i], qu = (uint64_t)q[i];
        uint64_t t = mask & (pu ^ qu);
        p[i] = (int64_t)(pu ^ t);
        q[i] = (int64_t)(qu ^ t);
    }
}

static void ed_pack(uint8_t o[32], const ed_gf n)
{
    ed_gf m, t;
    for (int i = 0; i < 16; i++)
        t[i] = n[i];
    ed_car(t);
    ed_car(t);
    ed_car(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        ed_sel(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static void ed_unpack(ed_gf o, const uint8_t n[32])
{
    for (int i = 0; i < 16; i++)
        o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void ed_A(ed_gf o, const ed_gf a, const ed_gf b)
{
    for (int i = 0; i < 16; i++)
        o[i] = a[i] + b[i];
}

static void ed_Z(ed_gf o, const ed_gf a, const ed_gf b)
{
    for (int i = 0; i < 16; i++)
        o[i] = a[i] - b[i];
}

static void ed_M(ed_gf o, const ed_gf a, const ed_gf b)
{
    int64_t t[31] = { 0 };
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++)
        t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++)
        o[i] = t[i];
    ed_car(o);
    ed_car(o);
}

static void ed_S(ed_gf o, const ed_gf a)
{
    ed_M(o, a, a);
}

static void ed_inv(ed_gf o, const ed_gf i)
{
    ed_gf c;
    for (int a = 0; a < 16; a++)
        c[a] = i[a];
    for (int a = 253; a >= 0; a--) {
        ed_S(c, c);
        if (a != 2 && a != 4)
            ed_M(c, c, i);
    }
    for (int a = 0; a < 16; a++)
        o[a] = c[a];
}

static void ed_pow2523(ed_gf o, const ed_gf i)
{
    ed_gf c;
    for (int a = 0; a < 16; a++)
        c[a] = i[a];
    for (int a = 250; a >= 0; a--) {
        ed_S(c, c);
        if (a != 1)
            ed_M(c, c, i);
    }
    for (int a = 0; a < 16; a++)
        o[a] = c[a];
}

static int ed_neq(const ed_gf a, const ed_gf b)
{
    uint8_t c[32], d[32];
    ed_pack(c, a);
    ed_pack(d, b);
    return nk_ct_memcmp(c, d, 32);
}

static uint8_t ed_par(const ed_gf a)
{
    uint8_t d[32];
    ed_pack(d, a);
    return d[0] & 1u;
}

static void ed_set(ed_gf o, const ed_gf a)
{
    for (int i = 0; i < 16; i++)
        o[i] = a[i];
}

static void ed_add(ed_gf p[4], ed_gf q[4])
{
    ed_gf a, b, c, d, t, e, f, g, h;
    ed_Z(a, p[1], p[0]);
    ed_Z(t, q[1], q[0]);
    ed_M(a, a, t);
    ed_A(b, p[0], p[1]);
    ed_A(t, q[0], q[1]);
    ed_M(b, b, t);
    ed_M(c, p[3], q[3]);
    ed_M(c, c, ed_D2);
    ed_M(d, p[2], q[2]);
    ed_A(d, d, d);
    ed_Z(e, b, a);
    ed_Z(f, d, c);
    ed_A(g, d, c);
    ed_A(h, b, a);
    ed_M(p[0], e, f);
    ed_M(p[1], h, g);
    ed_M(p[2], g, f);
    ed_M(p[3], e, h);
}

static void ed_cswap(ed_gf p[4], ed_gf q[4], uint8_t b)
{
    for (int i = 0; i < 4; i++)
        ed_sel(p[i], q[i], b);
}

static void ed_scalarmult(ed_gf p[4], ed_gf q[4], const uint8_t s[32])
{
    ed_set(p[0], ed_gf0);
    ed_set(p[1], ed_gf1);
    ed_set(p[2], ed_gf1);
    ed_set(p[3], ed_gf0);
    for (int i = 255; i >= 0; --i) {
        uint8_t b = (uint8_t)((s[i / 8] >> (i & 7)) & 1u);
        ed_cswap(p, q, b);
        ed_add(q, p);
        ed_add(p, p);
        ed_cswap(p, q, b);
    }
}

static void ed_scalarbase(ed_gf p[4], const uint8_t s[32])
{
    ed_gf q[4];
    ed_set(q[0], ed_X);
    ed_set(q[1], ed_Y);
    ed_set(q[2], ed_gf1);
    ed_M(q[3], ed_X, ed_Y);
    ed_scalarmult(p, q, s);
}

static void ed_pack_point(uint8_t r[32], ed_gf p[4])
{
    ed_gf tx, ty, zi;
    ed_inv(zi, p[2]);
    ed_M(tx, p[0], zi);
    ed_M(ty, p[1], zi);
    ed_pack(r, ty);
    r[31] ^= (uint8_t)(ed_par(tx) << 7);
}

static int ed_unpackneg(ed_gf r[4], const uint8_t p[32])
{
    /* RFC 8032 §5.1.3: reject non-canonical y >= 2^255 - 19 */
    static const uint8_t P_LE[32] = {
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
    };
    uint8_t ybytes[32];
    memcpy(ybytes, p, 32);
    ybytes[31] &= 0x7fu;
    for (int i = 31; i >= 0; i--) {
        if (ybytes[i] > P_LE[i])
            return -1;
        if (ybytes[i] < P_LE[i])
            break;
        if (i == 0)
            return -1; /* y == p */
    }

    ed_gf t, chk, num, den, den2, den4, den6;
    ed_set(r[2], ed_gf1);
    ed_unpack(r[1], p);
    ed_S(num, r[1]);
    ed_M(den, num, ed_D);
    ed_Z(num, num, r[2]);
    ed_A(den, r[2], den);

    ed_S(den2, den);
    ed_S(den4, den2);
    ed_M(den6, den4, den2);
    ed_M(t, den6, num);
    ed_M(t, t, den);

    ed_pow2523(t, t);
    ed_M(t, t, num);
    ed_M(t, t, den);
    ed_M(t, t, den);
    ed_M(r[0], t, den);

    ed_S(chk, r[0]);
    ed_M(chk, chk, den);
    if (ed_neq(chk, num))
        ed_M(r[0], r[0], ed_I);

    ed_S(chk, r[0]);
    ed_M(chk, chk, den);
    if (ed_neq(chk, num))
        return -1;

    uint8_t sign = (uint8_t)(p[31] >> 7);
    if (ed_neq(r[0], ed_gf0) == 0 && sign)
        return -1; /* RFC 8032: x == 0 with sign bit 1 is invalid */
    if (ed_par(r[0]) == sign)
        ed_Z(r[0], ed_gf0, r[0]);
    ed_M(r[3], r[0], r[1]);
    return 0;
}

static void ed_modL(uint8_t r[32], int64_t x[64])
{
    static const uint8_t L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    };
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        int j;
        for (j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * (int64_t)L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * (int64_t)L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j)
        x[j] -= carry * (int64_t)L[j];
    for (int i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

int nk_ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t msglen,
                      const uint8_t pub[32])
{
    static const uint8_t L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
    };
    if (!sig || !pub || (msglen && !msg) || msglen > SIZE_MAX - 64)
        return -1;
    /* Reject non-canonical S >= L (RFC 8032 §5.1.7) */
    for (int i = 31; i >= 0; i--) {
        if (sig[32 + i] > L[i])
            return -1;
        if (sig[32 + i] < L[i])
            break;
        if (i == 0)
            return -1;
    }
    ed_gf p[4], q[4];
    if (ed_unpackneg(q, pub) != 0)
        return -1;

    uint8_t stack_buf[256];
    uint8_t *hbuf = (msglen + 64 <= sizeof(stack_buf)) ? stack_buf : (uint8_t *)malloc(msglen + 64);
    if (!hbuf)
        return -1;
    memcpy(hbuf, sig, 32);
    memcpy(hbuf + 32, pub, 32);
    if (msglen)
        memcpy(hbuf + 64, msg, msglen);
    uint8_t h[64];
    int hrc = nk_sha512(hbuf, msglen + 64, h);
    if (hbuf != stack_buf)
        free(hbuf);
    if (hrc != 0)
        return -1;

    int64_t x[64];
    for (int i = 0; i < 64; i++)
        x[i] = h[i];
    uint8_t hr[32];
    ed_modL(hr, x);

    ed_scalarmult(p, q, hr);
    ed_scalarbase(q, sig + 32);
    ed_add(p, q);
    uint8_t t[32];
    ed_pack_point(t, p);
    return nk_ct_memcmp(sig, t, 32) == 0 ? 0 : -1;
}
