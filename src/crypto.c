/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

/* Crypto primitives for the REALITY / TLS 1.3 client, backed by whichever
 * TLS library this build uses. All operations work on raw byte buffers. */

#if defined(NK_TLS_MBEDTLS)

#include <mbedtls/chachapoly.h>
#include <mbedtls/ecp.h>
#include <mbedtls/gcm.h>
#include <mbedtls/md.h>
#include <mbedtls/sha256.h>

int nk_sha256(const void *data, size_t len, uint8_t out[32])
{
    return mbedtls_sha256((const unsigned char *)data, len, out, 0);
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

int nk_hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *data, size_t datalen,
                   uint8_t out[32])
{
    unsigned int olen = 32;
    return HMAC(EVP_sha256(), key, (int)keylen, data, datalen, out, &olen) ? 0 : -1;
}

int nk_hmac_sha512(const uint8_t *key, size_t keylen, const uint8_t *data, size_t datalen,
                   uint8_t out[64])
{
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

int nk_aead_ctx_seal(nk_aead_ctx *c, const uint8_t *nonce, const uint8_t *aad,
                     size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                     size_t *outlen)
{
    int len = 0, total = 0;
    if (EVP_EncryptInit_ex(c->enc, NULL, NULL, NULL, nonce) != 1)
        return -1;
    if (aadlen && EVP_EncryptUpdate(c->enc, NULL, &len, aad, (int)aadlen) != 1)
        return -1;
    len = 0;
    if (inlen && EVP_EncryptUpdate(c->enc, out, &len, in, (int)inlen) != 1)
        return -1;
    total = len;
    if (EVP_EncryptFinal_ex(c->enc, out + total, &len) != 1)
        return -1;
    total += len;
    if (EVP_CIPHER_CTX_ctrl(c->enc, EVP_CTRL_AEAD_GET_TAG, 16, out + total) != 1)
        return -1;
    *outlen = (size_t)total + 16;
    return 0;
}

int nk_aead_ctx_open(nk_aead_ctx *c, const uint8_t *nonce, const uint8_t *aad,
                     size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                     size_t *outlen)
{
    if (inlen < 16)
        return -1;
    size_t clen = inlen - 16;
    int len = 0, total = 0;
    if (EVP_DecryptInit_ex(c->dec, NULL, NULL, NULL, nonce) != 1)
        return -1;
    if (aadlen && EVP_DecryptUpdate(c->dec, NULL, &len, aad, (int)aadlen) != 1)
        return -1;
    len = 0;
    if (clen && EVP_DecryptUpdate(c->dec, out, &len, in, (int)clen) != 1)
        return -1;
    total = len;
    if (EVP_CIPHER_CTX_ctrl(c->dec, EVP_CTRL_AEAD_SET_TAG, 16, (void *)(in + clen)) != 1)
        return -1;
    if (EVP_DecryptFinal_ex(c->dec, out + total, &len) != 1)
        return -1;
    total += len;
    *outlen = (size_t)total;
    return 0;
}

#else
#error "no TLS backend selected"
#endif

int nk_x25519_keypair(uint8_t pub[32], uint8_t priv[32])
{
    nk_rand_bytes(priv, 32);
    return nk_x25519_base(pub, priv);
}

int nk_x25519_shared(uint8_t out[32], const uint8_t priv[32], const uint8_t peer[32])
{
    return nk_x25519(out, priv, peer);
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
    uint8_t t[32];
    size_t tlen = 0;
    size_t done = 0;
    uint8_t counter = 1;
    while (done < outlen) {
        uint8_t buf[32 + 256 + 1];
        size_t o = 0;
        if (tlen) {
            memcpy(buf, t, tlen);
            o += tlen;
        }
        if (infolen > 256)
            return -1;
        memcpy(buf + o, info, infolen);
        o += infolen;
        buf[o++] = counter++;
        if (nk_hmac_sha256(prk, 32, buf, o, t) != 0)
            return -1;
        tlen = 32;
        size_t n = outlen - done < 32 ? outlen - done : 32;
        memcpy(out + done, t, n);
        done += n;
    }
    return 0;
}
