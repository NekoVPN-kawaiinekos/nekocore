/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

/* ================================================================== */
/* RFC 7693 BLAKE2s-256 (unkeyed, 32-byte digest)                     */
/* ================================================================== */

static uint32_t rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static uint32_t load32_le(const uint8_t *p)
{
    return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void store32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void store64_le_n(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (i * 8));
}

static const uint32_t B2S_IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

static const uint8_t B2S_SIGMA[10][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 }
};

#define B2S_G(v, a, b, c, d, x, y)        \
    do {                                  \
        v[a] = v[a] + v[b] + (x);         \
        v[d] = rotr32(v[d] ^ v[a], 16);   \
        v[c] = v[c] + v[d];               \
        v[b] = rotr32(v[b] ^ v[c], 12);   \
        v[a] = v[a] + v[b] + (y);         \
        v[d] = rotr32(v[d] ^ v[a], 8);    \
        v[c] = v[c] + v[d];               \
        v[b] = rotr32(v[b] ^ v[c], 7);    \
    } while (0)

static void blake2s_compress(uint32_t h[8], const uint8_t block[64], uint64_t t, int last)
{
    uint32_t m[16], v[16];
    for (int i = 0; i < 16; i++)
        m[i] = load32_le(block + i * 4);
    for (int i = 0; i < 8; i++) {
        v[i] = h[i];
        v[i + 8] = B2S_IV[i];
    }
    v[12] ^= (uint32_t)(t & 0xffffffffu);
    v[13] ^= (uint32_t)(t >> 32);
    if (last)
        v[14] = ~v[14];
    for (int r = 0; r < 10; r++) {
        const uint8_t *s = B2S_SIGMA[r];
        B2S_G(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        B2S_G(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        B2S_G(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        B2S_G(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        B2S_G(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        B2S_G(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        B2S_G(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        B2S_G(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; i++)
        h[i] ^= v[i] ^ v[i + 8];
}

void nk_blake2s256(const void *data, size_t len, uint8_t out[32])
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t h[8];
    memcpy(h, B2S_IV, sizeof(h));
    h[0] ^= 0x01010000u ^ 32u;

    uint64_t t = 0;
    while (len > 64) {
        t += 64;
        blake2s_compress(h, p, t, 0);
        p += 64;
        len -= 64;
    }
    uint8_t last[64];
    memset(last, 0, sizeof(last));
    if (len)
        memcpy(last, p, len);
    t += (uint64_t)len;
    blake2s_compress(h, last, t, 1);
    for (int i = 0; i < 8; i++)
        store32_le(out + i * 4, h[i]);
}

static void blake2s_hash2(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen,
                          uint8_t out[32])
{
    uint32_t h[8];
    memcpy(h, B2S_IV, sizeof(h));
    h[0] ^= 0x01010000u ^ 32u;

    uint8_t blk[64];
    size_t blen_cur = 0;
    uint64_t t = 0;

    const uint8_t *srcs[2] = { a, b };
    size_t slens[2] = { alen, blen };
    for (int s = 0; s < 2; s++) {
        const uint8_t *p = srcs[s];
        size_t n = slens[s];
        while (n > 0) {
            if (blen_cur == 64) {
                t += 64;
                blake2s_compress(h, blk, t, 0);
                blen_cur = 0;
            }
            size_t take = 64 - blen_cur;
            if (take > n)
                take = n;
            memcpy(blk + blen_cur, p, take);
            blen_cur += take;
            p += take;
            n -= take;
        }
    }
    if (blen_cur < 64)
        memset(blk + blen_cur, 0, 64 - blen_cur);
    t += (uint64_t)blen_cur;
    blake2s_compress(h, blk, t, 1);
    for (int i = 0; i < 8; i++)
        store32_le(out + i * 4, h[i]);
}

static void hmac_blake2s(const uint8_t key[32], const uint8_t *data, size_t len, uint8_t out[32])
{
    uint8_t ipad[64], opad[64];
    memset(ipad, 0x36, 64);
    memset(opad, 0x5c, 64);
    for (int i = 0; i < 32; i++) {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    uint8_t inner[32];
    blake2s_hash2(ipad, 64, data, len, inner);
    blake2s_hash2(opad, 64, inner, 32, out);
    nk_memzero(ipad, sizeof(ipad));
    nk_memzero(opad, sizeof(opad));
    nk_memzero(inner, sizeof(inner));
}

static void noise_hkdf2(const uint8_t ck[32], const uint8_t *ikm, size_t ikmlen, uint8_t out1[32],
                        uint8_t out2[32])
{
    uint8_t temp_key[32];
    hmac_blake2s(ck, ikm, ikmlen, temp_key);
    uint8_t one = 0x01;
    hmac_blake2s(temp_key, &one, 1, out1);
    uint8_t in2[33];
    memcpy(in2, out1, 32);
    in2[32] = 0x02;
    hmac_blake2s(temp_key, in2, 33, out2);
    nk_memzero(temp_key, sizeof(temp_key));
    nk_memzero(in2, sizeof(in2));
}

/* ================================================================== */
/* Noise_NK_25519_ChaChaPoly_BLAKE2s (dnstt prologue)                 */
/* ================================================================== */

static void noise_mix_hash(uint8_t h[32], const uint8_t *data, size_t len)
{
    blake2s_hash2(h, 32, data, len, h);
}

static void noise_make_nonce(uint64_t n, uint8_t out[12])
{
    out[0] = out[1] = out[2] = out[3] = 0;
    store64_le_n(out + 4, n);
}

static void noise_init_common(nk_noise_nk *st, const uint8_t server_pub[32])
{
    static const char proto[] = "Noise_NK_25519_ChaChaPoly_BLAKE2s";
    static const char prologue[] = "dnstt 2020-04-13";
    /* len(proto) == 33 > 32, so h = HASH(proto) per Noise spec section 5.2 */
    nk_blake2s256(proto, sizeof(proto) - 1, st->h);
    memcpy(st->ck, st->h, 32);
    noise_mix_hash(st->h, (const uint8_t *)prologue, sizeof(prologue) - 1);
    /* Pre-message: <- s */
    noise_mix_hash(st->h, server_pub, 32);
}

void nk_noise_nk_init_client(nk_noise_nk *st, const uint8_t server_pub[32])
{
    memset(st, 0, sizeof(*st));
    st->is_initiator = 1;
    memcpy(st->rs, server_pub, 32);
    noise_init_common(st, server_pub);
}

void nk_noise_nk_init_server(nk_noise_nk *st, const uint8_t server_priv[32])
{
    memset(st, 0, sizeof(*st));
    st->is_initiator = 0;
    memcpy(st->s_priv, server_priv, 32);
    nk_x25519_base(st->s_pub, server_priv);
    noise_init_common(st, st->s_pub);
}

void nk_noise_nk_free(nk_noise_nk *st)
{
    if (!st)
        return;
    nk_aead_ctx_free(st->tx_ctx);
    nk_aead_ctx_free(st->rx_ctx);
    nk_memzero(st, sizeof(*st));
}

static int noise_split(nk_noise_nk *st)
{
    uint8_t k1[32], k2[32];
    noise_hkdf2(st->ck, NULL, 0, k1, k2);
    const uint8_t *txk = st->is_initiator ? k1 : k2;
    const uint8_t *rxk = st->is_initiator ? k2 : k1;
    st->tx_ctx = nk_aead_ctx_new(NK_AEAD_CHACHA20POLY1305, txk);
    st->rx_ctx = nk_aead_ctx_new(NK_AEAD_CHACHA20POLY1305, rxk);
    nk_memzero(k1, sizeof(k1));
    nk_memzero(k2, sizeof(k2));
    nk_memzero(st->ck, sizeof(st->ck));
    nk_memzero(st->e_priv, sizeof(st->e_priv));
    st->tx_nonce = 0;
    st->rx_nonce = 0;
    if (!st->tx_ctx || !st->rx_ctx)
        return -1;
    st->established = 1;
    return 0;
}

/* Client -> Server: e, es, empty payload -> 48 bytes */
int nk_noise_nk_write_msg1(nk_noise_nk *st, uint8_t out[48])
{
    if (!st->is_initiator || st->established)
        return -1;
    if (nk_x25519_keypair(st->e_pub, st->e_priv) != 0)
        return -1;
    memcpy(out, st->e_pub, 32);
    noise_mix_hash(st->h, st->e_pub, 32);

    uint8_t dh[32], k[32], nonce[12];
    int rc = -1;
    if (nk_x25519_shared(dh, st->e_priv, st->rs) != 0)
        goto done;
    noise_hkdf2(st->ck, dh, 32, st->ck, k);

    noise_make_nonce(0, nonce);
    size_t clen = 0;
    if (nk_aead_seal(NK_AEAD_CHACHA20POLY1305, k, nonce, st->h, 32, NULL, 0, out + 32, &clen) != 0 ||
        clen != 16)
        goto done;
    noise_mix_hash(st->h, out + 32, 16);
    rc = 0;
done:
    nk_memzero(dh, sizeof(dh));
    nk_memzero(k, sizeof(k));
    nk_memzero(nonce, sizeof(nonce));
    return rc;
}

/* Server processes msg1 (48B) and writes msg2 (48B), transitioning to transport mode */
int nk_noise_nk_server_handshake(nk_noise_nk *st, const uint8_t msg1[48], uint8_t msg2[48])
{
    if (st->is_initiator || st->established)
        return -1;
    uint8_t re[32], dh[32], k[32], nonce[12], dummy[16];
    int rc = -1;
    memcpy(re, msg1, 32);
    noise_mix_hash(st->h, re, 32);

    if (nk_x25519_shared(dh, st->s_priv, re) != 0)
        goto done;
    noise_hkdf2(st->ck, dh, 32, st->ck, k);

    noise_make_nonce(0, nonce);
    size_t plen = 0;
    if (nk_aead_open(NK_AEAD_CHACHA20POLY1305, k, nonce, st->h, 32, msg1 + 32, 16, dummy, &plen) !=
            0 ||
        plen != 0)
        goto done;
    noise_mix_hash(st->h, msg1 + 32, 16);

    /* Server -> Client: e, ee, empty payload */
    if (nk_x25519_keypair(st->e_pub, st->e_priv) != 0)
        goto done;
    memcpy(msg2, st->e_pub, 32);
    noise_mix_hash(st->h, st->e_pub, 32);

    if (nk_x25519_shared(dh, st->e_priv, re) != 0)
        goto done;
    noise_hkdf2(st->ck, dh, 32, st->ck, k);

    noise_make_nonce(0, nonce);
    size_t clen = 0;
    if (nk_aead_seal(NK_AEAD_CHACHA20POLY1305, k, nonce, st->h, 32, NULL, 0, msg2 + 32, &clen) !=
            0 ||
        clen != 16)
        goto done;
    noise_mix_hash(st->h, msg2 + 32, 16);
    rc = noise_split(st);
done:
    nk_memzero(dh, sizeof(dh));
    nk_memzero(k, sizeof(k));
    nk_memzero(nonce, sizeof(nonce));
    nk_memzero(dummy, sizeof(dummy));
    return rc;
}

/* Client processes msg2 (48B) and transitions to transport mode */
int nk_noise_nk_read_msg2(nk_noise_nk *st, const uint8_t msg2[48])
{
    if (!st->is_initiator || st->established)
        return -1;
    uint8_t re[32], dh[32], k[32], nonce[12], dummy[16];
    int rc = -1;
    memcpy(re, msg2, 32);
    noise_mix_hash(st->h, re, 32);

    if (nk_x25519_shared(dh, st->e_priv, re) != 0)
        goto done;
    noise_hkdf2(st->ck, dh, 32, st->ck, k);

    noise_make_nonce(0, nonce);
    size_t plen = 0;
    if (nk_aead_open(NK_AEAD_CHACHA20POLY1305, k, nonce, st->h, 32, msg2 + 32, 16, dummy, &plen) !=
            0 ||
        plen != 0)
        goto done;
    noise_mix_hash(st->h, msg2 + 32, 16);
    rc = noise_split(st);
done:
    nk_memzero(dh, sizeof(dh));
    nk_memzero(k, sizeof(k));
    nk_memzero(nonce, sizeof(nonce));
    nk_memzero(dummy, sizeof(dummy));
    return rc;
}

int nk_noise_nk_encrypt(nk_noise_nk *st, const uint8_t *plain, size_t len, uint8_t *out,
                        size_t *outlen)
{
    if (!st->established || !st->tx_ctx || st->tx_nonce == UINT64_MAX)
        return -1;
    uint8_t nonce[12];
    noise_make_nonce(st->tx_nonce, nonce);
    int rc = nk_aead_ctx_seal(st->tx_ctx, nonce, NULL, 0, plain, len, out, outlen);
    if (rc == 0)
        st->tx_nonce++;
    return rc;
}

int nk_noise_nk_decrypt(nk_noise_nk *st, const uint8_t *cipher, size_t len, uint8_t *out,
                        size_t *outlen)
{
    if (!st->established || !st->rx_ctx || st->rx_nonce == UINT64_MAX)
        return -1;
    uint8_t nonce[12];
    noise_make_nonce(st->rx_nonce, nonce);
    int rc = nk_aead_ctx_open(st->rx_ctx, nonce, NULL, 0, cipher, len, out, outlen);
    if (rc == 0)
        st->rx_nonce++;
    return rc;
}
