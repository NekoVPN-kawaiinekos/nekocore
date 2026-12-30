/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <limits.h>
#include <time.h>
#include <unistd.h>

/* Xray-core compatible VLESS Encryption (mlkem768x25519plus).
 *
 * Implements:
 * - Standard BLAKE3-256 (multi-chunk Merkle tree + DeriveKey mode)
 * - Config parsing for client `encryption` and server `decryption`
 * - Native / xorpub / random (XorConn header masking) wire modes
 * - 1-RTT & 0-RTT (wall-clock ticket cache + replay protection) handshakes
 * - Hybrid ML-KEM-768 + X25519 PFS key exchange & multi-relay static auth
 * - AES-256-GCM / ChaCha20-Poly1305 AEAD framing with MaxNonce rekeying
 */

/* ------------------------------------------------------------------ */
/* BLAKE3-256 (RFC / official spec, arbitrary multi-chunk inputs)      */
/* ------------------------------------------------------------------ */

#define B3_CHUNK_LEN 1024u
#define B3_BLOCK_LEN 64u

#define B3_FLAG_CHUNK_START         (1u << 0)
#define B3_FLAG_CHUNK_END           (1u << 1)
#define B3_FLAG_PARENT              (1u << 2)
#define B3_FLAG_ROOT                (1u << 3)
#define B3_FLAG_DERIVE_KEY_CONTEXT  (1u << 5)
#define B3_FLAG_DERIVE_KEY_MATERIAL (1u << 6)

static const uint32_t B3_IV[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};

static const uint8_t B3_MSG_PERM[16] = {
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
};

static inline uint32_t b3_rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t b3_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void b3_put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

#define B3_G(s, a, b, c, d, mx, my)         \
    do {                                    \
        s[a] = s[a] + s[b] + (mx);          \
        s[d] = b3_rotr32(s[d] ^ s[a], 16);  \
        s[c] = s[c] + s[d];                 \
        s[b] = b3_rotr32(s[b] ^ s[c], 12);  \
        s[a] = s[a] + s[b] + (my);          \
        s[d] = b3_rotr32(s[d] ^ s[a], 8);   \
        s[c] = s[c] + s[d];                 \
        s[b] = b3_rotr32(s[b] ^ s[c], 7);   \
    } while (0)

static void b3_compress(const uint32_t cv[8], const uint8_t block[64], uint32_t block_len,
                        uint64_t counter, uint32_t flags, uint32_t out[16])
{
    uint32_t m[16];
    for (int i = 0; i < 16; i++)
        m[i] = b3_le32(block + i * 4);

    uint32_t s[16] = {
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
        (uint32_t)counter, (uint32_t)(counter >> 32), block_len, flags
    };

    for (int r = 0; r < 7; r++) {
        B3_G(s, 0, 4,  8, 12, m[0],  m[1]);
        B3_G(s, 1, 5,  9, 13, m[2],  m[3]);
        B3_G(s, 2, 6, 10, 14, m[4],  m[5]);
        B3_G(s, 3, 7, 11, 15, m[6],  m[7]);
        B3_G(s, 0, 5, 10, 15, m[8],  m[9]);
        B3_G(s, 1, 6, 11, 12, m[10], m[11]);
        B3_G(s, 2, 7,  8, 13, m[12], m[13]);
        B3_G(s, 3, 4,  9, 14, m[14], m[15]);
        if (r < 6) {
            uint32_t tmp[16];
            for (int i = 0; i < 16; i++)
                tmp[i] = m[B3_MSG_PERM[i]];
            memcpy(m, tmp, sizeof(m));
        }
    }

    for (int i = 0; i < 8; i++) {
        out[i] = s[i] ^ s[i + 8];
        out[i + 8] = s[i + 8] ^ cv[i];
    }
}

static void b3_parent_cv(const uint32_t left[8], const uint32_t right[8],
                         const uint32_t key[8], uint32_t flags, uint32_t out[8])
{
    uint8_t blk[64];
    for (int i = 0; i < 8; i++) {
        b3_put_le32(blk + i * 4, left[i]);
        b3_put_le32(blk + 32 + i * 4, right[i]);
    }
    uint32_t full[16];
    b3_compress(key, blk, 64, 0, flags | B3_FLAG_PARENT, full);
    memcpy(out, full, 8 * sizeof(uint32_t));
}

static void b3_chunk_cv(const uint32_t key[8], const uint8_t *data, size_t len,
                        uint64_t chunk_counter, uint32_t base_flags, int is_root,
                        uint32_t out[8])
{
    uint32_t cv[8];
    memcpy(cv, key, sizeof(cv));

    size_t pos = 0;
    int first = 1;
    for (;;) {
        uint8_t blk[64];
        size_t rem = len - pos;
        size_t take = rem > B3_BLOCK_LEN ? B3_BLOCK_LEN : rem;
        int last = (pos + take == len);
        if (take < B3_BLOCK_LEN)
            memset(blk, 0, sizeof(blk));
        if (take > 0)
            memcpy(blk, data + pos, take);

        uint32_t flags = base_flags;
        if (first)
            flags |= B3_FLAG_CHUNK_START;
        if (last) {
            flags |= B3_FLAG_CHUNK_END;
            if (is_root)
                flags |= B3_FLAG_ROOT;
        }

        uint32_t full[16];
        b3_compress(cv, blk, (uint32_t)take, chunk_counter, flags, full);
        memcpy(cv, full, sizeof(cv));
        first = 0;
        pos += take;
        if (last)
            break;
    }
    memcpy(out, cv, sizeof(cv));
}

static void b3_hash_mode(const uint32_t key[8], uint32_t base_flags,
                         const uint8_t *in, size_t inlen, uint8_t out[32])
{
    uint32_t root[8];
    if (inlen <= B3_CHUNK_LEN) {
        b3_chunk_cv(key, in, inlen, 0, base_flags, 1, root);
    } else {
        uint32_t stack[54][8];
        size_t sp = 0;
        uint64_t chunk_idx = 0;
        size_t off = 0;
        while (off < inlen) {
            size_t rem = inlen - off;
            size_t take = rem > B3_CHUNK_LEN ? B3_CHUNK_LEN : rem;
            int is_last = (off + take == inlen);

            uint32_t cv[8];
            b3_chunk_cv(key, in + off, take, chunk_idx, base_flags, 0, cv);
            off += take;
            chunk_idx++;

            if (!is_last) {
                uint64_t total = chunk_idx;
                while ((total & 1u) == 0 && sp > 0) {
                    uint32_t merged[8];
                    b3_parent_cv(stack[sp - 1], cv, key, base_flags, merged);
                    memcpy(cv, merged, sizeof(cv));
                    sp--;
                    total >>= 1;
                }
            }
            memcpy(stack[sp++], cv, sizeof(cv));
        }

        /* Merge remaining stack entries from right to left; final merge has ROOT flag. */
        uint32_t cur[8];
        memcpy(cur, stack[--sp], sizeof(cur));
        while (sp > 1) {
            uint32_t merged[8];
            b3_parent_cv(stack[--sp], cur, key, base_flags, merged);
            memcpy(cur, merged, sizeof(cur));
        }
        b3_parent_cv(stack[0], cur, key, base_flags | B3_FLAG_ROOT, root);
    }
    for (int i = 0; i < 8; i++)
        b3_put_le32(out + i * 4, root[i]);
}

void nk_blake3_hash(const uint8_t *in, size_t inlen, uint8_t out[32])
{
    b3_hash_mode(B3_IV, 0, in, inlen, out);
}

void nk_blake3_derive_key(uint8_t out[32], const uint8_t *ctx, size_t ctxlen,
                          const uint8_t *key, size_t keylen)
{
    uint8_t ctx_bytes[32];
    b3_hash_mode(B3_IV, B3_FLAG_DERIVE_KEY_CONTEXT, ctx, ctxlen, ctx_bytes);
    uint32_t ctx_key[8];
    for (int i = 0; i < 8; i++)
        ctx_key[i] = b3_le32(ctx_bytes + i * 4);
    b3_hash_mode(ctx_key, B3_FLAG_DERIVE_KEY_MATERIAL, key, keylen, out);
    nk_memzero(ctx_bytes, sizeof(ctx_bytes));
    nk_memzero(ctx_key, sizeof(ctx_key));
}

/* ------------------------------------------------------------------ */
/* Helpers: wire encoding, AEAD, CTR, padding                          */
/* ------------------------------------------------------------------ */

#define VENC_MAX_RELAYS   16
#define VENC_MAX_PADS     32
#define VENC_WRITE_CHUNK  8192u
#define VENC_MAX_RECORD   16640u /* 16384 + 256 (TLS 1.3 RFC 8446 §5.2) */
#define VENC_MAX_SESSIONS 4096

static const uint8_t VENC_MAX_NONCE[12] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
};

static inline void venc_encode_len(uint8_t out[2], int l)
{
    out[0] = (uint8_t)((l >> 8) & 0xff);
    out[1] = (uint8_t)(l & 0xff);
}

static inline int venc_decode_len(const uint8_t in[2])
{
    return ((int)in[0] << 8) | (int)in[1];
}

static inline void venc_encode_hdr(uint8_t h[5], int l)
{
    h[0] = 23;
    h[1] = 3;
    h[2] = 3;
    h[3] = (uint8_t)((l >> 8) & 0xff);
    h[4] = (uint8_t)(l & 0xff);
}

static inline int venc_decode_hdr(const uint8_t h[5])
{
    int l = ((int)h[3] << 8) | (int)h[4];
    if (h[0] != 23 || h[1] != 3 || h[2] != 3)
        return -1;
    if (l < 17 || l > (int)VENC_MAX_RECORD)
        return -1;
    return l;
}

static int venc_rand_between(int a, int b)
{
    if (a > b) {
        int t = a;
        a = b;
        b = t;
    }
    return nk_range_rand(a, b);
}

static int venc_mlkem_ek_valid(const uint8_t ek[NK_MLKEM768_EK])
{
    /* FIPS 203 §7.2 encapsulation key modulus check: every 12-bit coeff < 3329. */
    for (size_t i = 0; i < 3u * 384u; i += 3) {
        uint16_t d0 = (uint16_t)ek[i] | ((uint16_t)(ek[i + 1] & 0x0fu) << 8);
        uint16_t d1 = (uint16_t)(ek[i + 1] >> 4) | ((uint16_t)ek[i + 2] << 4);
        if (d0 >= 3329u || d1 >= 3329u)
            return 0;
    }
    return 1;
}

typedef struct {
    nk_aead_ctx *ctx;
    uint8_t nonce[12];
} venc_aead;

static void venc_aead_inc(uint8_t nonce[12])
{
    for (int i = 11; i >= 0; i--) {
        nonce[i]++;
        if (nonce[i] != 0)
            break;
    }
}

static int venc_aead_init(venc_aead *a, const uint8_t *ctx, size_t ctxlen,
                          const uint8_t *key, size_t keylen, int use_aes)
{
    memset(a, 0, sizeof(*a));
    uint8_t dk[32];
    nk_blake3_derive_key(dk, ctx, ctxlen, key, keylen);
    a->ctx = nk_aead_ctx_new(use_aes ? NK_AEAD_AES256GCM : NK_AEAD_CHACHA20POLY1305, dk);
    nk_memzero(dk, sizeof(dk));
    return a->ctx ? 0 : -1;
}

static void venc_aead_free(venc_aead *a)
{
    if (!a)
        return;
    nk_aead_ctx_free(a->ctx);
    a->ctx = NULL;
    nk_memzero(a->nonce, sizeof(a->nonce));
}

static int venc_aead_seal(venc_aead *a, const uint8_t *explicit_nonce,
                          const uint8_t *aad, size_t aadlen,
                          const uint8_t *in, size_t inlen, uint8_t *out)
{
    const uint8_t *n = explicit_nonce;
    if (!n) {
        venc_aead_inc(a->nonce);
        n = a->nonce;
    }
    size_t outlen = 0;
    return nk_aead_ctx_seal(a->ctx, n, aad, aadlen, in, inlen, out, &outlen);
}

static int venc_aead_open(venc_aead *a, const uint8_t *explicit_nonce,
                          const uint8_t *aad, size_t aadlen,
                          const uint8_t *in, size_t inlen, uint8_t *out)
{
    const uint8_t *n = explicit_nonce;
    if (!n) {
        venc_aead_inc(a->nonce);
        n = a->nonce;
    }
    size_t outlen = 0;
    return nk_aead_ctx_open(a->ctx, n, aad, aadlen, in, inlen, out, &outlen);
}

static nk_aes256_ctr *venc_new_ctr(const uint8_t *key, size_t keylen, const uint8_t iv[16])
{
    static const uint8_t label[5] = { 'V', 'L', 'E', 'S', 'S' };
    uint8_t dk[32];
    nk_blake3_derive_key(dk, label, sizeof(label), key, keylen);
    nk_aes256_ctr *c = nk_aes256_ctr_new(dk, iv);
    nk_memzero(dk, sizeof(dk));
    return c;
}

static int venc_io_read_full(const nk_venc_io *io, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = io->read(io->ctx, buf + got, len - got);
        if (n <= 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Config parser (Xray-core infra/conf/vless.go parity)                */
/* ------------------------------------------------------------------ */

typedef struct {
    int prob;
    int min_v;
    int max_v;
} venc_pad_spec;

typedef struct {
    int xor_mode; /* 0=native, 1=xorpub, 2=random */
    int is_server;
    int client_0rtt;
    int64_t seconds_from;
    int64_t seconds_to;

    venc_pad_spec pad_lens[VENC_MAX_PADS];
    size_t npad_lens;
    venc_pad_spec pad_gaps[VENC_MAX_PADS];
    size_t npad_gaps;

    uint8_t *keys[VENC_MAX_RELAYS];
    size_t key_lens[VENC_MAX_RELAYS];
    size_t nkeys;
} venc_parsed;

static void venc_parsed_free(venc_parsed *p)
{
    for (size_t i = 0; i < p->nkeys; i++) {
        if (p->keys[i]) {
            nk_memzero(p->keys[i], p->key_lens[i]);
            free(p->keys[i]);
        }
    }
    memset(p, 0, sizeof(*p));
}

static int parse_int_exact(const char *s, size_t len, int *out)
{
    if (!len || len > 10)
        return -1;
    char buf[16];
    memcpy(buf, s, len);
    buf[len] = '\0';
    char *end = NULL;
    long v = strtol(buf, &end, 10);
    if (end != buf + len || v < 0 || v > INT_MAX)
        return -1;
    *out = (int)v;
    return 0;
}

static int parse_pad_triplet(const char *s, size_t len, venc_pad_spec *out)
{
    const char *d1 = (const char *)memchr(s, '-', len);
    if (!d1)
        return -1;
    size_t rem1 = len - (size_t)(d1 - s) - 1;
    const char *d2 = (const char *)memchr(d1 + 1, '-', rem1);
    if (!d2)
        return -1;
    size_t l0 = (size_t)(d1 - s);
    size_t l1 = (size_t)(d2 - (d1 + 1));
    size_t l2 = len - (size_t)((d2 + 1) - s);
    if (parse_int_exact(s, l0, &out->prob) != 0 ||
        parse_int_exact(d1 + 1, l1, &out->min_v) != 0 ||
        parse_int_exact(d2 + 1, l2, &out->max_v) != 0)
        return -1;
    return 0;
}

static int venc_parse_spec(const char *spec, int is_server, venc_parsed *out,
                           char *err, size_t errlen)
{
    memset(out, 0, sizeof(*out));
    out->is_server = is_server;
    if (!spec || !*spec) {
        if (err && errlen)
            snprintf(err, errlen, "vless encryption: empty spec");
        return -1;
    }

    /* Split dot-separated segments */
    const char *seg[VENC_MAX_PADS * 2 + VENC_MAX_RELAYS + 8];
    size_t slen[VENC_MAX_PADS * 2 + VENC_MAX_RELAYS + 8];
    size_t nseg = 0;
    const char *p = spec;
    for (;;) {
        if (nseg >= sizeof(seg) / sizeof(seg[0])) {
            if (err && errlen)
                snprintf(err, errlen, "vless encryption: too many segments");
            return -1;
        }
        const char *dot = strchr(p, '.');
        seg[nseg] = p;
        slen[nseg] = dot ? (size_t)(dot - p) : strlen(p);
        nseg++;
        if (!dot)
            break;
        p = dot + 1;
    }

    if (nseg < 4 || slen[0] != 18 || memcmp(seg[0], "mlkem768x25519plus", 18) != 0) {
        if (err && errlen)
            snprintf(err, errlen, "vless encryption: unsupported scheme");
        return -1;
    }

    if (slen[1] == 6 && memcmp(seg[1], "native", 6) == 0) {
        out->xor_mode = 0;
    } else if (slen[1] == 6 && memcmp(seg[1], "xorpub", 6) == 0) {
        out->xor_mode = 1;
    } else if (slen[1] == 6 && memcmp(seg[1], "random", 6) == 0) {
        out->xor_mode = 2;
    } else {
        if (err && errlen)
            snprintf(err, errlen, "vless encryption: unsupported mode");
        return -1;
    }

    if (!is_server) {
        if (slen[2] == 4 && memcmp(seg[2], "1rtt", 4) == 0) {
            out->client_0rtt = 0;
        } else if (slen[2] == 4 && memcmp(seg[2], "0rtt", 4) == 0) {
            out->client_0rtt = 1;
        } else {
            if (err && errlen)
                snprintf(err, errlen, "vless encryption: invalid rtt mode");
            return -1;
        }
    } else {
        size_t tlen = slen[2];
        if (tlen > 0 && seg[2][tlen - 1] == 's')
            tlen--;
        const char *dash = (const char *)memchr(seg[2], '-', tlen);
        int sf = 0, st = 0;
        if (dash) {
            if (parse_int_exact(seg[2], (size_t)(dash - seg[2]), &sf) != 0 ||
                parse_int_exact(dash + 1, tlen - (size_t)(dash - seg[2]) - 1, &st) != 0) {
                if (err && errlen)
                    snprintf(err, errlen, "vless decryption: invalid seconds range");
                return -1;
            }
            out->seconds_from = sf;
            out->seconds_to = st;
        } else {
            if (parse_int_exact(seg[2], tlen, &sf) != 0) {
                if (err && errlen)
                    snprintf(err, errlen, "vless decryption: invalid seconds");
                return -1;
            }
            out->seconds_from = sf;
            out->seconds_to = 0;
        }
    }

    size_t idx = 3;
    int max_pad_len = 0;
    size_t pad_i = 0;
    while (idx < nseg && slen[idx] < 20) {
        venc_pad_spec ps;
        if (parse_pad_triplet(seg[idx], slen[idx], &ps) != 0) {
            if (err && errlen)
                snprintf(err, errlen, "vless encryption: invalid padding parameter");
            goto fail;
        }
        if (pad_i == 0 && (ps.prob < 100 || ps.min_v < 35 || ps.max_v < 35)) {
            if (err && errlen)
                snprintf(err, errlen, "vless encryption: first padding must be >= 35");
            goto fail;
        }
        if ((pad_i & 1u) == 0) {
            if (out->npad_lens >= VENC_MAX_PADS) {
                if (err && errlen)
                    snprintf(err, errlen, "vless encryption: too many padding lengths");
                goto fail;
            }
            out->pad_lens[out->npad_lens++] = ps;
            int hi = ps.min_v > ps.max_v ? ps.min_v : ps.max_v;
            if (hi > 65553 - max_pad_len) {
                if (err && errlen)
                    snprintf(err, errlen, "vless encryption: total padding > 65553");
                goto fail;
            }
            max_pad_len += hi;
        } else {
            if (out->npad_gaps >= VENC_MAX_PADS) {
                if (err && errlen)
                    snprintf(err, errlen, "vless encryption: too many padding gaps");
                goto fail;
            }
            out->pad_gaps[out->npad_gaps++] = ps;
        }
        pad_i++;
        idx++;
    }

    if (idx >= nseg) {
        if (err && errlen)
            snprintf(err, errlen, "vless encryption: missing key segment");
        goto fail;
    }

    size_t alt_len = is_server ? 64u : (size_t)NK_MLKEM768_EK;
    while (idx < nseg) {
        if (out->nkeys >= VENC_MAX_RELAYS) {
            if (err && errlen)
                snprintf(err, errlen, "vless encryption: too many relay keys");
            goto fail;
        }
        uint8_t *kbuf = (uint8_t *)malloc(alt_len + 8);
        if (!kbuf) {
            if (err && errlen)
                snprintf(err, errlen, "out of memory");
            goto fail;
        }
        size_t klen = 0;
        if (nk_base64_url_decode(seg[idx], slen[idx], kbuf, alt_len + 8, &klen) != 0 ||
            (klen != 32u && klen != alt_len)) {
            free(kbuf);
            if (err && errlen)
                snprintf(err, errlen, "vless encryption: invalid key segment");
            goto fail;
        }
        if (!is_server && klen == NK_MLKEM768_EK && !venc_mlkem_ek_valid(kbuf)) {
            free(kbuf);
            if (err && errlen)
                snprintf(err, errlen, "vless encryption: invalid ML-KEM-768 key");
            goto fail;
        }
        out->keys[out->nkeys] = kbuf;
        out->key_lens[out->nkeys] = klen;
        out->nkeys++;
        idx++;
    }
    return 0;

fail:
    venc_parsed_free(out);
    return -1;
}

int nk_venc_validate_client(const char *spec)
{
    venc_parsed p;
    if (venc_parse_spec(spec, 0, &p, NULL, 0) != 0)
        return -1;
    venc_parsed_free(&p);
    return 0;
}

int nk_venc_validate_server(const char *spec)
{
    venc_parsed p;
    if (venc_parse_spec(spec, 1, &p, NULL, 0) != 0)
        return -1;
    venc_parsed_free(&p);
    return 0;
}

static size_t venc_create_padding(const venc_pad_spec *lens_spec, size_t nlens,
                                  const venc_pad_spec *gaps_spec, size_t ngaps,
                                  size_t out_lens[VENC_MAX_PADS], size_t *out_nlens,
                                  int out_gaps_ms[VENC_MAX_PADS], size_t *out_ngaps)
{
    static const venc_pad_spec def_lens[2] = { { 100, 111, 1111 }, { 50, 0, 3333 } };
    static const venc_pad_spec def_gaps[1] = { { 75, 0, 111 } };
    if (nlens == 0) {
        lens_spec = def_lens;
        nlens = 2;
        gaps_spec = def_gaps;
        ngaps = 1;
    }
    size_t total = 0;
    for (size_t i = 0; i < nlens; i++) {
        size_t l = 0;
        if (lens_spec[i].prob >= venc_rand_between(0, 100))
            l = (size_t)venc_rand_between(lens_spec[i].min_v, lens_spec[i].max_v);
        out_lens[i] = l;
        total += l;
    }
    *out_nlens = nlens;
    for (size_t i = 0; i < ngaps; i++) {
        int g = 0;
        if (gaps_spec[i].prob >= venc_rand_between(0, 100))
            g = venc_rand_between(gaps_spec[i].min_v, gaps_spec[i].max_v);
        out_gaps_ms[i] = g;
    }
    *out_ngaps = ngaps;
    return total;
}

/* ------------------------------------------------------------------ */
/* Encrypted connection (CommonConn + optional XorConn)                */
/* ------------------------------------------------------------------ */

struct nk_venc_client {
    uint8_t *pub_keys[VENC_MAX_RELAYS];
    size_t pub_lens[VENC_MAX_RELAYS];
    uint8_t hash32[VENC_MAX_RELAYS][32];
    size_t nkeys;
    size_t relays_len;
    int xor_mode;
    int enable_0rtt;
    venc_pad_spec pad_lens[VENC_MAX_PADS];
    size_t npad_lens;
    venc_pad_spec pad_gaps[VENC_MAX_PADS];
    size_t npad_gaps;

    pthread_rwlock_t rwlock;
    int64_t expire_s;
    int has_ticket;
    uint8_t pfs_key[64];
    uint8_t ticket[16];
};

struct nk_venc_conn {
    nk_venc_io io;
    int use_aes;
    int xor_mode;
    uint8_t united_key[96]; /* pfsKey[64] || nfsKey[32] */

    /* Write side (protected by wlock) */
    pthread_mutex_t wlock;
    venc_aead tx_aead;
    uint8_t *pre_write;
    size_t pre_write_len;
    nk_aes256_ctr *tx_ctr;
    size_t out_skip;
    uint8_t out_hdr[5];
    size_t out_hdr_len;
    uint8_t *wbuf;
    size_t wcap;

    /* Read side (owned by reader thread) */
    nk_venc_client *client_0rtt; /* non-NULL until first valid 0-RTT record header */
    venc_aead rx_aead;
    int rx_aead_ready;
    size_t peer_padding_len;
    nk_aes256_ctr *rx_ctr;
    size_t in_skip;
    uint8_t in_hdr[5];
    size_t in_hdr_len;
    uint8_t *rbuf;
    size_t rcap;
    uint8_t *plain_buf;
    size_t plain_pos;
    size_t plain_len;
    size_t plain_cap;
};

static int venc_xor_write(nk_venc_conn *c, uint8_t *buf, size_t len)
{
    if (c->tx_ctr) {
        uint8_t *p = buf;
        size_t rem = len;
        while (rem > 0) {
            if (rem <= c->out_skip) {
                c->out_skip -= rem;
                break;
            }
            p += c->out_skip;
            rem -= c->out_skip;
            c->out_skip = 0;
            size_t need = 5u - c->out_hdr_len;
            if (rem < need) {
                memcpy(c->out_hdr + c->out_hdr_len, p, rem);
                c->out_hdr_len += rem;
                if (nk_aes256_ctr_xor(c->tx_ctr, p, p, rem) != 0)
                    return -1;
                break;
            }
            uint8_t full[5];
            if (c->out_hdr_len)
                memcpy(full, c->out_hdr, c->out_hdr_len);
            memcpy(full + c->out_hdr_len, p, need);
            int l = venc_decode_hdr(full);
            c->out_skip = l > 0 ? (size_t)l : 0;
            c->out_hdr_len = 0;
            if (nk_aes256_ctr_xor(c->tx_ctr, p, p, need) != 0)
                return -1;
            p += need;
            rem -= need;
        }
    }
    return c->io.write_all(c->io.ctx, buf, len);
}

static ssize_t venc_xor_read_once(nk_venc_conn *c, uint8_t *buf, size_t len)
{
    ssize_t n = c->io.read(c->io.ctx, buf, len);
    if (n <= 0)
        return n;
    if (c->rx_ctr) {
        uint8_t *p = buf;
        size_t rem = (size_t)n;
        while (rem > 0) {
            if (rem <= c->in_skip) {
                c->in_skip -= rem;
                break;
            }
            p += c->in_skip;
            rem -= c->in_skip;
            c->in_skip = 0;
            size_t need = 5u - c->in_hdr_len;
            if (rem < need) {
                if (nk_aes256_ctr_xor(c->rx_ctr, p, p, rem) != 0)
                    return -1;
                memcpy(c->in_hdr + c->in_hdr_len, p, rem);
                c->in_hdr_len += rem;
                break;
            }
            if (nk_aes256_ctr_xor(c->rx_ctr, p, p, need) != 0)
                return -1;
            uint8_t full[5];
            if (c->in_hdr_len)
                memcpy(full, c->in_hdr, c->in_hdr_len);
            memcpy(full + c->in_hdr_len, p, need);
            int l = venc_decode_hdr(full);
            c->in_skip = l > 0 ? (size_t)l : 0;
            c->in_hdr_len = 0;
            p += need;
            rem -= need;
        }
    } else if (c->xor_mode == 2 && c->in_skip > 0) {
        /* 0-RTT client reading initial 16-byte serverRandom before rx_ctr is initialized. */
        size_t take = (size_t)n < c->in_skip ? (size_t)n : c->in_skip;
        c->in_skip -= take;
    }
    return n;
}

static int venc_xor_read_full(nk_venc_conn *c, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = venc_xor_read_once(c, buf + got, len - got);
        if (n <= 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

static nk_venc_conn *venc_conn_alloc(nk_venc_io io, int use_aes, int xor_mode)
{
    nk_venc_conn *c = (nk_venc_conn *)calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    c->io = io;
    c->use_aes = use_aes;
    c->xor_mode = xor_mode;
    pthread_mutex_init(&c->wlock, NULL);
    return c;
}

int nk_venc_conn_pending(const nk_venc_conn *c)
{
    return c && c->plain_pos < c->plain_len;
}

void nk_venc_conn_free(nk_venc_conn *c)
{
    if (!c)
        return;
    venc_aead_free(&c->tx_aead);
    venc_aead_free(&c->rx_aead);
    nk_aes256_ctr_free(c->tx_ctr);
    nk_aes256_ctr_free(c->rx_ctr);
    if (c->pre_write) {
        nk_memzero(c->pre_write, c->pre_write_len);
        free(c->pre_write);
    }
    if (c->wbuf) {
        nk_memzero(c->wbuf, c->wcap);
        free(c->wbuf);
    }
    if (c->rbuf) {
        nk_memzero(c->rbuf, c->rcap);
        free(c->rbuf);
    }
    if (c->plain_buf) {
        nk_memzero(c->plain_buf, c->plain_cap);
        free(c->plain_buf);
    }
    pthread_mutex_destroy(&c->wlock);
    nk_memzero(c->united_key, sizeof(c->united_key));
    free(c);
}

int nk_venc_conn_write(nk_venc_conn *c, const void *buf, size_t len,
                       char *err, size_t errlen)
{
    if (!c) {
        if (err && errlen)
            snprintf(err, errlen, "vless encryption: null connection");
        return -1;
    }
    if (len == 0)
        return 0;

    pthread_mutex_lock(&c->wlock);
    const uint8_t *src = (const uint8_t *)buf;
    size_t off = 0;
    int rc = 0;

    while (off < len) {
        size_t chunk = len - off;
        if (chunk > VENC_WRITE_CHUNK)
            chunk = VENC_WRITE_CHUNK;
        size_t rec_len = 5u + chunk + 16u;
        size_t pre_len = c->pre_write ? c->pre_write_len : 0u;
        size_t need = pre_len + rec_len;
        if (need > c->wcap) {
            uint8_t *nb = (uint8_t *)realloc(c->wbuf, need);
            if (!nb) {
                if (err && errlen)
                    snprintf(err, errlen, "vless encryption: out of memory");
                rc = -1;
                break;
            }
            c->wbuf = nb;
            c->wcap = need;
        }

        if (pre_len > 0)
            memcpy(c->wbuf, c->pre_write, pre_len);
        uint8_t *rec = c->wbuf + pre_len;
        venc_encode_hdr(rec, (int)(chunk + 16u));

        int rekey = (memcmp(c->tx_aead.nonce, VENC_MAX_NONCE, 12) == 0);
        if (venc_aead_seal(&c->tx_aead, NULL, rec, 5, src + off, chunk, rec + 5) != 0) {
            if (err && errlen)
                snprintf(err, errlen, "vless encryption: seal failed");
            rc = -1;
            break;
        }
        if (rekey) {
            venc_aead next;
            if (venc_aead_init(&next, rec, rec_len, c->united_key, sizeof(c->united_key),
                               c->use_aes) != 0) {
                if (err && errlen)
                    snprintf(err, errlen, "vless encryption: rekey failed");
                rc = -1;
                break;
            }
            venc_aead_free(&c->tx_aead);
            c->tx_aead = next;
        }
        if (pre_len > 0) {
            nk_memzero(c->pre_write, c->pre_write_len);
            free(c->pre_write);
            c->pre_write = NULL;
            c->pre_write_len = 0;
        }

        if (venc_xor_write(c, c->wbuf, need) != 0) {
            if (err && errlen)
                snprintf(err, errlen, "vless encryption: write failed");
            rc = -1;
            break;
        }
        off += chunk;
    }

    pthread_mutex_unlock(&c->wlock);
    return rc;
}

ssize_t nk_venc_conn_read(nk_venc_conn *c, void *buf, size_t len)
{
    if (!c || len == 0)
        return 0;

    /* Deferred 0-RTT client serverRandom read */
    if (!c->rx_aead_ready) {
        uint8_t srv_rand[16];
        if (venc_xor_read_full(c, srv_rand, sizeof(srv_rand)) != 0)
            return -1;
        if (venc_aead_init(&c->rx_aead, srv_rand, sizeof(srv_rand),
                           c->united_key, sizeof(c->united_key), c->use_aes) != 0)
            return -1;
        if (c->xor_mode == 2) {
            c->rx_ctr = venc_new_ctr(c->united_key, sizeof(c->united_key), srv_rand);
            if (!c->rx_ctr)
                return -1;
        }
        c->rx_aead_ready = 1;
    }

    /* Deferred 1-RTT client ServerHello padding consumption */
    if (c->peer_padding_len > 0) {
        size_t plen = c->peer_padding_len;
        if (plen < 16 || plen > 65553u)
            return -1;
        if (plen > c->rcap) {
            uint8_t *nb = (uint8_t *)realloc(c->rbuf, plen);
            if (!nb)
                return -1;
            c->rbuf = nb;
            c->rcap = plen;
        }
        if (venc_xor_read_full(c, c->rbuf, plen) != 0)
            return -1;
        if (venc_aead_open(&c->rx_aead, NULL, NULL, 0, c->rbuf, plen, c->rbuf) != 0)
            return -1;
        c->peer_padding_len = 0;
    }

    /* Drain buffered plaintext from a larger record */
    if (c->plain_pos < c->plain_len) {
        size_t avail = c->plain_len - c->plain_pos;
        size_t take = avail < len ? avail : len;
        memcpy(buf, c->plain_buf + c->plain_pos, take);
        c->plain_pos += take;
        if (c->plain_pos == c->plain_len)
            c->plain_pos = c->plain_len = 0;
        return (ssize_t)take;
    }

    /* Read 5-byte TLS-like record header (EOF cleanly returns 0 before any byte read) */
    uint8_t hdr[5];
    ssize_t first = venc_xor_read_once(c, hdr, 1);
    if (first <= 0)
        return first;
    if (venc_xor_read_full(c, hdr + 1, 4) != 0)
        return -1;

    int l = venc_decode_hdr(hdr);
    if (l < 0) {
        if (c->client_0rtt) {
            nk_venc_client *cl = c->client_0rtt;
            pthread_rwlock_wrlock(&cl->rwlock);
            if (cl->has_ticket && memcmp(c->united_key, cl->pfs_key, 64) == 0) {
                cl->has_ticket = 0;
                cl->expire_s = 0;
            }
            pthread_rwlock_unlock(&cl->rwlock);
            c->client_0rtt = NULL;
        }
        return -1;
    }
    c->client_0rtt = NULL;

    size_t ct_len = (size_t)l;
    size_t pt_len = ct_len - 16u;
    if (ct_len + 5u > c->rcap) {
        uint8_t *nb = (uint8_t *)realloc(c->rbuf, ct_len + 5u);
        if (!nb)
            return -1;
        c->rbuf = nb;
        c->rcap = ct_len + 5u;
    }
    memcpy(c->rbuf, hdr, 5);
    if (venc_xor_read_full(c, c->rbuf + 5, ct_len) != 0)
        return -1;

    int rekey = (memcmp(c->rx_aead.nonce, VENC_MAX_NONCE, 12) == 0);
    venc_aead next_rx;
    memset(&next_rx, 0, sizeof(next_rx));
    if (rekey) {
        if (venc_aead_init(&next_rx, c->rbuf, 5u + ct_len, c->united_key, sizeof(c->united_key),
                           c->use_aes) != 0)
            return -1;
    }

    uint8_t *dst;
    int direct = (pt_len <= len);
    if (direct) {
        dst = (uint8_t *)buf;
    } else {
        if (pt_len > c->plain_cap) {
            uint8_t *nb = (uint8_t *)realloc(c->plain_buf, pt_len);
            if (!nb) {
                if (rekey)
                    venc_aead_free(&next_rx);
                return -1;
            }
            c->plain_buf = nb;
            c->plain_cap = pt_len;
        }
        dst = c->plain_buf;
    }

    int orc = venc_aead_open(&c->rx_aead, NULL, hdr, 5, c->rbuf + 5, ct_len, dst);
    if (rekey) {
        venc_aead_free(&c->rx_aead);
        c->rx_aead = next_rx;
    }
    if (orc != 0)
        return -1;

    if (direct)
        return (ssize_t)pt_len;
    memcpy(buf, c->plain_buf, len);
    c->plain_pos = len;
    c->plain_len = pt_len;
    return (ssize_t)len;
}

/* ------------------------------------------------------------------ */
/* Client instance & handshake                                         */
/* ------------------------------------------------------------------ */

nk_venc_client *nk_venc_client_new(const char *spec, char *err, size_t errlen)
{
    venc_parsed p;
    if (venc_parse_spec(spec, 0, &p, err, errlen) != 0)
        return NULL;

    nk_venc_client *cl = (nk_venc_client *)calloc(1, sizeof(*cl));
    if (!cl) {
        venc_parsed_free(&p);
        if (err && errlen)
            snprintf(err, errlen, "out of memory");
        return NULL;
    }
    pthread_rwlock_init(&cl->rwlock, NULL);
    cl->xor_mode = p.xor_mode;
    cl->enable_0rtt = p.client_0rtt;
    cl->npad_lens = p.npad_lens;
    cl->npad_gaps = p.npad_gaps;
    memcpy(cl->pad_lens, p.pad_lens, p.npad_lens * sizeof(venc_pad_spec));
    memcpy(cl->pad_gaps, p.pad_gaps, p.npad_gaps * sizeof(venc_pad_spec));

    cl->nkeys = p.nkeys;
    size_t rlen = 0;
    for (size_t j = 0; j < p.nkeys; j++) {
        cl->pub_keys[j] = p.keys[j];
        cl->pub_lens[j] = p.key_lens[j];
        p.keys[j] = NULL;
        nk_blake3_hash(cl->pub_keys[j], cl->pub_lens[j], cl->hash32[j]);
        rlen += (cl->pub_lens[j] == 32u ? 32u : (size_t)NK_MLKEM768_CT) + 32u;
    }
    cl->relays_len = rlen - 32u;
    venc_parsed_free(&p);
    return cl;
}

void nk_venc_client_free(nk_venc_client *cl)
{
    if (!cl)
        return;
    for (size_t j = 0; j < cl->nkeys; j++) {
        if (cl->pub_keys[j]) {
            nk_memzero(cl->pub_keys[j], cl->pub_lens[j]);
            free(cl->pub_keys[j]);
        }
    }
    pthread_rwlock_destroy(&cl->rwlock);
    nk_memzero(cl->pfs_key, sizeof(cl->pfs_key));
    nk_memzero(cl->ticket, sizeof(cl->ticket));
    free(cl);
}

nk_venc_conn *nk_venc_client_handshake(nk_venc_client *cl, nk_venc_io io,
                                       char *err, size_t errlen)
{
    if (!cl || cl->nkeys == 0) {
        if (err && errlen)
            snprintf(err, errlen, "vless encryption: uninitialized client");
        return NULL;
    }

    int use_aes = nk_prefer_aes();
    nk_venc_conn *c = venc_conn_alloc(io, use_aes, cl->xor_mode);
    if (!c) {
        if (err && errlen)
            snprintf(err, errlen, "out of memory");
        return NULL;
    }

    size_t iv_relays_len = 16u + cl->relays_len;
    size_t pfs_kex_len = 18u + NK_MLKEM768_EK + 32u + 16u;
    size_t pad_lens[VENC_MAX_PADS];
    int pad_gaps[VENC_MAX_PADS];
    size_t npad_lens = 0, npad_gaps = 0;
    size_t pad_total = venc_create_padding(cl->pad_lens, cl->npad_lens,
                                           cl->pad_gaps, cl->npad_gaps,
                                           pad_lens, &npad_lens, pad_gaps, &npad_gaps);
    size_t ch_total = iv_relays_len + pfs_kex_len + pad_total;
    uint8_t *ch = (uint8_t *)calloc(1, ch_total);
    if (!ch) {
        nk_venc_conn_free(c);
        if (err && errlen)
            snprintf(err, errlen, "out of memory");
        return NULL;
    }

    uint8_t *iv = ch;
    nk_rand_bytes(iv, 16);
    uint8_t *rel = ch + 16;
    uint8_t nfs_key[32];
    nk_aes256_ctr *last_ctr = NULL;
    venc_aead nfs_aead;
    memset(&nfs_aead, 0, sizeof(nfs_aead));

    for (size_t j = 0; j < cl->nkeys; j++) {
        size_t index = 32;
        if (cl->pub_lens[j] == 32u) {
            uint8_t epriv[32], epub[32];
            if (nk_x25519_keypair(epub, epriv) != 0 ||
                nk_x25519_shared(nfs_key, epriv, cl->pub_keys[j]) != 0) {
                nk_memzero(epriv, sizeof(epriv));
                goto fail_crypto;
            }
            memcpy(rel, epub, 32);
            nk_memzero(epriv, sizeof(epriv));
        } else {
            index = NK_MLKEM768_CT;
            if (nk_mlkem768_encaps(rel, nfs_key, cl->pub_keys[j]) != 0)
                goto fail_crypto;
        }
        if (cl->xor_mode > 0) {
            nk_aes256_ctr *kctr = venc_new_ctr(cl->pub_keys[j], cl->pub_lens[j], iv);
            if (!kctr || nk_aes256_ctr_xor(kctr, rel, rel, index) != 0) {
                nk_aes256_ctr_free(kctr);
                goto fail_crypto;
            }
            nk_aes256_ctr_free(kctr);
        }
        if (last_ctr) {
            if (nk_aes256_ctr_xor(last_ctr, rel, rel, 32) != 0)
                goto fail_crypto;
            nk_aes256_ctr_free(last_ctr);
            last_ctr = NULL;
        }
        if (j + 1 == cl->nkeys)
            break;
        last_ctr = venc_new_ctr(nfs_key, sizeof(nfs_key), iv);
        if (!last_ctr ||
            nk_aes256_ctr_xor(last_ctr, cl->hash32[j + 1], rel + index, 32) != 0)
            goto fail_crypto;
        rel += index + 32u;
    }
    nk_aes256_ctr_free(last_ctr);
    last_ctr = NULL;

    if (venc_aead_init(&nfs_aead, iv, 16, nfs_key, sizeof(nfs_key), use_aes) != 0)
        goto fail_crypto;

    /* Fast path: 0-RTT when a valid wall-clock ticket is cached */
    if (cl->enable_0rtt) {
        int64_t now = (int64_t)time(NULL);
        pthread_rwlock_rdlock(&cl->rwlock);
        int valid = cl->has_ticket && now < cl->expire_s;
        if (valid) {
            memcpy(c->united_key, cl->pfs_key, 64);
            memcpy(c->united_key + 64, nfs_key, 32);
            uint8_t ticket_copy[16];
            memcpy(ticket_copy, cl->ticket, 16);
            pthread_rwlock_unlock(&cl->rwlock);

            uint8_t l32[2];
            venc_encode_len(l32, 32);
            if (venc_aead_seal(&nfs_aead, NULL, NULL, 0, l32, 2, ch + iv_relays_len) != 0 ||
                venc_aead_seal(&nfs_aead, NULL, NULL, 0, ticket_copy, 16,
                               ch + iv_relays_len + 18u) != 0) {
                nk_memzero(ticket_copy, sizeof(ticket_copy));
                goto fail_crypto;
            }
            nk_memzero(ticket_copy, sizeof(ticket_copy));

            size_t pre_len = iv_relays_len + 18u + 32u;
            c->pre_write = (uint8_t *)malloc(pre_len);
            if (!c->pre_write)
                goto fail_crypto;
            memcpy(c->pre_write, ch, pre_len);
            c->pre_write_len = pre_len;

            if (venc_aead_init(&c->tx_aead, ch + iv_relays_len + 18u, 32,
                               c->united_key, sizeof(c->united_key), use_aes) != 0)
                goto fail_crypto;
            c->client_0rtt = cl;
            c->rx_aead_ready = 0; /* reads serverRandom[16] on first Read() */
            if (cl->xor_mode == 2) {
                c->tx_ctr = venc_new_ctr(c->united_key, sizeof(c->united_key), iv);
                if (!c->tx_ctr)
                    goto fail_crypto;
                c->out_skip = pre_len;
                c->in_skip = 16; /* skip serverRandom before XORing first record header */
            }
            venc_aead_free(&nfs_aead);
            nk_memzero(nfs_key, sizeof(nfs_key));
            nk_memzero(ch, ch_total);
            free(ch);
            return c;
        }
        pthread_rwlock_unlock(&cl->rwlock);
    }

    /* 1-RTT handshake */
    uint8_t *pfs_kex = ch + iv_relays_len;
    uint8_t lbuf[2];
    venc_encode_len(lbuf, (int)(pfs_kex_len - 18u));
    if (venc_aead_seal(&nfs_aead, NULL, NULL, 0, lbuf, 2, pfs_kex) != 0)
        goto fail_crypto;

    uint8_t pfs_ek[NK_MLKEM768_EK], pfs_dk[NK_MLKEM768_DK];
    uint8_t pfs_xpriv[32], pfs_xpub[32];
    if (nk_mlkem768_keypair(pfs_ek, pfs_dk) != 0 ||
        nk_x25519_keypair(pfs_xpub, pfs_xpriv) != 0) {
        nk_memzero(pfs_dk, sizeof(pfs_dk));
        nk_memzero(pfs_xpriv, sizeof(pfs_xpriv));
        goto fail_crypto;
    }

    uint8_t client_pfs_pub[NK_MLKEM768_EK + 32];
    memcpy(client_pfs_pub, pfs_ek, NK_MLKEM768_EK);
    memcpy(client_pfs_pub + NK_MLKEM768_EK, pfs_xpub, 32);

    if (venc_aead_seal(&nfs_aead, NULL, NULL, 0, client_pfs_pub, sizeof(client_pfs_pub),
                       pfs_kex + 18u) != 0) {
        nk_memzero(pfs_dk, sizeof(pfs_dk));
        nk_memzero(pfs_xpriv, sizeof(pfs_xpriv));
        goto fail_crypto;
    }

    uint8_t *pad = ch + iv_relays_len + pfs_kex_len;
    venc_encode_len(lbuf, (int)(pad_total - 18u));
    if (venc_aead_seal(&nfs_aead, NULL, NULL, 0, lbuf, 2, pad) != 0 ||
        venc_aead_seal(&nfs_aead, NULL, NULL, 0, pad + 18u, pad_total - 34u, pad + 18u) != 0) {
        nk_memzero(pfs_dk, sizeof(pfs_dk));
        nk_memzero(pfs_xpriv, sizeof(pfs_xpriv));
        goto fail_crypto;
    }

    /* Fragment ClientHello according to padding lengths & gaps */
    pad_lens[0] += iv_relays_len + pfs_kex_len;
    const uint8_t *wp = ch;
    for (size_t i = 0; i < npad_lens; i++) {
        if (pad_lens[i] > 0) {
            if (io.write_all(io.ctx, wp, pad_lens[i]) != 0) {
                nk_memzero(pfs_dk, sizeof(pfs_dk));
                nk_memzero(pfs_xpriv, sizeof(pfs_xpriv));
                if (err && errlen)
                    snprintf(err, errlen, "vless encryption: client hello write failed");
                goto fail_io;
            }
            wp += pad_lens[i];
        }
        if (i < npad_gaps && pad_gaps[i] > 0)
            usleep((useconds_t)pad_gaps[i] * 1000u);
    }

    /* Read ServerHello: encryptedPfsPublicKey (1088 + 32 + 16) */
    uint8_t srv_pfs_enc[NK_MLKEM768_CT + 32 + 16];
    if (venc_io_read_full(&io, srv_pfs_enc, sizeof(srv_pfs_enc)) != 0) {
        nk_memzero(pfs_dk, sizeof(pfs_dk));
        nk_memzero(pfs_xpriv, sizeof(pfs_xpriv));
        if (err && errlen)
            snprintf(err, errlen, "vless encryption: server hello read failed");
        goto fail_io;
    }
    uint8_t srv_pfs_pub[NK_MLKEM768_CT + 32];
    if (venc_aead_open(&nfs_aead, VENC_MAX_NONCE, NULL, 0,
                       srv_pfs_enc, sizeof(srv_pfs_enc), srv_pfs_pub) != 0) {
        nk_memzero(pfs_dk, sizeof(pfs_dk));
        nk_memzero(pfs_xpriv, sizeof(pfs_xpriv));
        if (err && errlen)
            snprintf(err, errlen, "vless encryption: server hello auth failed");
        goto fail_io;
    }

    uint8_t pfs_key[64];
    if (nk_mlkem768_decaps(pfs_key, srv_pfs_pub, pfs_dk) != 0 ||
        nk_x25519_shared(pfs_key + 32, pfs_xpriv, srv_pfs_pub + NK_MLKEM768_CT) != 0) {
        nk_memzero(pfs_dk, sizeof(pfs_dk));
        nk_memzero(pfs_xpriv, sizeof(pfs_xpriv));
        nk_memzero(pfs_key, sizeof(pfs_key));
        goto fail_crypto;
    }
    nk_memzero(pfs_dk, sizeof(pfs_dk));
    nk_memzero(pfs_xpriv, sizeof(pfs_xpriv));

    memcpy(c->united_key, pfs_key, 64);
    memcpy(c->united_key + 64, nfs_key, 32);

    if (venc_aead_init(&c->tx_aead, client_pfs_pub, sizeof(client_pfs_pub),
                       c->united_key, sizeof(c->united_key), use_aes) != 0 ||
        venc_aead_init(&c->rx_aead, srv_pfs_pub, sizeof(srv_pfs_pub),
                       c->united_key, sizeof(c->united_key), use_aes) != 0) {
        nk_memzero(pfs_key, sizeof(pfs_key));
        goto fail_crypto;
    }
    c->rx_aead_ready = 1;

    /* Read encryptedTicket (32B -> 16B ticket) */
    uint8_t enc_ticket[32], ticket[16];
    if (venc_io_read_full(&io, enc_ticket, sizeof(enc_ticket)) != 0 ||
        venc_aead_open(&c->rx_aead, NULL, NULL, 0, enc_ticket, sizeof(enc_ticket), ticket) != 0) {
        nk_memzero(pfs_key, sizeof(pfs_key));
        if (err && errlen)
            snprintf(err, errlen, "vless encryption: server ticket failed");
        goto fail_io;
    }
    int secs = venc_decode_len(ticket);
    if (cl->enable_0rtt && secs > 0) {
        pthread_rwlock_wrlock(&cl->rwlock);
        cl->expire_s = (int64_t)time(NULL) + (int64_t)secs;
        memcpy(cl->pfs_key, pfs_key, 64);
        memcpy(cl->ticket, ticket, 16);
        cl->has_ticket = 1;
        pthread_rwlock_unlock(&cl->rwlock);
    }
    nk_memzero(pfs_key, sizeof(pfs_key));

    /* Read server padding length (18B -> 2B); actual padding body is read lazily on Read() */
    uint8_t enc_plen[18], plen_dec[2];
    if (venc_io_read_full(&io, enc_plen, sizeof(enc_plen)) != 0 ||
        venc_aead_open(&c->rx_aead, NULL, NULL, 0, enc_plen, sizeof(enc_plen), plen_dec) != 0) {
        nk_memzero(ticket, sizeof(ticket));
        if (err && errlen)
            snprintf(err, errlen, "vless encryption: server padding length failed");
        goto fail_io;
    }
    size_t srv_pad_len = (size_t)venc_decode_len(plen_dec);
    if (srv_pad_len < 16u || srv_pad_len > 65553u) {
        nk_memzero(ticket, sizeof(ticket));
        if (err && errlen)
            snprintf(err, errlen, "vless encryption: invalid server padding length");
        goto fail_io;
    }
    c->peer_padding_len = srv_pad_len;

    if (cl->xor_mode == 2) {
        c->tx_ctr = venc_new_ctr(c->united_key, sizeof(c->united_key), iv);
        c->rx_ctr = venc_new_ctr(c->united_key, sizeof(c->united_key), ticket);
        if (!c->tx_ctr || !c->rx_ctr) {
            nk_memzero(ticket, sizeof(ticket));
            goto fail_crypto;
        }
        c->out_skip = 0;
        c->in_skip = srv_pad_len;
    }

    nk_memzero(ticket, sizeof(ticket));
    venc_aead_free(&nfs_aead);
    nk_memzero(nfs_key, sizeof(nfs_key));
    nk_memzero(ch, ch_total);
    free(ch);
    return c;

fail_crypto:
    if (err && errlen && !err[0])
        snprintf(err, errlen, "vless encryption: handshake crypto failed");
fail_io:
    nk_aes256_ctr_free(last_ctr);
    venc_aead_free(&nfs_aead);
    nk_memzero(nfs_key, sizeof(nfs_key));
    nk_memzero(ch, ch_total);
    free(ch);
    nk_venc_conn_free(c);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Server instance, 0-RTT ticket store & handshake                     */
/* ------------------------------------------------------------------ */

typedef struct venc_srv_session {
    uint8_t ticket[16];
    uint8_t pfs_key[64];
    int64_t expire_s;

    /* Open-addressed replay filter for 32-byte nfsKeys used with this ticket */
    uint8_t (*nfs_keys)[32];
    uint8_t *nfs_used;
    size_t nfs_cap;
    size_t nfs_count;

    struct venc_srv_session *prev;
    struct venc_srv_session *next;
} venc_srv_session;

struct nk_venc_server {
    int key_is_mlkem[VENC_MAX_RELAYS];
    uint8_t *priv_keys[VENC_MAX_RELAYS]; /* 32B X25519 priv OR 2400B ML-KEM dk */
    size_t priv_lens[VENC_MAX_RELAYS];
    uint8_t *pub_keys[VENC_MAX_RELAYS];  /* 32B X25519 pub OR 1184B ML-KEM ek */
    size_t pub_lens[VENC_MAX_RELAYS];
    uint8_t hash32[VENC_MAX_RELAYS][32];
    size_t nkeys;
    size_t relays_len;
    int xor_mode;
    int64_t seconds_from;
    int64_t seconds_to;
    venc_pad_spec pad_lens[VENC_MAX_PADS];
    size_t npad_lens;
    venc_pad_spec pad_gaps[VENC_MAX_PADS];
    size_t npad_gaps;

    pthread_mutex_t lock;
    venc_srv_session *head; /* oldest */
    venc_srv_session *tail; /* newest */
    size_t nsessions;
};

static void srv_session_free(venc_srv_session *s)
{
    if (!s)
        return;
    free(s->nfs_keys);
    free(s->nfs_used);
    nk_memzero(s->pfs_key, sizeof(s->pfs_key));
    nk_memzero(s->ticket, sizeof(s->ticket));
    free(s);
}

static size_t hash_key32(const uint8_t k[32])
{
    uint64_t h = 14695981039346656037ULL;
    for (int i = 0; i < 16; i++) {
        h ^= k[i];
        h *= 1099511628211ULL;
    }
    return (size_t)h;
}

/* Returns 0 if freshly inserted, 1 if replay detected, -1 on OOM. */
static int srv_session_check_replay(venc_srv_session *s, const uint8_t nfs_key[32])
{
    if (s->nfs_count * 2u >= s->nfs_cap) {
        size_t ncap = s->nfs_cap ? s->nfs_cap * 2u : 16u;
        if (ncap > 65536u)
            return 1; /* cap per-ticket 0-RTT fanout */
        uint8_t (*nk)[32] = (uint8_t (*)[32])calloc(ncap, 32);
        uint8_t *nu = (uint8_t *)calloc(ncap, 1);
        if (!nk || !nu) {
            free(nk);
            free(nu);
            return -1;
        }
        size_t mask = ncap - 1u;
        for (size_t i = 0; i < s->nfs_cap; i++) {
            if (!s->nfs_used[i])
                continue;
            size_t slot = hash_key32(s->nfs_keys[i]) & mask;
            while (nu[slot])
                slot = (slot + 1u) & mask;
            memcpy(nk[slot], s->nfs_keys[i], 32);
            nu[slot] = 1;
        }
        free(s->nfs_keys);
        free(s->nfs_used);
        s->nfs_keys = nk;
        s->nfs_used = nu;
        s->nfs_cap = ncap;
    }

    size_t mask = s->nfs_cap - 1u;
    size_t slot = hash_key32(nfs_key) & mask;
    while (s->nfs_used[slot]) {
        if (memcmp(s->nfs_keys[slot], nfs_key, 32) == 0)
            return 1; /* replay */
        slot = (slot + 1u) & mask;
    }
    memcpy(s->nfs_keys[slot], nfs_key, 32);
    s->nfs_used[slot] = 1;
    s->nfs_count++;
    return 0;
}

static void srv_sessions_prune_locked(nk_venc_server *sv, int64_t now)
{
    venc_srv_session *cur = sv->head;
    while (cur) {
        venc_srv_session *next = cur->next;
        if (now >= cur->expire_s || sv->nsessions > VENC_MAX_SESSIONS) {
            if (cur->prev)
                cur->prev->next = cur->next;
            else
                sv->head = cur->next;
            if (cur->next)
                cur->next->prev = cur->prev;
            else
                sv->tail = cur->prev;
            sv->nsessions--;
            srv_session_free(cur);
        }
        cur = next;
    }
}

nk_venc_server *nk_venc_server_new(const char *spec, char *err, size_t errlen)
{
    venc_parsed p;
    if (venc_parse_spec(spec, 1, &p, err, errlen) != 0)
        return NULL;

    nk_venc_server *sv = (nk_venc_server *)calloc(1, sizeof(*sv));
    if (!sv) {
        venc_parsed_free(&p);
        if (err && errlen)
            snprintf(err, errlen, "out of memory");
        return NULL;
    }
    pthread_mutex_init(&sv->lock, NULL);
    sv->xor_mode = p.xor_mode;
    sv->seconds_from = p.seconds_from;
    sv->seconds_to = p.seconds_to;
    sv->npad_lens = p.npad_lens;
    sv->npad_gaps = p.npad_gaps;
    memcpy(sv->pad_lens, p.pad_lens, p.npad_lens * sizeof(venc_pad_spec));
    memcpy(sv->pad_gaps, p.pad_gaps, p.npad_gaps * sizeof(venc_pad_spec));
    sv->nkeys = p.nkeys;

    size_t rlen = 0;
    for (size_t j = 0; j < p.nkeys; j++) {
        if (p.key_lens[j] == 32u) {
            sv->key_is_mlkem[j] = 0;
            sv->priv_keys[j] = (uint8_t *)malloc(32);
            sv->pub_keys[j] = (uint8_t *)malloc(32);
            if (!sv->priv_keys[j] || !sv->pub_keys[j])
                goto oom;
            memcpy(sv->priv_keys[j], p.keys[j], 32);
            sv->priv_lens[j] = 32;
            sv->pub_lens[j] = 32;
            if (nk_x25519_base(sv->pub_keys[j], sv->priv_keys[j]) != 0)
                goto fail_init;
            rlen += 32u + 32u;
        } else {
            sv->key_is_mlkem[j] = 1;
            sv->priv_keys[j] = (uint8_t *)malloc(NK_MLKEM768_DK);
            sv->pub_keys[j] = (uint8_t *)malloc(NK_MLKEM768_EK);
            if (!sv->priv_keys[j] || !sv->pub_keys[j])
                goto oom;
            sv->priv_lens[j] = NK_MLKEM768_DK;
            sv->pub_lens[j] = NK_MLKEM768_EK;
            if (nk_mlkem768_keypair_derand(sv->pub_keys[j], sv->priv_keys[j], p.keys[j]) != 0)
                goto fail_init;
            rlen += (size_t)NK_MLKEM768_CT + 32u;
        }
        nk_blake3_hash(sv->pub_keys[j], sv->pub_lens[j], sv->hash32[j]);
    }
    sv->relays_len = rlen - 32u;
    venc_parsed_free(&p);
    return sv;

oom:
    if (err && errlen)
        snprintf(err, errlen, "out of memory");
fail_init:
    if (err && errlen && !err[0])
        snprintf(err, errlen, "vless decryption: key derivation failed");
    venc_parsed_free(&p);
    nk_venc_server_free(sv);
    return NULL;
}

void nk_venc_server_free(nk_venc_server *sv)
{
    if (!sv)
        return;
    for (size_t j = 0; j < sv->nkeys; j++) {
        if (sv->priv_keys[j]) {
            nk_memzero(sv->priv_keys[j], sv->priv_lens[j]);
            free(sv->priv_keys[j]);
        }
        if (sv->pub_keys[j]) {
            nk_memzero(sv->pub_keys[j], sv->pub_lens[j]);
            free(sv->pub_keys[j]);
        }
    }
    venc_srv_session *cur = sv->head;
    while (cur) {
        venc_srv_session *next = cur->next;
        srv_session_free(cur);
        cur = next;
    }
    pthread_mutex_destroy(&sv->lock);
    free(sv);
}

nk_venc_conn *nk_venc_server_handshake(nk_venc_server *sv, nk_venc_io io,
                                       char *err, size_t errlen)
{
    if (!sv || sv->nkeys == 0) {
        if (err && errlen)
            snprintf(err, errlen, "vless decryption: uninitialized server");
        return NULL;
    }

    size_t iv_relays_len = 16u + sv->relays_len;
    uint8_t *iv_relays = (uint8_t *)malloc(iv_relays_len);
    if (!iv_relays) {
        if (err && errlen)
            snprintf(err, errlen, "out of memory");
        return NULL;
    }
    if (venc_io_read_full(&io, iv_relays, iv_relays_len) != 0) {
        free(iv_relays);
        if (err && errlen)
            snprintf(err, errlen, "vless decryption: client hello read failed");
        return NULL;
    }

    uint8_t iv[16];
    memcpy(iv, iv_relays, 16);
    uint8_t *rel = iv_relays + 16;
    uint8_t nfs_key[32];
    nk_aes256_ctr *last_ctr = NULL;
    venc_aead nfs_aead;
    memset(&nfs_aead, 0, sizeof(nfs_aead));
    nk_venc_conn *c = NULL;

    for (size_t j = 0; j < sv->nkeys; j++) {
        if (last_ctr) {
            if (nk_aes256_ctr_xor(last_ctr, rel, rel, 32) != 0)
                goto fail_auth;
            nk_aes256_ctr_free(last_ctr);
            last_ctr = NULL;
        }
        size_t index = sv->key_is_mlkem[j] ? (size_t)NK_MLKEM768_CT : 32u;
        if (sv->xor_mode > 0) {
            nk_aes256_ctr *kctr = venc_new_ctr(sv->pub_keys[j], sv->pub_lens[j], iv);
            if (!kctr || nk_aes256_ctr_xor(kctr, rel, rel, index) != 0) {
                nk_aes256_ctr_free(kctr);
                goto fail_auth;
            }
            nk_aes256_ctr_free(kctr);
        }
        if (!sv->key_is_mlkem[j]) {
            if (rel[31] > 127u) {
                if (err && errlen)
                    snprintf(err, errlen, "vless decryption: invalid peer X25519 high bit");
                goto fail_auth;
            }
            if (nk_x25519_shared(nfs_key, sv->priv_keys[j], rel) != 0)
                goto fail_auth;
        } else {
            if (nk_mlkem768_decaps(nfs_key, rel, sv->priv_keys[j]) != 0)
                goto fail_auth;
        }
        if (j + 1 == sv->nkeys)
            break;
        rel += index;
        last_ctr = venc_new_ctr(nfs_key, sizeof(nfs_key), iv);
        if (!last_ctr || nk_aes256_ctr_xor(last_ctr, rel, rel, 32) != 0)
            goto fail_auth;
        if (nk_ct_memcmp(rel, sv->hash32[j + 1], 32) != 0) {
            if (err && errlen)
                snprintf(err, errlen, "vless decryption: unexpected relay hash");
            goto fail_auth;
        }
        rel += 32;
    }
    nk_aes256_ctr_free(last_ctr);
    last_ctr = NULL;
    nk_memzero(iv_relays, iv_relays_len);
    free(iv_relays);
    iv_relays = NULL;

    /* Auto-detect AES-256-GCM vs ChaCha20-Poly1305 on encryptedLength */
    uint8_t enc_len[18], dec_len[2];
    if (venc_io_read_full(&io, enc_len, sizeof(enc_len)) != 0) {
        if (err && errlen)
            snprintf(err, errlen, "vless decryption: length read failed");
        goto fail_auth;
    }
    int use_aes = 1;
    if (venc_aead_init(&nfs_aead, iv, 16, nfs_key, sizeof(nfs_key), use_aes) != 0)
        goto fail_auth;
    if (venc_aead_open(&nfs_aead, NULL, NULL, 0, enc_len, sizeof(enc_len), dec_len) != 0) {
        venc_aead_free(&nfs_aead);
        use_aes = 0;
        if (venc_aead_init(&nfs_aead, iv, 16, nfs_key, sizeof(nfs_key), use_aes) != 0 ||
            venc_aead_open(&nfs_aead, NULL, NULL, 0, enc_len, sizeof(enc_len), dec_len) != 0) {
            if (err && errlen)
                snprintf(err, errlen, "vless decryption: client auth failed");
            goto fail_auth;
        }
    }

    int length = venc_decode_len(dec_len);
    c = venc_conn_alloc(io, use_aes, sv->xor_mode);
    if (!c) {
        if (err && errlen)
            snprintf(err, errlen, "out of memory");
        goto fail_auth;
    }

    /* 0-RTT path */
    if (length == 32) {
        if (sv->seconds_from == 0 && sv->seconds_to == 0) {
            if (err && errlen)
                snprintf(err, errlen, "vless decryption: 0-RTT not allowed");
            goto fail_auth;
        }
        uint8_t enc_ticket[32], ticket[16];
        if (venc_io_read_full(&io, enc_ticket, sizeof(enc_ticket)) != 0 ||
            venc_aead_open(&nfs_aead, NULL, NULL, 0, enc_ticket, sizeof(enc_ticket), ticket) != 0) {
            if (err && errlen)
                snprintf(err, errlen, "vless decryption: invalid 0-RTT ticket");
            goto fail_auth;
        }

        int64_t now = (int64_t)time(NULL);
        int found = 0;
        int replay = 0;
        uint8_t pfs_key[64];

        pthread_mutex_lock(&sv->lock);
        srv_sessions_prune_locked(sv, now);
        for (venc_srv_session *s = sv->head; s; s = s->next) {
            if (nk_ct_memcmp(s->ticket, ticket, 16) == 0) {
                found = 1;
                int rrc = srv_session_check_replay(s, nfs_key);
                if (rrc != 0)
                    replay = 1;
                else
                    memcpy(pfs_key, s->pfs_key, 64);
                break;
            }
        }
        pthread_mutex_unlock(&sv->lock);
        nk_memzero(ticket, sizeof(ticket));

        if (!found) {
            /* Write random non-header noise so client invalidates its cached ticket. */
            size_t nlen = (size_t)venc_rand_between(1279, 2279);
            uint8_t *noises = (uint8_t *)malloc(nlen);
            if (noises) {
                do {
                    nk_rand_bytes(noises, nlen);
                } while (venc_decode_hdr(noises) >= 0);
                (void)io.write_all(io.ctx, noises, nlen);
                free(noises);
            }
            if (err && errlen)
                snprintf(err, errlen, "vless decryption: expired 0-RTT ticket");
            goto fail_auth;
        }
        if (replay) {
            if (err && errlen)
                snprintf(err, errlen, "vless decryption: 0-RTT replay detected");
            goto fail_auth;
        }

        memcpy(c->united_key, pfs_key, 64);
        memcpy(c->united_key + 64, nfs_key, 32);
        nk_memzero(pfs_key, sizeof(pfs_key));

        c->pre_write = (uint8_t *)malloc(16);
        if (!c->pre_write)
            goto fail_auth;
        nk_rand_bytes(c->pre_write, 16);
        c->pre_write_len = 16;

        if (venc_aead_init(&c->tx_aead, c->pre_write, 16,
                           c->united_key, sizeof(c->united_key), use_aes) != 0 ||
            venc_aead_init(&c->rx_aead, enc_ticket, 32,
                           c->united_key, sizeof(c->united_key), use_aes) != 0)
            goto fail_auth;
        c->rx_aead_ready = 1;

        if (sv->xor_mode == 2) {
            c->tx_ctr = venc_new_ctr(c->united_key, sizeof(c->united_key), c->pre_write);
            c->rx_ctr = venc_new_ctr(c->united_key, sizeof(c->united_key), iv);
            if (!c->tx_ctr || !c->rx_ctr)
                goto fail_auth;
            c->out_skip = 16;
            c->in_skip = 0;
        }

        venc_aead_free(&nfs_aead);
        nk_memzero(nfs_key, sizeof(nfs_key));
        return c;
    }

    /* 1-RTT path */
    if (length < NK_MLKEM768_EK + 32 + 16 || length > 8192) {
        if (err && errlen)
            snprintf(err, errlen, "vless decryption: invalid PFS key length %d", length);
        goto fail_auth;
    }

    uint8_t *enc_pfs = (uint8_t *)malloc((size_t)length);
    if (!enc_pfs)
        goto fail_auth;
    if (venc_io_read_full(&io, enc_pfs, (size_t)length) != 0 ||
        venc_aead_open(&nfs_aead, NULL, NULL, 0, enc_pfs, (size_t)length, enc_pfs) != 0) {
        free(enc_pfs);
        if (err && errlen)
            snprintf(err, errlen, "vless decryption: PFS key auth failed");
        goto fail_auth;
    }

    if (!venc_mlkem_ek_valid(enc_pfs)) {
        free(enc_pfs);
        if (err && errlen)
            snprintf(err, errlen, "vless decryption: invalid client ML-KEM-768 key");
        goto fail_auth;
    }

    uint8_t pfs_key[64];
    uint8_t srv_pfs_pub[NK_MLKEM768_CT + 32];
    uint8_t srv_xpriv[32];
    if (nk_mlkem768_encaps(srv_pfs_pub, pfs_key, enc_pfs) != 0 ||
        nk_x25519_keypair(srv_pfs_pub + NK_MLKEM768_CT, srv_xpriv) != 0 ||
        nk_x25519_shared(pfs_key + 32, srv_xpriv, enc_pfs + NK_MLKEM768_EK) != 0) {
        nk_memzero(srv_xpriv, sizeof(srv_xpriv));
        nk_memzero(pfs_key, sizeof(pfs_key));
        free(enc_pfs);
        goto fail_auth;
    }
    nk_memzero(srv_xpriv, sizeof(srv_xpriv));

    memcpy(c->united_key, pfs_key, 64);
    memcpy(c->united_key + 64, nfs_key, 32);

    if (venc_aead_init(&c->tx_aead, srv_pfs_pub, sizeof(srv_pfs_pub),
                       c->united_key, sizeof(c->united_key), use_aes) != 0 ||
        venc_aead_init(&c->rx_aead, enc_pfs, NK_MLKEM768_EK + 32u,
                       c->united_key, sizeof(c->united_key), use_aes) != 0) {
        nk_memzero(pfs_key, sizeof(pfs_key));
        free(enc_pfs);
        goto fail_auth;
    }
    c->rx_aead_ready = 1;
    free(enc_pfs);

    uint8_t ticket[16];
    nk_rand_bytes(ticket, sizeof(ticket));
    int64_t secs = 0;
    if (sv->seconds_to == 0) {
        secs = sv->seconds_from * (int64_t)venc_rand_between(50, 100) / 100;
    } else {
        secs = (int64_t)venc_rand_between((int)sv->seconds_from, (int)sv->seconds_to);
    }
    if (secs < 0)
        secs = 0;
    if (secs > 65535)
        secs = 65535;
    venc_encode_len(ticket, (int)secs);

    if (secs > 0) {
        venc_srv_session *s = (venc_srv_session *)calloc(1, sizeof(*s));
        if (s) {
            int64_t now = (int64_t)time(NULL);
            int64_t max_s = sv->seconds_from > sv->seconds_to ? sv->seconds_from : sv->seconds_to;
            memcpy(s->ticket, ticket, 16);
            memcpy(s->pfs_key, pfs_key, 64);
            s->expire_s = now + max_s + 120;

            pthread_mutex_lock(&sv->lock);
            srv_sessions_prune_locked(sv, now);
            s->prev = sv->tail;
            if (sv->tail)
                sv->tail->next = s;
            else
                sv->head = s;
            sv->tail = s;
            sv->nsessions++;
            pthread_mutex_unlock(&sv->lock);
        }
    }
    nk_memzero(pfs_key, sizeof(pfs_key));

    /* Build & send ServerHello */
    size_t pfs_kex_len = NK_MLKEM768_CT + 32u + 16u;
    size_t enc_ticket_len = 32u;
    size_t pad_lens[VENC_MAX_PADS];
    int pad_gaps[VENC_MAX_PADS];
    size_t npad_lens = 0, npad_gaps = 0;
    size_t pad_total = venc_create_padding(sv->pad_lens, sv->npad_lens,
                                           sv->pad_gaps, sv->npad_gaps,
                                           pad_lens, &npad_lens, pad_gaps, &npad_gaps);
    size_t sh_total = pfs_kex_len + enc_ticket_len + pad_total;
    uint8_t *sh = (uint8_t *)calloc(1, sh_total);
    if (!sh) {
        nk_memzero(ticket, sizeof(ticket));
        goto fail_auth;
    }

    uint8_t lbuf[2];
    venc_encode_len(lbuf, (int)(pad_total - 18u));
    uint8_t *spad = sh + pfs_kex_len + enc_ticket_len;
    if (venc_aead_seal(&nfs_aead, VENC_MAX_NONCE, NULL, 0,
                       srv_pfs_pub, sizeof(srv_pfs_pub), sh) != 0 ||
        venc_aead_seal(&c->tx_aead, NULL, NULL, 0, ticket, 16, sh + pfs_kex_len) != 0 ||
        venc_aead_seal(&c->tx_aead, NULL, NULL, 0, lbuf, 2, spad) != 0 ||
        venc_aead_seal(&c->tx_aead, NULL, NULL, 0, spad + 18u, pad_total - 34u,
                       spad + 18u) != 0) {
        free(sh);
        nk_memzero(ticket, sizeof(ticket));
        goto fail_auth;
    }

    pad_lens[0] += pfs_kex_len + enc_ticket_len;
    const uint8_t *wp = sh;
    for (size_t i = 0; i < npad_lens; i++) {
        if (pad_lens[i] > 0) {
            if (io.write_all(io.ctx, wp, pad_lens[i]) != 0) {
                free(sh);
                nk_memzero(ticket, sizeof(ticket));
                if (err && errlen)
                    snprintf(err, errlen, "vless decryption: server hello write failed");
                goto fail_auth;
            }
            wp += pad_lens[i];
        }
        if (i < npad_gaps && pad_gaps[i] > 0)
            usleep((useconds_t)pad_gaps[i] * 1000u);
    }
    free(sh);

    /* Read & authenticate client padding */
    if (venc_io_read_full(&io, enc_len, sizeof(enc_len)) != 0 ||
        venc_aead_open(&nfs_aead, NULL, NULL, 0, enc_len, sizeof(enc_len), dec_len) != 0) {
        nk_memzero(ticket, sizeof(ticket));
        if (err && errlen)
            snprintf(err, errlen, "vless decryption: client padding length failed");
        goto fail_auth;
    }
    size_t cli_pad_len = (size_t)venc_decode_len(dec_len);
    if (cli_pad_len < 16u || cli_pad_len > 65553u) {
        nk_memzero(ticket, sizeof(ticket));
        if (err && errlen)
            snprintf(err, errlen, "vless decryption: invalid client padding length");
        goto fail_auth;
    }
    uint8_t *cli_pad = (uint8_t *)malloc(cli_pad_len);
    if (!cli_pad) {
        nk_memzero(ticket, sizeof(ticket));
        goto fail_auth;
    }
    if (venc_io_read_full(&io, cli_pad, cli_pad_len) != 0 ||
        venc_aead_open(&nfs_aead, NULL, NULL, 0, cli_pad, cli_pad_len, cli_pad) != 0) {
        free(cli_pad);
        nk_memzero(ticket, sizeof(ticket));
        if (err && errlen)
            snprintf(err, errlen, "vless decryption: client padding auth failed");
        goto fail_auth;
    }
    free(cli_pad);

    if (sv->xor_mode == 2) {
        c->tx_ctr = venc_new_ctr(c->united_key, sizeof(c->united_key), ticket);
        c->rx_ctr = venc_new_ctr(c->united_key, sizeof(c->united_key), iv);
        if (!c->tx_ctr || !c->rx_ctr) {
            nk_memzero(ticket, sizeof(ticket));
            goto fail_auth;
        }
        c->out_skip = 0;
        c->in_skip = 0;
    }

    nk_memzero(ticket, sizeof(ticket));
    venc_aead_free(&nfs_aead);
    nk_memzero(nfs_key, sizeof(nfs_key));
    return c;

fail_auth:
    if (err && errlen && !err[0])
        snprintf(err, errlen, "vless decryption: handshake failed");
    nk_aes256_ctr_free(last_ctr);
    venc_aead_free(&nfs_aead);
    if (iv_relays) {
        nk_memzero(iv_relays, iv_relays_len);
        free(iv_relays);
    }
    nk_memzero(nfs_key, sizeof(nfs_key));
    nk_venc_conn_free(c);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Keypair generator (matches `xray vlessenc`)                         */
/* ------------------------------------------------------------------ */

int nk_venc_keygen(char *x25519_dec, size_t x25519_dec_cap,
                   char *x25519_enc, size_t x25519_enc_cap,
                   char *mlkem_dec, size_t mlkem_dec_cap,
                   char *mlkem_enc, size_t mlkem_enc_cap)
{
    uint8_t xpriv[32], xpub[32];
    uint8_t seed[64], ek[NK_MLKEM768_EK], dk[NK_MLKEM768_DK];
    int rc = -1;

    if (nk_x25519_keypair(xpub, xpriv) != 0)
        goto out;
    if (nk_rand_bytes(seed, sizeof(seed)) != 0 ||
        nk_mlkem768_keypair_derand(ek, dk, seed) != 0)
        goto out;

    nk_arena *a = nk_arena_new(4096);
    if (!a)
        goto out;
    char *xpriv_b64 = nk_base64_url_encode(a, xpriv, 32);
    char *xpub_b64 = nk_base64_url_encode(a, xpub, 32);
    char *seed_b64 = nk_base64_url_encode(a, seed, 64);
    char *ek_b64 = nk_base64_url_encode(a, ek, NK_MLKEM768_EK);
    if (xpriv_b64 && xpub_b64 && seed_b64 && ek_b64) {
        int n1 = snprintf(x25519_dec, x25519_dec_cap,
                          "mlkem768x25519plus.native.600s.%s", xpriv_b64);
        int n2 = snprintf(x25519_enc, x25519_enc_cap,
                          "mlkem768x25519plus.native.0rtt.%s", xpub_b64);
        int n3 = snprintf(mlkem_dec, mlkem_dec_cap,
                          "mlkem768x25519plus.native.600s.%s", seed_b64);
        int n4 = snprintf(mlkem_enc, mlkem_enc_cap,
                          "mlkem768x25519plus.native.0rtt.%s", ek_b64);
        if (n1 > 0 && (size_t)n1 < x25519_dec_cap &&
            n2 > 0 && (size_t)n2 < x25519_enc_cap &&
            n3 > 0 && (size_t)n3 < mlkem_dec_cap &&
            n4 > 0 && (size_t)n4 < mlkem_enc_cap)
            rc = 0;
    }
    nk_arena_free(a);

out:
    nk_memzero(xpriv, sizeof(xpriv));
    nk_memzero(seed, sizeof(seed));
    nk_memzero(dk, sizeof(dk));
    return rc;
}
