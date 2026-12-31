/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* RFC 9180 HPKE Base Mode (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
 * AES-128-GCM / AES-256-GCM / ChaCha20Poly1305) + RFC 9849 ECHConfigList /
 * ECHServerKeys parsing, key generation, and RFC 9460 DNS HTTPS (TYPE 65)
 * fetching with a TTL + retry_configs cache. */

static inline uint16_t ech_rd16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline uint32_t ech_rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void ech_wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

/* ------------------------------------------------------------------ */
/* RFC 9180 HPKE Base Mode                                             */
/* ------------------------------------------------------------------ */

static int hpke_aead_params(uint16_t aead_id, int *alg, size_t *key_len)
{
    switch (aead_id) {
    case NK_HPKE_AEAD_AES128:
        *alg = NK_AEAD_AES128GCM;
        *key_len = 16;
        return 0;
    case NK_HPKE_AEAD_AES256:
        *alg = NK_AEAD_AES256GCM;
        *key_len = 32;
        return 0;
    case NK_HPKE_AEAD_CHACHA20:
        *alg = NK_AEAD_CHACHA20POLY1305;
        *key_len = 32;
        return 0;
    default:
        return -1;
    }
}

static int hpke_labeled_extract(const uint8_t *salt, size_t salt_len,
                                const uint8_t *suite_id, size_t suite_len,
                                const char *label, const uint8_t *ikm, size_t ikm_len,
                                uint8_t out[32])
{
    size_t llen = strlen(label);
    size_t total = 7u + suite_len + llen + ikm_len;
    uint8_t stack[512];
    uint8_t *buf = total <= sizeof(stack) ? stack : (uint8_t *)malloc(total);
    if (!buf)
        return -1;
    size_t o = 0;
    memcpy(buf + o, "HPKE-v1", 7);
    o += 7;
    memcpy(buf + o, suite_id, suite_len);
    o += suite_len;
    memcpy(buf + o, label, llen);
    o += llen;
    if (ikm_len) {
        memcpy(buf + o, ikm, ikm_len);
        o += ikm_len;
    }
    int rc = nk_hkdf_extract_sha256(salt, salt_len, buf, o, out);
    nk_memzero(buf, total);
    if (buf != stack)
        free(buf);
    return rc;
}

static int hpke_labeled_expand(const uint8_t prk[32],
                               const uint8_t *suite_id, size_t suite_len,
                               const char *label, const uint8_t *info, size_t info_len,
                               uint8_t *out, size_t out_len)
{
    size_t llen = strlen(label);
    size_t total = 2u + 7u + suite_len + llen + info_len;
    if (out_len > 0xffffu || total > 256u)
        return -1;
    uint8_t buf[256];
    size_t o = 0;
    buf[o++] = (uint8_t)(out_len >> 8);
    buf[o++] = (uint8_t)out_len;
    memcpy(buf + o, "HPKE-v1", 7);
    o += 7;
    memcpy(buf + o, suite_id, suite_len);
    o += suite_len;
    memcpy(buf + o, label, llen);
    o += llen;
    if (info_len) {
        memcpy(buf + o, info, info_len);
        o += info_len;
    }
    int rc = nk_hkdf_expand_sha256(prk, buf, o, out, out_len);
    nk_memzero(buf, o);
    return rc;
}

static int hpke_dhkem_extract_and_expand(const uint8_t dh[32], const uint8_t enc[32],
                                         const uint8_t pk_r[32], uint8_t shared[32])
{
    static const uint8_t kem_suite[5] = { 'K', 'E', 'M', 0x00, 0x20 };
    uint8_t kem_ctx[64];
    uint8_t prk[32];
    memcpy(kem_ctx, enc, 32);
    memcpy(kem_ctx + 32, pk_r, 32);
    int rc = hpke_labeled_extract(NULL, 0, kem_suite, sizeof(kem_suite),
                                  "eae_prk", dh, 32, prk);
    if (rc == 0)
        rc = hpke_labeled_expand(prk, kem_suite, sizeof(kem_suite),
                                 "shared_secret", kem_ctx, sizeof(kem_ctx), shared, 32);
    nk_memzero(prk, sizeof(prk));
    nk_memzero(kem_ctx, sizeof(kem_ctx));
    return rc;
}

static int hpke_key_schedule_base(nk_hpke_ctx *ctx, uint16_t aead_id,
                                  const uint8_t shared[32],
                                  const uint8_t *info, size_t info_len)
{
    memset(ctx, 0, sizeof(*ctx));
    if (hpke_aead_params(aead_id, &ctx->aead_alg, &ctx->key_len) != 0)
        return -1;
    ctx->aead_id = aead_id;

    uint8_t suite[10] = {
        'H', 'P', 'K', 'E',
        0x00, 0x20, /* DHKEM(X25519, HKDF-SHA256) */
        0x00, 0x01, /* HKDF-SHA256 */
        (uint8_t)(aead_id >> 8), (uint8_t)aead_id
    };
    uint8_t ks_ctx[1 + 32 + 32];
    uint8_t secret[32];
    ks_ctx[0] = 0x00; /* mode_base */

    int rc = hpke_labeled_extract(NULL, 0, suite, sizeof(suite),
                                  "psk_id_hash", NULL, 0, ks_ctx + 1);
    if (rc == 0)
        rc = hpke_labeled_extract(NULL, 0, suite, sizeof(suite),
                                  "info_hash", info, info_len, ks_ctx + 33);
    if (rc == 0)
        rc = hpke_labeled_extract(shared, 32, suite, sizeof(suite),
                                  "secret", NULL, 0, secret);
    if (rc == 0)
        rc = hpke_labeled_expand(secret, suite, sizeof(suite),
                                 "key", ks_ctx, sizeof(ks_ctx), ctx->key, ctx->key_len);
    if (rc == 0)
        rc = hpke_labeled_expand(secret, suite, sizeof(suite),
                                 "base_nonce", ks_ctx, sizeof(ks_ctx), ctx->base_nonce, 12);
    nk_memzero(secret, sizeof(secret));
    nk_memzero(ks_ctx, sizeof(ks_ctx));
    if (rc != 0)
        nk_memzero(ctx, sizeof(*ctx));
    return rc;
}

int nk_hpke_setup_base_s_derand(nk_hpke_ctx *ctx, uint16_t aead_id, const uint8_t pk_r[32],
                                const uint8_t *info, size_t info_len, const uint8_t sk_e[32],
                                uint8_t enc[32])
{
    uint8_t dh[32], shared[32];
    if (nk_x25519_base(enc, sk_e) != 0 || nk_x25519_shared(dh, sk_e, pk_r) != 0) {
        nk_memzero(dh, sizeof(dh));
        return -1;
    }
    int rc = hpke_dhkem_extract_and_expand(dh, enc, pk_r, shared);
    nk_memzero(dh, sizeof(dh));
    if (rc == 0)
        rc = hpke_key_schedule_base(ctx, aead_id, shared, info, info_len);
    nk_memzero(shared, sizeof(shared));
    return rc;
}

int nk_hpke_setup_base_s(nk_hpke_ctx *ctx, uint16_t aead_id, const uint8_t pk_r[32],
                         const uint8_t *info, size_t info_len, uint8_t enc[32])
{
    uint8_t sk_e[32];
    if (nk_rand_bytes(sk_e, sizeof(sk_e)) != 0)
        return -1;
    int rc = nk_hpke_setup_base_s_derand(ctx, aead_id, pk_r, info, info_len, sk_e, enc);
    nk_memzero(sk_e, sizeof(sk_e));
    return rc;
}

int nk_hpke_setup_base_r(nk_hpke_ctx *ctx, uint16_t aead_id, const uint8_t enc[32],
                         const uint8_t sk_r[32], const uint8_t pk_r[32],
                         const uint8_t *info, size_t info_len)
{
    uint8_t dh[32], shared[32];
    if (nk_x25519_shared(dh, sk_r, enc) != 0) {
        nk_memzero(dh, sizeof(dh));
        return -1;
    }
    int rc = hpke_dhkem_extract_and_expand(dh, enc, pk_r, shared);
    nk_memzero(dh, sizeof(dh));
    if (rc == 0)
        rc = hpke_key_schedule_base(ctx, aead_id, shared, info, info_len);
    nk_memzero(shared, sizeof(shared));
    return rc;
}

static void hpke_nonce(const nk_hpke_ctx *ctx, uint8_t nonce[12])
{
    memcpy(nonce, ctx->base_nonce, 12);
    for (int i = 0; i < 8; i++)
        nonce[11 - i] ^= (uint8_t)(ctx->seq >> (8 * i));
}

int nk_hpke_seal(nk_hpke_ctx *ctx, const uint8_t *aad, size_t aad_len,
                 const uint8_t *pt, size_t pt_len, uint8_t *ct, size_t *ct_len)
{
    if (!ctx || ctx->seq == UINT64_MAX)
        return -1;
    uint8_t nonce[12];
    hpke_nonce(ctx, nonce);
    int rc = nk_aead_seal(ctx->aead_alg, ctx->key, nonce, aad, aad_len, pt, pt_len, ct, ct_len);
    nk_memzero(nonce, sizeof(nonce));
    if (rc == 0)
        ctx->seq++;
    return rc;
}

int nk_hpke_open(nk_hpke_ctx *ctx, const uint8_t *aad, size_t aad_len,
                 const uint8_t *ct, size_t ct_len, uint8_t *pt, size_t *pt_len)
{
    if (!ctx || ctx->seq == UINT64_MAX)
        return -1;
    uint8_t nonce[12];
    hpke_nonce(ctx, nonce);
    int rc = nk_aead_open(ctx->aead_alg, ctx->key, nonce, aad, aad_len, ct, ct_len, pt, pt_len);
    nk_memzero(nonce, sizeof(nonce));
    if (rc == 0)
        ctx->seq++;
    return rc;
}

/* ------------------------------------------------------------------ */
/* Base64 / PEM decoding for ECHConfigList and ECHServerKeys           */
/* ------------------------------------------------------------------ */

static int b64_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+' || c == '-')
        return 62;
    if (c == '/' || c == '_')
        return 63;
    return -1;
}

static int decode_b64_or_pem(const char *text, size_t text_len, const char *pem_label,
                             uint8_t *out, size_t cap, size_t *out_len)
{
    if (!text || !text_len || !out || !out_len)
        return -1;
    const char *p = text;
    const char *end = text + text_len;

    /* Strip PEM armor if present */
    if (pem_label) {
        char hdr[64], ftr[64];
        snprintf(hdr, sizeof(hdr), "-----BEGIN %s-----", pem_label);
        snprintf(ftr, sizeof(ftr), "-----END %s-----", pem_label);
        size_t hlen = strlen(hdr);
        const char *b = NULL;
        for (const char *s = p; s + hlen <= end; s++) {
            if (!memcmp(s, hdr, hlen)) {
                b = s + hlen;
                break;
            }
        }
        if (b) {
            size_t flen = strlen(ftr);
            const char *e = NULL;
            for (const char *s = b; s + flen <= end; s++) {
                if (!memcmp(s, ftr, flen)) {
                    e = s;
                    break;
                }
            }
            if (!e)
                return -1;
            p = b;
            end = e;
        }
    }

    uint32_t acc = 0;
    int bits = 0;
    size_t n = 0;
    int saw_pad = 0;
    for (; p < end; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            continue;
        if (c == '=') {
            saw_pad = 1;
            continue;
        }
        if (saw_pad)
            return -1;
        int v = b64_val(c);
        if (v < 0)
            return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n >= cap)
                return -1;
            out[n++] = (uint8_t)((acc >> bits) & 0xffu);
        }
    }
    if (bits >= 6)
        return -1;
    if (n == 0)
        return -1;
    *out_len = n;
    return 0;
}

static int valid_public_name(const uint8_t *s, size_t len)
{
    if (!len || len > 255)
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '.'))
            return 0;
    }
    if (s[0] == '.' || s[len - 1] == '.')
        return 0;
    return 1;
}

static int parse_single_ech_config(const uint8_t *raw, size_t raw_len, nk_ech_config *out)
{
    if (raw_len < 4 || raw_len > sizeof(out->raw))
        return -1;
    uint16_t ver = ech_rd16(raw);
    uint16_t clen = ech_rd16(raw + 2);
    if (ver != NK_ECH_EXT_TYPE || (size_t)clen + 4u != raw_len)
        return -1;

    const uint8_t *p = raw + 4;
    const uint8_t *end = raw + raw_len;
    if ((size_t)(end - p) < 1 + 2 + 2)
        return -1;
    uint8_t config_id = *p++;
    uint16_t kem_id = ech_rd16(p);
    p += 2;
    uint16_t pk_len = ech_rd16(p);
    p += 2;
    if ((size_t)(end - p) < (size_t)pk_len + 2u)
        return -1;
    const uint8_t *pk = p;
    p += pk_len;

    uint16_t cs_len = ech_rd16(p);
    p += 2;
    if (cs_len == 0 || (cs_len & 3u) != 0 || (size_t)(end - p) < (size_t)cs_len + 2u)
        return -1;
    const uint8_t *cs = p;
    p += cs_len;

    uint8_t max_name_len = *p++;
    uint8_t pn_len = *p++;
    if (pn_len == 0 || (size_t)(end - p) < (size_t)pn_len + 2u)
        return -1;
    const uint8_t *pn = p;
    p += pn_len;
    if (!valid_public_name(pn, pn_len))
        return -1;

    uint16_t ext_len = ech_rd16(p);
    p += 2;
    if ((size_t)(end - p) != (size_t)ext_len)
        return -1;
    const uint8_t *ep = p;
    const uint8_t *ee = p + ext_len;
    while (ep < ee) {
        if ((size_t)(ee - ep) < 4)
            return -1;
        uint16_t etype = ech_rd16(ep);
        uint16_t elen = ech_rd16(ep + 2);
        ep += 4;
        if ((size_t)(ee - ep) < elen)
            return -1;
        /* RFC 9849 §4: unknown mandatory extension (high bit set) => skip config */
        if (etype & 0x8000u)
            return -1;
        ep += elen;
    }

    if (kem_id != NK_HPKE_KEM_X25519 || pk_len != 32)
        return -1;

    /* Pick best supported (KDF, AEAD) cipher suite. */
    uint16_t pref_aead = nk_prefer_aes() ? NK_HPKE_AEAD_AES128 : NK_HPKE_AEAD_CHACHA20;
    uint16_t chosen_aead = 0;
    for (size_t i = 0; i < cs_len; i += 4) {
        uint16_t kdf = ech_rd16(cs + i);
        uint16_t aead = ech_rd16(cs + i + 2);
        if (kdf != NK_HPKE_KDF_SHA256)
            continue;
        if (aead != NK_HPKE_AEAD_AES128 && aead != NK_HPKE_AEAD_AES256 &&
            aead != NK_HPKE_AEAD_CHACHA20)
            continue;
        if (chosen_aead == 0 || aead == pref_aead)
            chosen_aead = aead;
        if (chosen_aead == pref_aead)
            break;
    }
    if (!chosen_aead)
        return -1;

    memset(out, 0, sizeof(*out));
    memcpy(out->raw, raw, raw_len);
    out->raw_len = raw_len;
    out->config_id = config_id;
    out->kem_id = kem_id;
    memcpy(out->pub, pk, 32);
    out->kdf_id = NK_HPKE_KDF_SHA256;
    out->aead_id = chosen_aead;
    out->max_name_len = max_name_len;
    memcpy(out->public_name, pn, pn_len);
    out->public_name[pn_len] = '\0';
    return 0;
}

int nk_ech_select_config(const uint8_t *list, size_t list_len, nk_ech_config *out)
{
    if (!list || list_len < 6 || !out)
        return -1;
    uint16_t total = ech_rd16(list);
    if ((size_t)total + 2u != list_len)
        return -1;
    const uint8_t *p = list + 2;
    const uint8_t *end = list + list_len;
    while (p < end) {
        if ((size_t)(end - p) < 4)
            return -1;
        uint16_t clen = ech_rd16(p + 2);
        size_t full = (size_t)clen + 4u;
        if ((size_t)(end - p) < full)
            return -1;
        if (parse_single_ech_config(p, full, out) == 0)
            return 0;
        p += full;
    }
    return -1;
}

int nk_ech_decode_config_list(const char *text, size_t text_len, uint8_t *out, size_t cap,
                              size_t *out_len)
{
    size_t n = 0;
    if (decode_b64_or_pem(text, text_len, "ECH CONFIGS", out, cap, &n) != 0)
        return -1;
    nk_ech_config probe;
    if (nk_ech_select_config(out, n, &probe) != 0)
        return -1;
    *out_len = n;
    return 0;
}

int nk_ech_decode_server_keys(const char *text, size_t text_len,
                              nk_ech_server_key *out, size_t max_keys, size_t *nkeys,
                              uint8_t *retry_list, size_t retry_cap, size_t *retry_len)
{
    if (!text || !text_len || !out || !max_keys || !nkeys)
        return -1;
    uint8_t raw[4096];
    size_t raw_len = 0;
    if (decode_b64_or_pem(text, text_len, "ECH KEYS", raw, sizeof(raw), &raw_len) != 0)
        return -1;

    const uint8_t *p = raw;
    const uint8_t *end = raw + raw_len;
    size_t count = 0;
    size_t rpos = 2;
    while (p < end) {
        if ((size_t)(end - p) < 2)
            goto fail;
        uint16_t klen = ech_rd16(p);
        p += 2;
        if (klen != 32 || (size_t)(end - p) < 32u + 2u)
            goto fail;
        const uint8_t *priv = p;
        p += klen;

        uint16_t clen = ech_rd16(p);
        p += 2;
        if (clen < 4 || (size_t)(end - p) < (size_t)clen)
            goto fail;
        const uint8_t *cfg_bytes = p;
        p += clen;

        if (count >= max_keys)
            goto fail;
        if (parse_single_ech_config(cfg_bytes, clen, &out[count].cfg) != 0)
            goto fail;
        uint8_t derived_pub[32];
        if (nk_x25519_base(derived_pub, priv) != 0 ||
            nk_ct_memcmp(derived_pub, out[count].cfg.pub, 32) != 0) {
            nk_memzero(derived_pub, sizeof(derived_pub));
            goto fail;
        }
        nk_memzero(derived_pub, sizeof(derived_pub));
        memcpy(out[count].priv, priv, 32);
        count++;

        if (retry_list && retry_cap >= rpos + clen) {
            memcpy(retry_list + rpos, cfg_bytes, clen);
            rpos += clen;
        } else if (retry_list) {
            goto fail;
        }
    }
    nk_memzero(raw, sizeof(raw));
    if (count == 0)
        return -1;
    *nkeys = count;
    if (retry_list && retry_len) {
        ech_wr16(retry_list, (uint16_t)(rpos - 2));
        *retry_len = rpos;
    }
    return 0;

fail:
    nk_memzero(raw, sizeof(raw));
    for (size_t i = 0; i < count; i++)
        nk_memzero(&out[i], sizeof(out[i]));
    return -1;
}

int nk_ech_keygen(const char *public_name, uint8_t config_id,
                  char *config_b64, size_t config_b64_cap,
                  char *keys_b64, size_t keys_b64_cap)
{
    if (!public_name || !*public_name)
        return -1;
    size_t pn_len = strlen(public_name);
    if (!valid_public_name((const uint8_t *)public_name, pn_len))
        return -1;

    uint8_t pub[32], priv[32];
    if (nk_x25519_keypair(pub, priv) != 0)
        return -1;

    /* Build single ECHConfig (RFC 9849 §4) */
    uint8_t cfg[512];
    size_t o = 0;
    ech_wr16(cfg + o, NK_ECH_EXT_TYPE);
    o += 2;
    size_t len_at = o;
    o += 2; /* length placeholder */
    cfg[o++] = config_id;
    ech_wr16(cfg + o, NK_HPKE_KEM_X25519);
    o += 2;
    ech_wr16(cfg + o, 32);
    o += 2;
    memcpy(cfg + o, pub, 32);
    o += 32;
    /* 3 cipher suites: AES-128-GCM, ChaCha20Poly1305, AES-256-GCM */
    ech_wr16(cfg + o, 12);
    o += 2;
    ech_wr16(cfg + o, NK_HPKE_KDF_SHA256);
    ech_wr16(cfg + o + 2, NK_HPKE_AEAD_AES128);
    o += 4;
    ech_wr16(cfg + o, NK_HPKE_KDF_SHA256);
    ech_wr16(cfg + o + 2, NK_HPKE_AEAD_CHACHA20);
    o += 4;
    ech_wr16(cfg + o, NK_HPKE_KDF_SHA256);
    ech_wr16(cfg + o + 2, NK_HPKE_AEAD_AES256);
    o += 4;
    cfg[o++] = 0; /* maximum_name_length (0 => default) */
    cfg[o++] = (uint8_t)pn_len;
    memcpy(cfg + o, public_name, pn_len);
    o += pn_len;
    ech_wr16(cfg + o, 0); /* extensions length = 0 */
    o += 2;
    ech_wr16(cfg + len_at, (uint16_t)(o - 4));

    /* ECHConfigList = uint16(o) || cfg[0..o] */
    uint8_t list[516];
    ech_wr16(list, (uint16_t)o);
    memcpy(list + 2, cfg, o);
    size_t list_len = o + 2;

    /* ECHServerKeys = uint16(32) || priv[32] || uint16(o) || cfg[0..o] */
    uint8_t keys[560];
    size_t ko = 0;
    ech_wr16(keys + ko, 32);
    ko += 2;
    memcpy(keys + ko, priv, 32);
    ko += 32;
    ech_wr16(keys + ko, (uint16_t)o);
    ko += 2;
    memcpy(keys + ko, cfg, o);
    ko += o;

    int rc = (nk_base64_encode_std(list, list_len, config_b64, config_b64_cap) >= 0 &&
              nk_base64_encode_std(keys, ko, keys_b64, keys_b64_cap) >= 0) ? 0 : -1;
    nk_memzero(priv, sizeof(priv));
    nk_memzero(keys, sizeof(keys));
    return rc;
}

/* ------------------------------------------------------------------ */
/* RFC 9460 DNS HTTPS (TYPE 65) query builder & response parser        */
/* ------------------------------------------------------------------ */

static int dns_skip_name(const uint8_t *pkt, size_t len, size_t off, size_t *next_off)
{
    int jumps = 0;
    size_t pos = off;
    int jumped = 0;
    while (pos < len) {
        uint8_t c = pkt[pos];
        if (c == 0) {
            if (!jumped)
                *next_off = pos + 1;
            return 0;
        }
        if ((c & 0xc0u) == 0xc0u) {
            if (pos + 1 >= len || ++jumps > 16)
                return -1;
            if (!jumped) {
                *next_off = pos + 2;
                jumped = 1;
            }
            pos = ((size_t)(c & 0x3fu) << 8) | pkt[pos + 1];
            continue;
        }
        if (c > 63 || pos + 1 + c >= len)
            return -1;
        pos += 1 + c;
    }
    return -1;
}

int nk_ech_build_dns_https_query(const char *domain, uint16_t txid,
                                 uint8_t *out, size_t cap, size_t *out_len)
{
    if (!domain || !*domain || !out || cap < 32 || !out_len)
        return -1;
    memset(out, 0, 12);
    ech_wr16(out + 0, txid);
    ech_wr16(out + 2, 0x0100); /* standard query, RD=1 */
    ech_wr16(out + 4, 1);      /* QDCOUNT=1 */
    ech_wr16(out + 10, 1);     /* ARCOUNT=1 (EDNS0 OPT for >512B UDP replies) */

    size_t o = 12;
    const char *p = domain;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen == 0) {
            if (dot && dot[1] == '\0')
                break;
            return -1;
        }
        if (llen > 63 || o + 1 + llen + 16 > cap)
            return -1;
        out[o++] = (uint8_t)llen;
        memcpy(out + o, p, llen);
        o += llen;
        if (!dot)
            break;
        p = dot + 1;
    }
    out[o++] = 0; /* root label */
    ech_wr16(out + o, 65); /* QTYPE = HTTPS */
    o += 2;
    ech_wr16(out + o, 1);  /* QCLASS = IN */
    o += 2;

    /* EDNS0 OPT record (UDP payload 4096) */
    if (o + 11 > cap)
        return -1;
    out[o++] = 0;           /* root */
    ech_wr16(out + o, 41);  /* TYPE = OPT */
    o += 2;
    ech_wr16(out + o, 4096);
    o += 2;
    memset(out + o, 0, 6);  /* extended RCODE/flags + RDLEN=0 */
    o += 6;

    *out_len = o;
    return 0;
}

int nk_ech_parse_dns_https(const uint8_t *pkt, size_t pkt_len,
                           uint8_t *ech_out, size_t ech_cap, size_t *ech_len,
                           uint32_t *ttl_out)
{
    if (!pkt || pkt_len < 12 || !ech_out || !ech_len)
        return -1;
    uint16_t flags = ech_rd16(pkt + 2);
    if ((flags & 0x000fu) != 0) /* RCODE != NOERROR */
        return -1;
    uint16_t qdcount = ech_rd16(pkt + 4);
    uint16_t ancount = ech_rd16(pkt + 6);
    size_t pos = 12;
    for (uint16_t i = 0; i < qdcount; i++) {
        if (dns_skip_name(pkt, pkt_len, pos, &pos) != 0 || pos + 4 > pkt_len)
            return -1;
        pos += 4;
    }
    for (uint16_t i = 0; i < ancount; i++) {
        if (dns_skip_name(pkt, pkt_len, pos, &pos) != 0 || pos + 10 > pkt_len)
            return -1;
        uint16_t rtype = ech_rd16(pkt + pos);
        uint16_t rclass = ech_rd16(pkt + pos + 2);
        uint32_t ttl = ech_rd32(pkt + pos + 4);
        uint16_t rdlen = ech_rd16(pkt + pos + 8);
        pos += 10;
        if (pos + rdlen > pkt_len)
            return -1;
        size_t rdata_end = pos + rdlen;
        if (rtype == 65 && rclass == 1 && rdlen >= 3) {
            /* RFC 9460 §2.2: SvcPriority(2) + TargetName(uncompressed wire) + SvcParams */
            size_t rp = pos + 2;
            /* Walk uncompressed TargetName labels within rdata */
            int ok_name = 0;
            while (rp < rdata_end) {
                uint8_t l = pkt[rp++];
                if (l == 0) {
                    ok_name = 1;
                    break;
                }
                if (l > 63 || rp + l > rdata_end)
                    break;
                rp += l;
            }
            if (ok_name) {
                while (rp + 4 <= rdata_end) {
                    uint16_t skey = ech_rd16(pkt + rp);
                    uint16_t slen = ech_rd16(pkt + rp + 2);
                    rp += 4;
                    if (rp + slen > rdata_end)
                        break;
                    if (skey == 5 && slen >= 6 && slen <= ech_cap) { /* SvcParamKey 5 = ech */
                        nk_ech_config probe;
                        if (nk_ech_select_config(pkt + rp, slen, &probe) == 0) {
                            memcpy(ech_out, pkt + rp, slen);
                            *ech_len = slen;
                            if (ttl_out)
                                *ttl_out = ttl;
                            return 0;
                        }
                    }
                    rp += slen;
                }
            }
        }
        pos = rdata_end;
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* DoH (RFC 8484) & UDP DNS fetcher + TTL/retry_configs cache          */
/* ------------------------------------------------------------------ */

#define NK_ECH_CACHE_CAP 16

typedef struct {
    char key[384];
    uint8_t list[2048];
    size_t list_len;
    time_t expires_at;
    uint64_t stamp;
} ech_cache_slot;

static pthread_mutex_t g_ech_lock = PTHREAD_MUTEX_INITIALIZER;
static ech_cache_slot g_ech_cache[NK_ECH_CACHE_CAP];
static uint64_t g_ech_seq;

static void ech_make_cache_key(char out[384], const char *spec, const char *sni)
{
    snprintf(out, 384, "%s|%s", spec ? spec : "", sni ? sni : "");
}

void nk_ech_cache_clear(void)
{
    pthread_mutex_lock(&g_ech_lock);
    memset(g_ech_cache, 0, sizeof(g_ech_cache));
    g_ech_seq = 0;
    pthread_mutex_unlock(&g_ech_lock);
}

void nk_ech_cache_update(const char *spec, const char *sni,
                         const uint8_t *retry_list, size_t retry_len)
{
    if (!spec || !*spec || !retry_list || retry_len < 6 || retry_len > sizeof(g_ech_cache[0].list))
        return;
    nk_ech_config probe;
    if (nk_ech_select_config(retry_list, retry_len, &probe) != 0)
        return;
    char key[384];
    ech_make_cache_key(key, spec, sni);
    time_t now = time(NULL);

    pthread_mutex_lock(&g_ech_lock);
    int slot = -1, oldest = 0;
    for (int i = 0; i < NK_ECH_CACHE_CAP; i++) {
        if (g_ech_cache[i].list_len && !strcmp(g_ech_cache[i].key, key)) {
            slot = i;
            break;
        }
        if (!g_ech_cache[i].list_len && slot < 0)
            slot = i;
        if (g_ech_cache[i].stamp < g_ech_cache[oldest].stamp)
            oldest = i;
    }
    if (slot < 0)
        slot = oldest;
    snprintf(g_ech_cache[slot].key, sizeof(g_ech_cache[slot].key), "%s", key);
    memcpy(g_ech_cache[slot].list, retry_list, retry_len);
    g_ech_cache[slot].list_len = retry_len;
    g_ech_cache[slot].expires_at = now + 300;
    g_ech_cache[slot].stamp = ++g_ech_seq;
    pthread_mutex_unlock(&g_ech_lock);
}

static int ech_cache_get(const char *key, uint8_t *out, size_t cap, size_t *out_len)
{
    time_t now = time(NULL);
    int hit = 0;
    pthread_mutex_lock(&g_ech_lock);
    for (int i = 0; i < NK_ECH_CACHE_CAP; i++) {
        if (g_ech_cache[i].list_len && !strcmp(g_ech_cache[i].key, key)) {
            if (g_ech_cache[i].expires_at > now && g_ech_cache[i].list_len <= cap) {
                memcpy(out, g_ech_cache[i].list, g_ech_cache[i].list_len);
                *out_len = g_ech_cache[i].list_len;
                hit = 1;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_ech_lock);
    return hit;
}

static void ech_cache_put(const char *key, const uint8_t *list, size_t list_len, uint32_t ttl)
{
    if (list_len < 6 || list_len > sizeof(g_ech_cache[0].list))
        return;
    if (ttl < 60)
        ttl = 60;
    if (ttl > 3600)
        ttl = 3600;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_ech_lock);
    int slot = -1, oldest = 0;
    for (int i = 0; i < NK_ECH_CACHE_CAP; i++) {
        if (g_ech_cache[i].list_len && !strcmp(g_ech_cache[i].key, key)) {
            slot = i;
            break;
        }
        if (!g_ech_cache[i].list_len && slot < 0)
            slot = i;
        if (g_ech_cache[i].stamp < g_ech_cache[oldest].stamp)
            oldest = i;
    }
    if (slot < 0)
        slot = oldest;
    snprintf(g_ech_cache[slot].key, sizeof(g_ech_cache[slot].key), "%s", key);
    memcpy(g_ech_cache[slot].list, list, list_len);
    g_ech_cache[slot].list_len = list_len;
    g_ech_cache[slot].expires_at = now + (time_t)ttl;
    g_ech_cache[slot].stamp = ++g_ech_seq;
    pthread_mutex_unlock(&g_ech_lock);
}

static int ech_query_doh(const char *doh_url, const char *domain, const char *ca_file, int verify,
                         uint8_t *out, size_t cap, size_t *out_len, uint32_t *ttl_out,
                         char *err, size_t errlen)
{
    if (strncmp(doh_url, "https://", 8) != 0) {
        snprintf(err, errlen, "ech: DoH URL must start with https://");
        return -1;
    }
    const char *hp = doh_url + 8;
    const char *slash = strchr(hp, '/');
    char hostport[256];
    const char *path = slash ? slash : "/dns-query";
    size_t hplen = slash ? (size_t)(slash - hp) : strlen(hp);
    if (!hplen || hplen >= sizeof(hostport)) {
        snprintf(err, errlen, "ech: invalid DoH URL");
        return -1;
    }
    memcpy(hostport, hp, hplen);
    hostport[hplen] = '\0';

    char host[256];
    int port = 443;
    if (nk_parse_hostport(hostport, host, &port, 443) != 0) {
        snprintf(err, errlen, "ech: invalid DoH host");
        return -1;
    }

    uint8_t qbuf[512];
    size_t qlen = 0;
    uint16_t txid = (uint16_t)(nk_rand32() & 0xffffu);
    if (nk_ech_build_dns_https_query(domain, txid, qbuf, sizeof(qbuf), &qlen) != 0) {
        snprintf(err, errlen, "ech: invalid query domain '%s'", domain);
        return -1;
    }

    nk_tls_cfg tls;
    memset(&tls, 0, sizeof(tls));
    tls.sni = host;
    tls.alpn = "http/1.1";
    tls.verify = verify;
    tls.ca_file = ca_file;
    /* tls.ech_config is intentionally NULL so DoH never recurses into ECH. */

    nk_hconn hc;
    if (nk_hconn_open(&hc, host, port, &tls, 0, err, errlen) != 0)
        return -1;

    char req[1024];
    int rlen = snprintf(req, sizeof(req),
                        "POST %s HTTP/1.1\r\n"
                        "Host: %s\r\n"
                        "Content-Type: application/dns-message\r\n"
                        "Accept: application/dns-message\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n",
                        path, hostport, qlen);
    if (rlen <= 0 || (size_t)rlen >= sizeof(req)) {
        nk_hconn_close(&hc);
        snprintf(err, errlen, "ech: DoH request too large");
        return -1;
    }

    int rc = nk_hconn_send_head(&hc, req, (size_t)rlen, 1, err, errlen);
    if (rc == 0)
        rc = nk_hconn_write(&hc, qbuf, qlen, err, errlen);
    if (rc == 0)
        rc = nk_hconn_end_request(&hc, err, errlen);
    if (rc == 0)
        rc = nk_hconn_read_response(&hc, err, errlen) < 0 ? -1 : 0;
    if (rc != 0) {
        nk_hconn_close(&hc);
        return -1;
    }
    if (hc.status != 200) {
        snprintf(err, errlen, "ech: DoH %s returned HTTP %d", doh_url, hc.status);
        nk_hconn_close(&hc);
        return -1;
    }

    uint8_t rbuf[4096];
    size_t got = 0;
    while (got < sizeof(rbuf)) {
        ssize_t n = nk_hconn_read_body(&hc, rbuf + got, sizeof(rbuf) - got);
        if (n <= 0)
            break;
        got += (size_t)n;
    }
    nk_hconn_close(&hc);

    if (nk_ech_parse_dns_https(rbuf, got, out, cap, out_len, ttl_out) != 0) {
        snprintf(err, errlen, "ech: no HTTPS/ECH record for '%s' via %s", domain, doh_url);
        return -1;
    }
    return 0;
}

static int ech_query_udp(const char *server, int port, const char *domain,
                         uint8_t *out, size_t cap, size_t *out_len, uint32_t *ttl_out,
                         char *err, size_t errlen)
{
    uint8_t qbuf[512];
    size_t qlen = 0;
    uint16_t txid = (uint16_t)(nk_rand32() & 0xffffu);
    if (nk_ech_build_dns_https_query(domain, txid, qbuf, sizeof(qbuf), &qlen) != 0) {
        snprintf(err, errlen, "ech: invalid query domain '%s'", domain);
        return -1;
    }
    int fd = nk_udp_connect(server, port);
    if (fd < 0) {
        snprintf(err, errlen, "ech: udp connect %s:%d failed", server, port);
        return -1;
    }
    ssize_t sn = send(fd, qbuf, qlen, 0);
    if (sn != (ssize_t)qlen) {
        close(fd);
        snprintf(err, errlen, "ech: udp send failed");
        return -1;
    }
    struct pollfd p = { fd, POLLIN, 0 };
    int pr = poll(&p, 1, 3000);
    if (pr <= 0) {
        close(fd);
        snprintf(err, errlen, "ech: udp dns timeout (%s:%d)", server, port);
        return -1;
    }
    uint8_t rbuf[4096];
    ssize_t rn = recv(fd, rbuf, sizeof(rbuf), 0);
    close(fd);
    if (rn < 12 || ech_rd16(rbuf) != txid) {
        snprintf(err, errlen, "ech: invalid udp dns response");
        return -1;
    }
    if (nk_ech_parse_dns_https(rbuf, (size_t)rn, out, cap, out_len, ttl_out) != 0) {
        snprintf(err, errlen, "ech: no HTTPS/ECH record for '%s' via %s:%d", domain, server, port);
        return -1;
    }
    return 0;
}

static void read_system_nameserver(char out[128])
{
    out[0] = '\0';
    FILE *f = fopen("/etc/resolv.conf", "r");
    if (!f)
        return;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t')
            p++;
        if (strncmp(p, "nameserver", 10) != 0 || (p[10] != ' ' && p[10] != '\t'))
            continue;
        p += 10;
        while (*p == ' ' || *p == '\t')
            p++;
        char *e = p;
        while (*e && !isspace((unsigned char)*e))
            e++;
        size_t n = (size_t)(e - p);
        if (n > 0 && n < 128) {
            memcpy(out, p, n);
            out[n] = '\0';
            break;
        }
    }
    fclose(f);
}

int nk_ech_resolve(const char *spec, const char *sni, const char *ca_file, int verify,
                   uint8_t *out, size_t cap, size_t *out_len, char *err, size_t errlen)
{
    if (!spec || !*spec || !out || !out_len) {
        snprintf(err, errlen, "ech: empty config");
        return -1;
    }

    char key[384];
    ech_make_cache_key(key, spec, sni);

    /* 1. Check cache first (also serves server retry_configs updates!). */
    if (ech_cache_get(key, out, cap, out_len))
        return 0;

    /* 2. Static base64 or PEM ECHConfigList? (Skip if it contains '+' as domain+doh.) */
    if (strstr(spec, "-----BEGIN") != NULL ||
        (strchr(spec, '.') == NULL && strstr(spec, "://") == NULL &&
         strcasecmp(spec, "auto") != 0)) {
        if (nk_ech_decode_config_list(spec, strlen(spec), out, cap, out_len) == 0)
            return 0;
        if (strstr(spec, "-----BEGIN") != NULL) {
            snprintf(err, errlen, "ech: invalid PEM ECHConfigList");
            return -1;
        }
    }
    /* Static base64 can contain '+' and '/', so try decoding before treating as domain+doh
     * if there is no "://". */
    if (!strstr(spec, "://") && strcasecmp(spec, "auto") != 0 && !strchr(spec, '.')) {
        if (nk_ech_decode_config_list(spec, strlen(spec), out, cap, out_len) == 0)
            return 0;
    }

    /* 3. Dynamic DNS HTTPS RR lookup:
     *    - "auto" -> query sni via DoH/UDP
     *    - "domain+https://..." (Xray format) -> query domain via DoH
     *    - "domain+udp://host[:port]" -> query domain via UDP DNS
     *    - "domain" -> try system UDP DNS, then DoH 1.1.1.1
     */
    char domain[256];
    char resolver[256];
    resolver[0] = '\0';

    if (!strcasecmp(spec, "auto")) {
        if (!sni || !*sni) {
            snprintf(err, errlen, "ech: 'auto' requires SNI");
            return -1;
        }
        snprintf(domain, sizeof(domain), "%s", sni);
    } else {
        const char *plus = strchr(spec, '+');
        if (plus && (strstr(plus + 1, "https://") == plus + 1 ||
                     strstr(plus + 1, "udp://") == plus + 1)) {
            size_t dlen = (size_t)(plus - spec);
            if (!dlen || dlen >= sizeof(domain)) {
                snprintf(err, errlen, "ech: invalid domain in '%s'", spec);
                return -1;
            }
            memcpy(domain, spec, dlen);
            domain[dlen] = '\0';
            snprintf(resolver, sizeof(resolver), "%s", plus + 1);
        } else {
            /* Try static base64 one more time (in case base64 happened to have no dots). */
            if (nk_ech_decode_config_list(spec, strlen(spec), out, cap, out_len) == 0)
                return 0;
            snprintf(domain, sizeof(domain), "%s", spec);
        }
    }

    uint32_t ttl = 300;
    int rc = -1;
    if (resolver[0]) {
        if (!strncmp(resolver, "https://", 8)) {
            rc = ech_query_doh(resolver, domain, ca_file, verify, out, cap, out_len, &ttl,
                               err, errlen);
        } else if (!strncmp(resolver, "udp://", 6)) {
            char dhost[256];
            int dport = 53;
            if (nk_parse_hostport(resolver + 6, dhost, &dport, 53) == 0)
                rc = ech_query_udp(dhost, dport, domain, out, cap, out_len, &ttl, err, errlen);
            else
                snprintf(err, errlen, "ech: invalid UDP DNS resolver '%s'", resolver);
        }
    } else {
        /* Try system /etc/resolv.conf first, then Cloudflare DoH as fallback. */
        char sys_ns[128];
        read_system_nameserver(sys_ns);
        if (sys_ns[0]) {
            rc = ech_query_udp(sys_ns, 53, domain, out, cap, out_len, &ttl, err, errlen);
        }
        if (rc != 0) {
            rc = ech_query_doh("https://1.1.1.1/dns-query", domain, ca_file, verify,
                               out, cap, out_len, &ttl, err, errlen);
        }
    }
    if (rc == 0)
        ech_cache_put(key, out, *out_len, ttl);
    return rc;
}
