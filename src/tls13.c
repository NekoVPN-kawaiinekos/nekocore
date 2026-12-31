/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <pthread.h>
#include <time.h>

/* Minimal TLS 1.3 client used for REALITY.
 *
 * Only what REALITY needs is implemented: X25519 key exchange, AEAD suites
 * TLS_AES_128_GCM_SHA256 and TLS_CHACHA20_POLY1305_SHA256, no PSK/resumption,
 * no HelloRetryRequest, no client certificates. Server certificates are not
 * validated through a CA chain; instead REALITY authenticates the server by
 * checking HMAC-SHA512(authKey, ed25519 SPKI) against the certificate's
 * signature field, exactly like Xray does.
 */

#define HS_BUF 16384
#define MAX_RECORD (16384 + 256)
#define MAX_TRANSCRIPT (64u * 1024u)
#define REALITY_VERSION_MAJOR 26
#define REALITY_VERSION_MINOR 7
#define REALITY_VERSION_PATCH 28

enum {
    EPOCH_PLAIN = 0,
    EPOCH_HS_S2C,
    EPOCH_HS_C2S,
    EPOCH_AP_S2C,
    EPOCH_AP_C2S
};

struct nk_reality {
    int fd;
    int has_frag;
    nk_tcp_frag_spec frag;
    nk_tcp_frag_state frag_st;
    int no_pq;
    pthread_mutex_t writer;
    uint8_t client_priv[32];
    uint8_t client_pub[32];
    uint8_t random[32];
    uint8_t auth_key[32];
    uint8_t mlkem_ek[NK_MLKEM768_EK];
    uint8_t mlkem_dk[NK_MLKEM768_DK];

    int aead;
    size_t key_len;

    uint8_t hs_secret[32];
    uint8_t master[32];
    uint8_t c_hs_secret[32], s_hs_secret[32];
    uint8_t c_ap_secret[32], s_ap_secret[32];
    uint8_t c_hs_key[32], s_hs_key[32];
    uint8_t c_hs_iv[12], s_hs_iv[12];
    uint8_t c_ap_key[32], s_ap_key[32];
    uint8_t c_ap_iv[12], s_ap_iv[12];

    uint64_t c_hs_seq, s_hs_seq, c_ap_seq, s_ap_seq;
    int hs_read_active, ap_read_active, hs_write_active, ap_write_active;
    nk_aead_ctx *c_ap_ctx;
    nk_aead_ctx *s_ap_ctx;

    uint8_t *transcript;
    size_t transcript_len, transcript_cap;

    uint8_t rec[MAX_RECORD];
    size_t rec_len, rec_pos;
    uint8_t rd_buf[MAX_RECORD + 5];
    size_t rd_pos, rd_len;
    uint8_t wr_cipher[5 + 16416];
    uint8_t scratch[4096 + 8192];
    uint8_t app[MAX_RECORD];
    size_t app_len, app_pos;
    int app_eof;
    int ccs_seen;
};

/* ------------------------------------------------------------------ */
/* small write cursor                                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t *p;
    size_t len;
    size_t cap;
    int ovf;
} wbuf;

static void w_bytes(wbuf *w, const void *data, size_t n)
{
    if (w->ovf)
        return;
    if (w->len + n > w->cap) {
        w->ovf = 1;
        return;
    }
    memcpy(w->p + w->len, data, n);
    w->len += n;
}

static void w_u8(wbuf *w, uint8_t v)
{
    w_bytes(w, &v, 1);
}

static void w_u16(wbuf *w, uint16_t v)
{
    uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v };
    w_bytes(w, b, 2);
}

static void w_u24(wbuf *w, uint32_t v)
{
    uint8_t b[3] = { (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
    w_bytes(w, b, 3);
}

static void patch_u16(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint16_t rd_u16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t rd_u24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

/* ------------------------------------------------------------------ */
/* transcript                                                          */
/* ------------------------------------------------------------------ */

static int transcript_append(nk_reality *t, const uint8_t *data, size_t len)
{
    if (len > MAX_TRANSCRIPT || t->transcript_len > MAX_TRANSCRIPT - len)
        return -1;
    if (t->transcript_len + len > t->transcript_cap) {
        size_t cap = t->transcript_cap ? t->transcript_cap * 2 : 4096;
        while (cap < t->transcript_len + len)
            cap = cap > MAX_TRANSCRIPT / 2 ? MAX_TRANSCRIPT : cap * 2;
        uint8_t *nb = (uint8_t *)realloc(t->transcript, cap);
        if (!nb)
            return -1;
        t->transcript = nb;
        t->transcript_cap = cap;
    }
    if (len)
        memcpy(t->transcript + t->transcript_len, data, len);
    t->transcript_len += len;
    return 0;
}

static int transcript_hash(nk_reality *t, uint8_t out[32])
{
    return nk_sha256(t->transcript, t->transcript_len, out);
}

/* ------------------------------------------------------------------ */
/* key schedule                                                        */
/* ------------------------------------------------------------------ */

static int expand_label(const uint8_t secret[32], const char *label, const uint8_t *ctx,
                        size_t ctxlen, uint8_t *out, size_t outlen)
{
    uint8_t info[512];
    size_t o = 0;
    size_t ll = strlen(label) + 6;
    if (o + 2 + 1 + ll + 1 + ctxlen > sizeof(info))
        return -1;
    info[o++] = (uint8_t)(outlen >> 8);
    info[o++] = (uint8_t)outlen;
    info[o++] = (uint8_t)ll;
    memcpy(info + o, "tls13 ", 6);
    o += 6;
    memcpy(info + o, label, strlen(label));
    o += strlen(label);
    info[o++] = (uint8_t)ctxlen;
    if (ctxlen) {
        memcpy(info + o, ctx, ctxlen);
        o += ctxlen;
    }
    return nk_hkdf_expand_sha256(secret, info, o, out, outlen);
}

static int derive_secret_th(const uint8_t secret[32], const char *label, const uint8_t th[32],
                            uint8_t out[32])
{
    return expand_label(secret, label, th, 32, out, 32);
}

static int derive_key_iv(const uint8_t secret[32], size_t key_len, uint8_t *key, uint8_t iv[12])
{
    if (expand_label(secret, "key", NULL, 0, key, key_len) != 0)
        return -1;
    return expand_label(secret, "iv", NULL, 0, iv, 12);
}

/* ------------------------------------------------------------------ */
/* record layer                                                        */
/* ------------------------------------------------------------------ */

static int epoch_params(nk_reality *t, int epoch, int *aead, const uint8_t **key,
                        const uint8_t **iv, uint64_t **seq)
{
    *aead = t->aead;
    switch (epoch) {
    case EPOCH_PLAIN:
        *key = NULL;
        *iv = NULL;
        *seq = NULL;
        return 0;
    case EPOCH_HS_S2C:
        *key = t->s_hs_key;
        *iv = t->s_hs_iv;
        *seq = &t->s_hs_seq;
        return t->hs_read_active ? 0 : -1;
    case EPOCH_HS_C2S:
        *key = t->c_hs_key;
        *iv = t->c_hs_iv;
        *seq = &t->c_hs_seq;
        return t->hs_write_active ? 0 : -1;
    case EPOCH_AP_S2C:
        *key = t->s_ap_key;
        *iv = t->s_ap_iv;
        *seq = &t->s_ap_seq;
        return t->ap_read_active ? 0 : -1;
    case EPOCH_AP_C2S:
        *key = t->c_ap_key;
        *iv = t->c_ap_iv;
        *seq = &t->c_ap_seq;
        return t->ap_write_active ? 0 : -1;
    }
    return -1;
}

static void make_nonce(const uint8_t iv[12], uint64_t seq, uint8_t nonce[12])
{
    memcpy(nonce, iv, 12);
    for (int i = 0; i < 8; i++)
        nonce[11 - i] ^= (uint8_t)(seq >> (8 * i));
}

static int read_buffered(nk_reality *t, uint8_t *out, size_t len)
{
    while (len) {
        if (t->rd_pos < t->rd_len) {
            size_t avail = t->rd_len - t->rd_pos;
            size_t take = avail < len ? avail : len;
            memcpy(out, t->rd_buf + t->rd_pos, take);
            t->rd_pos += take;
            out += take;
            len -= take;
            continue;
        }
        /* For large reads directly fill caller buffer only if larger than rd_buf;
         * otherwise read a full chunk into rd_buf to coalesce header + body. */
        if (len >= sizeof(t->rd_buf)) {
            return nk_read_full(t->fd, out, len);
        }
        ssize_t r;
        do {
            r = recv(t->fd, t->rd_buf, sizeof(t->rd_buf), 0);
        } while (r < 0 && errno == EINTR);
        if (r <= 0)
            return -1;
        t->rd_pos = 0;
        t->rd_len = (size_t)r;
    }
    return 0;
}

/* Reads one record. Skips ChangeCipherSpec records. Returns the inner content
 * type and plaintext. */
static int read_record(nk_reality *t, int epoch, uint8_t *type, uint8_t *out, size_t *outlen,
                       char *err, size_t errlen)
{
    for (;;) {
        uint8_t hdr[5];
        if (read_buffered(t, hdr, 5) != 0) {
            snprintf(err, errlen, "reality: connection closed");
            return -1;
        }
        size_t len = rd_u16(hdr + 3);
        if (len > MAX_RECORD) {
            snprintf(err, errlen, "reality: record too large");
            return -1;
        }
        if (read_buffered(t, t->rec, len) != 0) {
            snprintf(err, errlen, "reality: short record");
            return -1;
        }
        if (hdr[0] == 20) { /* ChangeCipherSpec (RFC 8446 §5 middlebox compat) */
            if (epoch == EPOCH_AP_S2C || t->ccs_seen >= 2 || len != 1 || t->rec[0] != 1) {
                snprintf(err, errlen, "reality: unexpected ChangeCipherSpec");
                return -1;
            }
            t->ccs_seen++;
            continue;
        }

        int aead = 0;
        const uint8_t *key = NULL, *iv = NULL;
        uint64_t *seq = NULL;
        if (epoch_params(t, epoch, &aead, &key, &iv, &seq) < 0) {
            snprintf(err, errlen, "reality: keys for epoch %d not ready", epoch);
            return -1;
        }
        if (!key) {
            memcpy(out, t->rec, len);
            *outlen = len;
            *type = hdr[0];
            return 0;
        }
        if (hdr[0] != 23 || hdr[1] != 0x03 || hdr[2] != 0x03) {
            snprintf(err, errlen, "reality: invalid encrypted record header");
            return -1;
        }
        if (*seq == UINT64_MAX) {
            snprintf(err, errlen, "reality: read sequence overflow");
            return -1;
        }
        uint8_t nonce[12];
        make_nonce(iv, *seq, nonce);
        (*seq)++;
        size_t plen = 0;
        int rc = (epoch == EPOCH_AP_S2C && t->s_ap_ctx)
                     ? nk_aead_ctx_open(t->s_ap_ctx, nonce, hdr, 5, t->rec, len, out, &plen)
                     : nk_aead_open(aead, key, nonce, hdr, 5, t->rec, len, out, &plen);
        if (rc != 0) {
            snprintf(err, errlen, "reality: record authentication failed");
            return -1;
        }
        size_t end = plen;
        while (end > 0 && out[end - 1] == 0)
            end--;
        if (end == 0) {
            snprintf(err, errlen, "reality: empty inner record");
            return -1;
        }
        if (end - 1 > 16384) {
            snprintf(err, errlen, "reality: plaintext exceeds 16384 bytes");
            return -1;
        }
        *type = out[end - 1];
        *outlen = end - 1;
        return 0;
    }
}

static int write_record(nk_reality *t, int epoch, uint8_t type, const uint8_t *data,
                        size_t len, char *err, size_t errlen)
{
    int aead = 0;
    const uint8_t *key = NULL, *iv = NULL;
    uint64_t *seq = NULL;
    if (epoch_params(t, epoch, &aead, &key, &iv, &seq) < 0) {
        snprintf(err, errlen, "reality: keys for epoch %d not ready", epoch);
        return -1;
    }
    int first = 1;
    while (first || len > 0) {
        first = 0;
        size_t n = len > 16384 ? 16384 : len;
        uint8_t *wire = t->wr_cipher;
        wire[1] = 0x03;
        wire[2] = 0x03;
        if (key) {
            if (*seq == UINT64_MAX) {
                snprintf(err, errlen, "reality: write sequence overflow");
                return -1;
            }
            wire[0] = 23;
            patch_u16(wire + 3, n + 1 + 16);
            uint8_t nonce[12];
            make_nonce(iv, *seq, nonce);
            (*seq)++;
            size_t clen = 0;
            nk_aead_ctx *ctx = epoch == EPOCH_AP_C2S ? t->c_ap_ctx : nk_aead_ctx_new(aead, key);
            int rc = nk_aead_ctx_seal_tls13(ctx, nonce, wire, data, n, type, wire + 5, &clen);
            if (epoch != EPOCH_AP_C2S)
                nk_aead_ctx_free(ctx);
            if (rc != 0) {
                snprintf(err, errlen, "reality: encrypt failed");
                return -1;
            }
            if (clen != n + 1 + 16) {
                snprintf(err, errlen, "reality: unexpected ciphertext length");
                return -1;
            }
            ssize_t wr = t->has_frag
                             ? nk_tcp_frag_write(t->fd, &t->frag_st, &t->frag, wire, 5 + clen)
                             : (nk_write_all(t->fd, wire, 5 + clen) == 0 ? (ssize_t)(5 + clen) : -1);
            if (wr != (ssize_t)(5 + clen)) {
                snprintf(err, errlen, "reality: write failed");
                return -1;
            }
        } else {
            wire[0] = type;
            patch_u16(wire + 3, n);
            if (n)
                memcpy(wire + 5, data, n);
            ssize_t wr = t->has_frag
                             ? nk_tcp_frag_write(t->fd, &t->frag_st, &t->frag, wire, 5 + n)
                             : (nk_write_all(t->fd, wire, 5 + n) == 0 ? (ssize_t)(5 + n) : -1);
            if (wr != (ssize_t)(5 + n)) {
                snprintf(err, errlen, "reality: write failed");
                return -1;
            }
        }
        data += n;
        len -= n;
        if (n == 0)
            break;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* handshake stream reader                                             */
/* ------------------------------------------------------------------ */

typedef struct {
    nk_reality *t;
    int epoch;
    uint8_t rec[MAX_RECORD];
    size_t len, pos;
} hs_reader;

static int hsr_fill(hs_reader *r, char *err, size_t errlen)
{
    uint8_t type = 0;
    size_t n = 0;
    if (read_record(r->t, r->epoch, &type, r->rec, &n, err, errlen) != 0)
        return -1;
    if (type == 21) { /* alert */
        snprintf(err, errlen, "reality: server sent alert %d",
                 n >= 2 ? r->rec[1] : -1);
        return -1;
    }
    if (type != 22) {
        snprintf(err, errlen, "reality: unexpected record type %u during handshake", type);
        return -1;
    }
    r->len = n;
    r->pos = 0;
    return 0;
}

static int hsr_read(hs_reader *r, uint8_t *out, size_t n, char *err, size_t errlen)
{
    while (n) {
        if (r->pos == r->len) {
            if (hsr_fill(r, err, errlen) != 0)
                return -1;
        }
        size_t avail = r->len - r->pos;
        size_t take = avail < n ? avail : n;
        memcpy(out, r->rec + r->pos, take);
        r->pos += take;
        out += take;
        n -= take;
    }
    return 0;
}

static int hsr_msg(hs_reader *r, uint8_t *type, uint8_t *body, size_t cap, size_t *blen,
                   char *err, size_t errlen)
{
    uint8_t hdr[4];
    if (hsr_read(r, hdr, 4, err, errlen) != 0)
        return -1;
    size_t n = rd_u24(hdr + 1);
    if (n > cap) {
        snprintf(err, errlen, "reality: handshake message too large (%zu)", n);
        return -1;
    }
    if (hsr_read(r, body, n, err, errlen) != 0)
        return -1;
    *type = hdr[0];
    *blen = n;
    return 0;
}

/* ------------------------------------------------------------------ */
/* ClientHello                                                         */
/* ------------------------------------------------------------------ */

static void ext_server_name(wbuf *w, const char *name)
{
    size_t n = strlen(name);
    w_u16(w, 0x0000);
    w_u16(w, (uint16_t)(n + 5));
    w_u16(w, (uint16_t)(n + 3));
    w_u8(w, 0);
    w_u16(w, (uint16_t)n);
    w_bytes(w, name, n);
}

static void ext_supported_groups(wbuf *w, int no_pq)
{
    w_u16(w, 0x000a);
    if (no_pq) {
        w_u16(w, 4);
        w_u16(w, 2);
        w_u16(w, 29); /* x25519 */
    } else {
        w_u16(w, 6);
        w_u16(w, 4);
        w_u16(w, 4588); /* X25519MLKEM768 */
        w_u16(w, 29);   /* x25519 */
    }
}

static void ext_signature_algorithms(wbuf *w)
{
    static const uint16_t algs[] = { 0x0807, 0x0804, 0x0403, 0x0401 };
    w_u16(w, 0x000d);
    w_u16(w, 2 + sizeof(algs));
    w_u16(w, sizeof(algs));
    for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++)
        w_u16(w, algs[i]);
}

static void ext_supported_versions(wbuf *w)
{
    w_u16(w, 0x002b);
    w_u16(w, 3);
    w_u8(w, 2);
    w_u16(w, 0x0304);
}

static void ext_key_share(wbuf *w, int no_pq, const uint8_t *mlkem_ek, const uint8_t pub[32])
{
    if (no_pq) {
        w_u16(w, 0x0033);
        w_u16(w, (uint16_t)(2 + 4 + 32));
        w_u16(w, (uint16_t)(4 + 32));
        w_u16(w, 29);
        w_u16(w, 32);
        w_bytes(w, pub, 32);
        return;
    }
    /* X25519MLKEM768 share (ML-KEM ek || X25519 pub) followed by a plain
     * X25519 share reusing the same ephemeral key. */
    size_t hybrid = NK_MLKEM768_EK + 32;
    w_u16(w, 0x0033);
    w_u16(w, (uint16_t)(2 + (4 + hybrid) + (4 + 32)));
    w_u16(w, (uint16_t)((4 + hybrid) + (4 + 32)));
    w_u16(w, 4588);
    w_u16(w, (uint16_t)hybrid);
    w_bytes(w, mlkem_ek, NK_MLKEM768_EK);
    w_bytes(w, pub, 32);
    w_u16(w, 29);
    w_u16(w, 32);
    w_bytes(w, pub, 32);
}

static void ext_alpn(wbuf *w, const char *proto)
{
    if (!proto || !*proto)
        return;
    uint8_t list[256];
    size_t o = 0;
    const char *p = proto;
    while (*p) {
        const char *comma = strchr(p, ',');
        size_t n = comma ? (size_t)(comma - p) : strlen(p);
        if (n > 0 && n <= 255 && o + 1 + n <= sizeof(list)) {
            list[o++] = (uint8_t)n;
            memcpy(list + o, p, n);
            o += n;
        }
        p = comma ? comma + 1 : p + strlen(p);
    }
    if (!o)
        return;
    w_u16(w, 0x0010);
    w_u16(w, (uint16_t)(o + 2));
    w_u16(w, (uint16_t)o);
    w_bytes(w, list, o);
}

static void ext_psk_modes(wbuf *w)
{
    w_u16(w, 0x002d);
    w_u16(w, 2);
    w_u8(w, 1);
    w_u8(w, 1);
}

static int build_client_hello(nk_reality *t, const nk_tls_cfg *cfg, uint8_t *out, size_t cap,
                              size_t *outlen)
{
    wbuf w = { out, 0, cap, 0 };
    w_u8(&w, 1);       /* handshake type */
    w_u24(&w, 0);      /* length placeholder */
    w_u16(&w, 0x0303); /* legacy version */
    w_bytes(&w, t->random, 32);
    w_u8(&w, 32); /* session id length */
    size_t sid_at = w.len;
    uint8_t zero_sid[32] = { 0 };
    w_bytes(&w, zero_sid, 32);

    w_u16(&w, 4);
    int aes = nk_prefer_aes();
    w_u16(&w, aes ? 0x1301 : 0x1303);
    w_u16(&w, aes ? 0x1303 : 0x1301);
    w_u8(&w, 1);
    w_u8(&w, 0); /* null compression */

    size_t extlen_at = w.len;
    w_u16(&w, 0);

    const char *sni = (cfg->sni && *cfg->sni) ? cfg->sni : "localhost";
    if (strlen(sni) > 255)
        return -1;
    ext_server_name(&w, sni);
    ext_supported_groups(&w, t->no_pq);
    ext_signature_algorithms(&w);
    ext_supported_versions(&w);
    ext_key_share(&w, t->no_pq, t->mlkem_ek, t->client_pub);
    ext_alpn(&w, (cfg->alpn && *cfg->alpn) ? cfg->alpn : "h2");
    ext_psk_modes(&w);
    /* empty session_ticket */
    w_u16(&w, 0x0023);
    w_u16(&w, 0);
    /* Randomized TLS padding extension (RFC 7685) breaks fixed ClientHello length fingerprints. */
    {
        size_t pad_len = (size_t)nk_range_rand(16, 95);
        uint8_t zeros[96];
        memset(zeros, 0, pad_len);
        w_u16(&w, 0x0015);
        w_u16(&w, (uint16_t)pad_len);
        w_bytes(&w, zeros, pad_len);
    }

    if (w.ovf)
        return -1;
    patch_u16(out + extlen_at, w.len - extlen_at - 2);
    out[1] = (uint8_t)((w.len - 4) >> 16);
    out[2] = (uint8_t)((w.len - 4) >> 8);
    out[3] = (uint8_t)(w.len - 4);
    (void)sid_at;
    *outlen = w.len;
    return 0;
}

/* ------------------------------------------------------------------ */
/* REALITY authentication                                              */
/* ------------------------------------------------------------------ */

static int reality_auth(nk_reality *t, const nk_tls_cfg *cfg, uint8_t *hello, size_t hello_len,
                        char *err, size_t errlen)
{
    uint8_t shared[32];
    if (nk_x25519_shared(shared, t->client_priv, cfg->reality_pubkey) != 0) {
        snprintf(err, errlen, "reality: key agreement failed");
        return -1;
    }
    uint8_t prk[32];
    int krc = nk_hkdf_extract_sha256(t->random, 20, shared, 32, prk) != 0 ||
              nk_hkdf_expand_sha256(prk, (const uint8_t *)"REALITY", 7, t->auth_key, 32) != 0;
    nk_memzero(shared, sizeof(shared));
    nk_memzero(prk, sizeof(prk));
    if (krc) {
        snprintf(err, errlen, "reality: auth key derivation failed");
        return -1;
    }

    uint8_t plain[16];
    memset(plain, 0, sizeof(plain));
    plain[0] = REALITY_VERSION_MAJOR;
    plain[1] = REALITY_VERSION_MINOR;
    plain[2] = REALITY_VERSION_PATCH;
    plain[3] = 0;
    uint32_t now = (uint32_t)time(NULL);
    plain[4] = (uint8_t)(now >> 24);
    plain[5] = (uint8_t)(now >> 16);
    plain[6] = (uint8_t)(now >> 8);
    plain[7] = (uint8_t)now;
    if (cfg->reality_shortid && cfg->reality_shortid_len) {
        size_t n = cfg->reality_shortid_len > 8 ? 8 : cfg->reality_shortid_len;
        memcpy(plain + 8, cfg->reality_shortid, n);
    }

    /* AAD is the ClientHello with the session id field zeroed, which is how
     * the message was built. Seal replaces the session id with ct||tag. */
    uint8_t sealed[32];
    size_t slen = 0;
    int src = nk_aead_seal(NK_AEAD_AES256GCM, t->auth_key, t->random + 20, hello, hello_len, plain,
                           sizeof(plain), sealed, &slen);
    nk_memzero(plain, sizeof(plain));
    if (src != 0 || slen != 32) {
        snprintf(err, errlen, "reality: session sealing failed");
        return -1;
    }
    memcpy(hello + 39, sealed, 32);
    return 0;
}

/* ------------------------------------------------------------------ */
/* ServerHello                                                         */
/* ------------------------------------------------------------------ */

static int parse_server_hello(nk_reality *t, const uint8_t *body, size_t len,
                              uint8_t *server_share, size_t *share_len, int *group, int *hrr,
                              char *err, size_t errlen)
{
    static const uint8_t hrr_random[32] = {
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65,
        0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2,
        0xC8, 0xA8, 0x33, 0x9C
    };
    *hrr = 0;
    if (len < 2 + 32 + 1 + 2 + 1 + 2) {
        snprintf(err, errlen, "reality: short ServerHello");
        return -1;
    }
    if (rd_u16(body) != 0x0303) {
        snprintf(err, errlen, "reality: invalid ServerHello legacy version");
        return -1;
    }
    const uint8_t *p = body + 2;
    if (!memcmp(p, hrr_random, 32)) {
        *hrr = 1;
        return 0;
    }
    p += 32;
    size_t sid = *p++;
    if (sid > 32 || (size_t)(body + len - p) < sid + 2 + 1 + 2) {
        snprintf(err, errlen, "reality: malformed ServerHello session id");
        return -1;
    }
    p += sid;
    uint16_t suite = rd_u16(p);
    if (p[2] != 0) {
        snprintf(err, errlen, "reality: non-zero compression method");
        return -1;
    }
    p += 2 + 1;
    size_t extlen = rd_u16(p);
    p += 2;
    if ((size_t)(body + len - p) != extlen) {
        snprintf(err, errlen, "reality: malformed ServerHello extensions length");
        return -1;
    }

    t->aead = suite == 0x1303 ? NK_AEAD_CHACHA20POLY1305 : NK_AEAD_AES128GCM;
    if (suite != 0x1303 && suite != 0x1301) {
        snprintf(err, errlen, "reality: unsupported cipher suite 0x%04x", suite);
        return -1;
    }
    t->key_len = suite == 0x1303 ? 32 : 16;

    int have_versions = 0, have_share = 0;
    const uint8_t *ep = p;
    const uint8_t *ee = p + extlen;
    while (ep < ee) {
        if ((size_t)(ee - ep) < 4) {
            snprintf(err, errlen, "reality: truncated ServerHello extension header");
            return -1;
        }
        uint16_t type = rd_u16(ep);
        size_t elen = rd_u16(ep + 2);
        ep += 4;
        if ((size_t)(ee - ep) < elen) {
            snprintf(err, errlen, "reality: truncated ServerHello extension");
            return -1;
        }
        if (type == 0x002b) {
            if (have_versions || elen != 2 || rd_u16(ep) != 0x0304) {
                snprintf(err, errlen, "reality: server did not choose TLS 1.3");
                return -1;
            }
            have_versions = 1;
        } else if (type == 0x0033) {
            if (have_share || elen < 4) {
                snprintf(err, errlen, "reality: malformed server key share");
                return -1;
            }
            uint16_t grp = rd_u16(ep);
            size_t klen = rd_u16(ep + 2);
            if (elen != 4 + klen) {
                snprintf(err, errlen, "reality: malformed server key share");
                return -1;
            }
            if (grp == 29 && klen == 32) {
                memcpy(server_share, ep + 4, 32);
                *share_len = 32;
                *group = 29;
                have_share = 1;
            } else if (grp == 4588 && klen == NK_MLKEM768_CT + 32) {
                memcpy(server_share, ep + 4, klen);
                *share_len = klen;
                *group = 4588;
                have_share = 1;
            } else {
                snprintf(err, errlen, "reality: unsupported server key share (group %u)", grp);
                return -1;
            }
        }
        ep += elen;
    }
    if (!have_versions || !have_share) {
        snprintf(err, errlen, "reality: incomplete ServerHello");
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Certificate parsing                                                 */
/* ------------------------------------------------------------------ */

typedef struct {
    const uint8_t *p;
    size_t len;
} der;

static int der_tlv(der *d, uint8_t *tag, const uint8_t **val, size_t *vlen)
{
    if (d->len < 2)
        return -1;
    uint8_t t = d->p[0];
    size_t l = d->p[1];
    size_t off = 2;
    if (l & 0x80) {
        int n = (int)(l & 0x7f);
        if (n == 0 || n > 4 || d->len < 2 + (size_t)n)
            return -1;
        l = 0;
        for (int i = 0; i < n; i++)
            l = (l << 8) | d->p[2 + i];
        off += (size_t)n;
    }
    if (l > d->len - off)
        return -1;
    *tag = t;
    *val = d->p + off;
    *vlen = l;
    d->p += off + l;
    d->len -= off + l;
    return 0;
}

/* Extracts the leaf certificate's Ed25519 SPKI and signature. */
static int cert_extract(const uint8_t *cert, size_t certlen, const uint8_t **pubkey,
                        const uint8_t **signature, size_t *siglen)
{
    der outer = { cert, certlen };
    uint8_t tag;
    const uint8_t *val;
    size_t vlen;

    if (der_tlv(&outer, &tag, &val, &vlen) != 0 || tag != 0x30)
        return -1;
    der seq = { val, vlen };

    if (der_tlv(&seq, &tag, &val, &vlen) != 0 || tag != 0x30)
        return -1;
    der tbs = { val, vlen };

    if (der_tlv(&seq, &tag, &val, &vlen) != 0 || tag != 0x30)
        return -1; /* signatureAlgorithm */
    if (der_tlv(&seq, &tag, &val, &vlen) != 0 || tag != 0x03 || vlen < 2 || val[0] != 0)
        return -1; /* signatureValue */
    *signature = val + 1; /* skip unused-bits byte */
    *siglen = vlen - 1;

    /* Walk tbsCertificate and find the 5th SEQUENCE: sigalg, issuer,
     * validity, subject, subjectPublicKeyInfo. */
    int seqno = 0;
    der spki = { NULL, 0 };
    while (tbs.len) {
        if (der_tlv(&tbs, &tag, &val, &vlen) != 0)
            return -1;
        if (tag == 0x30) {
            seqno++;
            if (seqno == 5) {
                spki.p = val;
                spki.len = vlen;
                break;
            }
        }
    }
    if (!spki.p)
        return -1;
    if (der_tlv(&spki, &tag, &val, &vlen) != 0 || tag != 0x30)
        return -1; /* algorithm */
    /* Require Ed25519 OID 1.3.101.112 (06 03 2b 65 70) */
    {
        static const uint8_t ed25519_oid[3] = { 0x2b, 0x65, 0x70 };
        der alg = { val, vlen };
        uint8_t atag;
        const uint8_t *aval;
        size_t alen;
        if (der_tlv(&alg, &atag, &aval, &alen) != 0 || atag != 0x06 || alen != 3 ||
            memcmp(aval, ed25519_oid, 3) != 0)
            return -1;
    }
    if (der_tlv(&spki, &tag, &val, &vlen) != 0 || tag != 0x03 || vlen != 33 || val[0] != 0)
        return -1;
    *pubkey = val + 1;
    return 0;
}

static int check_reality_cert(nk_reality *t, const uint8_t *body, size_t len,
                              uint8_t out_pub[32], char *err, size_t errlen)
{
    if (len < 4) {
        snprintf(err, errlen, "reality: truncated Certificate message");
        return -1;
    }
    size_t ctxlen = body[0];
    if (ctxlen != 0 || len - 1 < 3) {
        snprintf(err, errlen, "reality: invalid Certificate context");
        return -1;
    }
    const uint8_t *p = body + 1;
    size_t listlen = rd_u24(p);
    p += 3;
    if ((size_t)(body + len - p) < listlen || listlen < 3) {
        snprintf(err, errlen, "reality: truncated Certificate list");
        return -1;
    }
    size_t clen = rd_u24(p);
    p += 3;
    if (clen > listlen - 3 || clen == 0) {
        snprintf(err, errlen, "reality: invalid leaf Certificate length");
        return -1;
    }

    const uint8_t *pub = NULL, *sig = NULL;
    size_t siglen = 0;
    if (cert_extract(p, clen, &pub, &sig, &siglen) != 0 || siglen != 64) {
        snprintf(err, errlen, "reality: cannot parse server certificate");
        return -1;
    }
    uint8_t mac[64];
    int ok = nk_hmac_sha512(t->auth_key, 32, pub, 32, mac) == 0 &&
             nk_ct_memcmp(mac, sig, 64) == 0;
    nk_memzero(mac, sizeof(mac));
    if (!ok) {
        snprintf(err, errlen, "reality: server authentication failed (real certificate?)");
        return -1;
    }
    memcpy(out_pub, pub, 32);
    return 0;
}

/* ------------------------------------------------------------------ */
/* connection                                                          */
/* ------------------------------------------------------------------ */

nk_reality *nk_reality_connect(int fd, const nk_tls_cfg *cfg, char *err, size_t errlen)
{
    nk_reality *t = (nk_reality *)calloc(1, sizeof(*t));
    if (!t) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    if (pthread_mutex_init(&t->writer, NULL)) {
        free(t);
        snprintf(err, errlen, "reality: cannot initialize writer");
        return NULL;
    }
    t->fd = fd;
    t->no_pq = cfg->no_pq ? 1 : 0;
    if (cfg->tcp_frag && cfg->tcp_frag->enabled) {
        t->frag = *cfg->tcp_frag;
        /* REALITY servers authenticate the single ClientHello TLS record;
         * splitting it into multiple TLS records causes fallback to the real site. */
        if (t->frag.sni_split_record) {
            t->frag.sni_split_record = 0;
            t->frag.sni_split_packet = 1;
        }
        if (t->frag.tlshello) {
            t->frag.tlshello = 0;
            if (!t->frag.packets_from) {
                t->frag.packets_from = 1;
                t->frag.packets_to = 1;
            }
        }
        t->has_frag = 1;
    }

    if (nk_x25519_keypair(t->client_pub, t->client_priv) != 0 ||
        (!t->no_pq && nk_mlkem768_keypair(t->mlkem_ek, t->mlkem_dk) != 0) ||
        nk_rand_bytes(t->random, 32) != 0) {
        snprintf(err, errlen, "reality: key generation failed");
        goto fail;
    }

    uint8_t *ch = t->scratch;
    uint8_t *body = t->scratch + 4096;
    size_t chlen = 0;
    if (build_client_hello(t, cfg, ch, 4096, &chlen) != 0) {
        snprintf(err, errlen, "reality: ClientHello build failed");
        goto fail;
    }
    if (reality_auth(t, cfg, ch, chlen, err, errlen) != 0)
        goto fail;
    if (transcript_append(t, ch, chlen) != 0 ||
        write_record(t, EPOCH_PLAIN, 22, ch, chlen, err, errlen) != 0)
        goto fail;

    /* ServerHello (plaintext, handshake record) */
    hs_reader r;
    memset(&r, 0, sizeof(r));
    r.t = t;
    r.epoch = EPOCH_PLAIN;
    uint8_t type = 0;
    size_t blen = 0;
    if (hsr_msg(&r, &type, body, 8192, &blen, err, errlen) != 0)
        goto fail;
    if (type != 2) {
        snprintf(err, errlen, "reality: expected ServerHello, got %u", type);
        goto fail;
    }
    if (r.pos != r.len) {
        snprintf(err, errlen, "reality: trailing plaintext after ServerHello");
        goto fail;
    }
    uint8_t server_share[NK_MLKEM768_CT + 32];
    size_t share_len = 0;
    int share_group = 0;
    int hrr = 0;
    if (parse_server_hello(t, body, blen, server_share, &share_len, &share_group, &hrr, err,
                           errlen) != 0)
        goto fail;
    if (hrr) {
        snprintf(err, errlen, "reality: HelloRetryRequest is not supported");
        goto fail;
    }
    /* append ServerHello with header */
    {
        uint8_t hdr[4] = { 2, (uint8_t)(blen >> 16), (uint8_t)(blen >> 8), (uint8_t)blen };
        if (transcript_append(t, hdr, 4) != 0 || transcript_append(t, body, blen) != 0)
            goto fail;
    }

    /* handshake secret */
    {
        uint8_t shared[64];
        size_t shared_len = 0;
        if (share_group == 4588) {
            uint8_t mss[32], xss[32];
            int krc = nk_mlkem768_decaps(mss, server_share, t->mlkem_dk) != 0 ||
                      nk_x25519_shared(xss, t->client_priv, server_share + NK_MLKEM768_CT) != 0;
            if (!krc) {
                memcpy(shared, mss, 32);
                memcpy(shared + 32, xss, 32);
                shared_len = 64;
            }
            nk_memzero(mss, sizeof(mss));
            nk_memzero(xss, sizeof(xss));
            if (krc) {
                nk_memzero(shared, sizeof(shared));
                snprintf(err, errlen, "reality: hybrid key agreement failed");
                goto fail;
            }
        } else {
            if (nk_x25519_shared(shared, t->client_priv, server_share) != 0) {
                nk_memzero(shared, sizeof(shared));
                snprintf(err, errlen, "reality: shared secret failed");
                goto fail;
            }
            shared_len = 32;
        }
        uint8_t zeros[32] = { 0 };
        uint8_t early[32], derived[32], empty_hash[32];
        int ksrc = nk_sha256("", 0, empty_hash) != 0 ||
                   nk_hkdf_extract_sha256(NULL, 0, zeros, 32, early) != 0 ||
                   derive_secret_th(early, "derived", empty_hash, derived) != 0 ||
                   nk_hkdf_extract_sha256(derived, 32, shared, shared_len, t->hs_secret) != 0;
        nk_memzero(shared, sizeof(shared));
        nk_memzero(early, sizeof(early));
        nk_memzero(derived, sizeof(derived));
        if (ksrc) {
            snprintf(err, errlen, "reality: key schedule failed");
            goto fail;
        }
        uint8_t th[32];
        if (transcript_hash(t, th) != 0 ||
            derive_secret_th(t->hs_secret, "c hs traffic", th, t->c_hs_secret) != 0 ||
            derive_secret_th(t->hs_secret, "s hs traffic", th, t->s_hs_secret) != 0 ||
            derive_key_iv(t->c_hs_secret, t->key_len, t->c_hs_key, t->c_hs_iv) != 0 ||
            derive_key_iv(t->s_hs_secret, t->key_len, t->s_hs_key, t->s_hs_iv) != 0) {
            snprintf(err, errlen, "reality: handshake key derivation failed");
            goto fail;
        }
        t->hs_read_active = 1;
        t->hs_write_active = 1;
        t->c_hs_seq = t->s_hs_seq = 0;
    }

    /* EncryptedExtensions -> Certificate -> CertificateVerify -> Finished */
    r.epoch = EPOCH_HS_S2C;
    int state = 0; /* 0=EE, 1=Cert, 2=CertVerify, 3=Finished */
    uint8_t server_pub[32];
    memset(server_pub, 0, sizeof(server_pub));
    while (state < 4) {
        if (hsr_msg(&r, &type, body, 8192, &blen, err, errlen) != 0)
            goto fail;
        uint8_t mhdr[4] = { type, (uint8_t)(blen >> 16), (uint8_t)(blen >> 8), (uint8_t)blen };

        if (type == 8 && state == 0) { /* EncryptedExtensions */
            if (transcript_append(t, mhdr, 4) != 0 || transcript_append(t, body, blen) != 0)
                goto fail;
            state = 1;
        } else if (type == 11 && state == 1) { /* Certificate */
            if (check_reality_cert(t, body, blen, server_pub, err, errlen) != 0)
                goto fail;
            if (transcript_append(t, mhdr, 4) != 0 || transcript_append(t, body, blen) != 0)
                goto fail;
            state = 2;
        } else if (type == 15 && state == 2) { /* CertificateVerify */
            if (blen != 4 + 64 || rd_u16(body) != 0x0807 || rd_u16(body + 2) != 64) {
                snprintf(err, errlen, "reality: invalid CertificateVerify");
                goto fail;
            }
            uint8_t th[32], cv_in[64 + 34 + 32];
            memset(cv_in, 0x20, 64);
            memcpy(cv_in + 64, "TLS 1.3, server CertificateVerify", 34); /* includes NUL */
            if (transcript_hash(t, th) != 0) {
                snprintf(err, errlen, "reality: transcript hash failed");
                goto fail;
            }
            memcpy(cv_in + 64 + 34, th, 32);
            if (nk_ed25519_verify(body + 4, cv_in, sizeof(cv_in), server_pub) != 0) {
                snprintf(err, errlen, "reality: CertificateVerify signature invalid");
                goto fail;
            }
            if (transcript_append(t, mhdr, 4) != 0 || transcript_append(t, body, blen) != 0)
                goto fail;
            state = 3;
        } else if (type == 20 && state == 3) { /* Finished */
            uint8_t th[32], fk[32], want[32];
            int fok = transcript_hash(t, th) == 0 &&
                      expand_label(t->s_hs_secret, "finished", NULL, 0, fk, 32) == 0 &&
                      nk_hmac_sha256(fk, 32, th, 32, want) == 0 && blen == 32 &&
                      nk_ct_memcmp(want, body, 32) == 0;
            nk_memzero(fk, sizeof(fk));
            nk_memzero(want, sizeof(want));
            if (!fok) {
                snprintf(err, errlen, "reality: server Finished verification failed");
                goto fail;
            }
            if (r.pos != r.len) {
                snprintf(err, errlen, "reality: trailing handshake data after Finished");
                goto fail;
            }
            if (transcript_append(t, mhdr, 4) != 0 || transcript_append(t, body, blen) != 0)
                goto fail;
            state = 4;
        } else {
            snprintf(err, errlen, "reality: unexpected handshake message %u (state %d)", type,
                     state);
            goto fail;
        }
    }

    /* application secrets */
    {
        uint8_t zeros[32] = { 0 };
        uint8_t empty_hash[32], derived[32], th[32];
        if (nk_sha256("", 0, empty_hash) != 0 ||
            derive_secret_th(t->hs_secret, "derived", empty_hash, derived) != 0 ||
            nk_hkdf_extract_sha256(derived, 32, zeros, 32, t->master) != 0 ||
            transcript_hash(t, th) != 0 ||
            derive_secret_th(t->master, "c ap traffic", th, t->c_ap_secret) != 0 ||
            derive_secret_th(t->master, "s ap traffic", th, t->s_ap_secret) != 0 ||
            derive_key_iv(t->c_ap_secret, t->key_len, t->c_ap_key, t->c_ap_iv) != 0 ||
            derive_key_iv(t->s_ap_secret, t->key_len, t->s_ap_key, t->s_ap_iv) != 0) {
            snprintf(err, errlen, "reality: application key derivation failed");
            goto fail;
        }
    }

    /* client Finished */
    {
        uint8_t th[32], fk[32], verify[32];
        int crc = transcript_hash(t, th) != 0 ||
                  expand_label(t->c_hs_secret, "finished", NULL, 0, fk, 32) != 0 ||
                  nk_hmac_sha256(fk, 32, th, 32, verify) != 0;
        nk_memzero(fk, sizeof(fk));
        if (crc) {
            nk_memzero(verify, sizeof(verify));
            snprintf(err, errlen, "reality: client Finished failed");
            goto fail;
        }
        uint8_t msg[36] = { 20, 0, 0, 32 };
        memcpy(msg + 4, verify, 32);
        nk_memzero(verify, sizeof(verify));
        if (write_record(t, EPOCH_HS_C2S, 22, msg, sizeof(msg), err, errlen) != 0)
            goto fail;
    }

    t->c_ap_ctx = nk_aead_ctx_new(t->aead, t->c_ap_key);
    t->s_ap_ctx = nk_aead_ctx_new(t->aead, t->s_ap_key);
    if (!t->c_ap_ctx || !t->s_ap_ctx) {
        snprintf(err, errlen, "reality: aead context init failed");
        goto fail;
    }
    free(t->transcript);
    t->transcript = NULL;
    t->transcript_len = t->transcript_cap = 0;

    /* Scrub ephemeral handshake secrets for forward secrecy. */
    nk_memzero(t->client_priv, sizeof(t->client_priv));
    nk_memzero(t->mlkem_dk, sizeof(t->mlkem_dk));
    nk_memzero(t->auth_key, sizeof(t->auth_key));
    nk_memzero(t->hs_secret, sizeof(t->hs_secret));
    nk_memzero(t->master, sizeof(t->master));
    nk_memzero(t->c_hs_secret, sizeof(t->c_hs_secret));
    nk_memzero(t->s_hs_secret, sizeof(t->s_hs_secret));
    nk_memzero(t->c_hs_key, sizeof(t->c_hs_key));
    nk_memzero(t->s_hs_key, sizeof(t->s_hs_key));
    nk_memzero(t->c_hs_iv, sizeof(t->c_hs_iv));
    nk_memzero(t->s_hs_iv, sizeof(t->s_hs_iv));
    t->hs_read_active = 0;
    t->hs_write_active = 0;

    t->ap_read_active = 1;
    t->ap_write_active = 1;
    t->c_ap_seq = t->s_ap_seq = 0;
    return t;

fail:
    nk_reality_close(t);
    return NULL;
}

/* Rotate client write traffic keys after sending a KeyUpdate message under the old key. */
static int rotate_client_write_keys(nk_reality *t, char *err, size_t errlen)
{
    uint8_t next_secret[32], next_key[32], next_iv[12];
    if (expand_label(t->c_ap_secret, "traffic upd", NULL, 0, next_secret, 32) != 0 ||
        derive_key_iv(next_secret, t->key_len, next_key, next_iv) != 0) {
        nk_memzero(next_secret, sizeof(next_secret));
        nk_memzero(next_key, sizeof(next_key));
        nk_memzero(next_iv, sizeof(next_iv));
        snprintf(err, errlen, "reality: KeyUpdate write derivation failed");
        return -1;
    }
    nk_aead_ctx *new_c = nk_aead_ctx_new(t->aead, next_key);
    if (!new_c) {
        nk_memzero(next_secret, sizeof(next_secret));
        nk_memzero(next_key, sizeof(next_key));
        nk_memzero(next_iv, sizeof(next_iv));
        snprintf(err, errlen, "reality: KeyUpdate aead init failed");
        return -1;
    }
    memcpy(t->c_ap_secret, next_secret, 32);
    memcpy(t->c_ap_key, next_key, 32);
    memcpy(t->c_ap_iv, next_iv, 12);
    nk_memzero(next_secret, sizeof(next_secret));
    nk_memzero(next_key, sizeof(next_key));
    nk_memzero(next_iv, sizeof(next_iv));
    nk_aead_ctx_free(t->c_ap_ctx);
    t->c_ap_ctx = new_c;
    t->c_ap_seq = 0;
    return 0;
}

static int key_update(nk_reality *t, int requested, char *err, size_t errlen)
{
    uint8_t next_s_secret[32], next_s_key[32], next_s_iv[12];
    if (expand_label(t->s_ap_secret, "traffic upd", NULL, 0, next_s_secret, 32) != 0 ||
        derive_key_iv(next_s_secret, t->key_len, next_s_key, next_s_iv) != 0) {
        nk_memzero(next_s_secret, sizeof(next_s_secret));
        nk_memzero(next_s_key, sizeof(next_s_key));
        nk_memzero(next_s_iv, sizeof(next_s_iv));
        snprintf(err, errlen, "reality: KeyUpdate read derivation failed");
        return -1;
    }
    nk_aead_ctx *new_s = nk_aead_ctx_new(t->aead, next_s_key);
    if (!new_s) {
        nk_memzero(next_s_secret, sizeof(next_s_secret));
        nk_memzero(next_s_key, sizeof(next_s_key));
        nk_memzero(next_s_iv, sizeof(next_s_iv));
        snprintf(err, errlen, "reality: KeyUpdate aead init failed");
        return -1;
    }
    memcpy(t->s_ap_secret, next_s_secret, 32);
    memcpy(t->s_ap_key, next_s_key, 32);
    memcpy(t->s_ap_iv, next_s_iv, 12);
    nk_memzero(next_s_secret, sizeof(next_s_secret));
    nk_memzero(next_s_key, sizeof(next_s_key));
    nk_memzero(next_s_iv, sizeof(next_s_iv));
    nk_aead_ctx_free(t->s_ap_ctx);
    t->s_ap_ctx = new_s;
    t->s_ap_seq = 0;

    /* RFC 8446 §4.6.3: only rotate client write keys when update_requested == 1,
     * and encrypt the KeyUpdate reply under the OLD write key/IV before rotating. */
    if (requested) {
        uint8_t msg[5] = { 24, 0, 0, 1, 0 };
        if (write_record(t, EPOCH_AP_C2S, 22, msg, sizeof(msg), err, errlen) != 0)
            return -1;
        return rotate_client_write_keys(t, err, errlen);
    }
    return 0;
}

ssize_t nk_reality_read(nk_reality *t, void *buf, size_t len)
{
    if (!t)
        return -1;
    int empty_recs = 0;
    for (;;) {
        if (t->app_pos < t->app_len) {
            size_t n = t->app_len - t->app_pos;
            if (n > len)
                n = len;
            memcpy(buf, t->app + t->app_pos, n);
            t->app_pos += n;
            return (ssize_t)n;
        }
        if (t->app_eof)
            return 0;
        char err[128];
        uint8_t type = 0;
        size_t n = 0;
        if (read_record(t, EPOCH_AP_S2C, &type, t->app, &n, err, sizeof(err)) != 0) {
            NK_LOGD("reality: %s", err);
            return -1;
        }
        if (type == 23) {
            if (n == 0) {
                if (++empty_recs > 16)
                    return -1;
                continue;
            }
            empty_recs = 0;
            t->app_len = n;
            t->app_pos = 0;
        } else if (type == 22) {
            /* post-handshake message(s): NewSessionTicket or KeyUpdate */
            size_t o = 0;
            while (o + 4 <= n) {
                uint8_t mt = t->app[o];
                size_t ml = ((size_t)t->app[o + 1] << 16) | ((size_t)t->app[o + 2] << 8) |
                            t->app[o + 3];
                if (ml > n - (o + 4))
                    break;
                if (mt == 24) {
                    if (ml != 1 || t->app[o + 4] > 1)
                        return -1;
                    int req = t->app[o + 4] == 1;
                    /* A post-handshake reply and an upload can now share
                     * the same socket, sequence number and record buffer. */
                    pthread_mutex_lock(&t->writer);
                    int rc = key_update(t, req, err, sizeof(err));
                    pthread_mutex_unlock(&t->writer);
                    if (rc != 0) {
                        NK_LOGD("%s", err);
                        return -1;
                    }
                }
                o += 4 + ml;
            }
        } else if (type == 21) {
            if (n >= 2 && t->app[1] == 0) { /* close_notify */
                t->app_eof = 1;
                return 0;
            }
            NK_LOGD("reality: alert %d", n >= 2 ? t->app[1] : -1);
            return -1;
        } else {
            return -1;
        }
    }
}

ssize_t nk_reality_write(nk_reality *t, const void *buf, size_t len)
{
    if (!t)
        return -1;
    char err[128];
    pthread_mutex_lock(&t->writer);
    /* Rekey before RFC 8446 §5.5 AES-128-GCM record limit (2^24.5). */
    if (t->aead == NK_AEAD_AES128GCM && t->c_ap_seq >= (1ULL << 23)) {
        uint8_t ku[5] = { 24, 0, 0, 1, 0 };
        if (write_record(t, EPOCH_AP_C2S, 22, ku, sizeof(ku), err, sizeof(err)) != 0 ||
            rotate_client_write_keys(t, err, sizeof(err)) != 0) {
            pthread_mutex_unlock(&t->writer);
            NK_LOGD("reality: %s", err);
            return -1;
        }
    }
    int rc = write_record(t, EPOCH_AP_C2S, 23, (const uint8_t *)buf, len, err, sizeof(err));
    pthread_mutex_unlock(&t->writer);
    if (rc != 0) {
        NK_LOGD("reality: %s", err);
        return -1;
    }
    return (ssize_t)len;
}

int nk_reality_pending(const nk_reality *t)
{
    return t && (t->app_pos < t->app_len || t->rd_pos < t->rd_len);
}

size_t nk_reality_drain_raw(nk_reality *t, void *buf, size_t len)
{
    if (!t || !buf || !len || t->rd_pos >= t->rd_len)
        return 0;
    size_t avail = t->rd_len - t->rd_pos;
    size_t take = avail < len ? avail : len;
    memcpy(buf, t->rd_buf + t->rd_pos, take);
    t->rd_pos += take;
    return take;
}

void nk_reality_close(nk_reality *t)
{
    if (!t)
        return;
    nk_aead_ctx_free(t->c_ap_ctx);
    nk_aead_ctx_free(t->s_ap_ctx);
    pthread_mutex_destroy(&t->writer);
    free(t->transcript);
    nk_memzero(t, sizeof(*t));
    free(t);
}

/* ------------------------------------------------------------------ */
/* Standard TLS 1.3 Client with RFC 9849 Encrypted Client Hello (ECH)  */
/* ------------------------------------------------------------------ */

static void ext_ech_sig_algs(wbuf *w)
{
#if defined(NK_TLS_OPENSSL)
    static const uint16_t algs[] = {
        0x0403, /* ecdsa_secp256r1_sha256 */
        0x0503, /* ecdsa_secp384r1_sha384 */
        0x0804, /* rsa_pss_rsae_sha256 */
        0x0805, /* rsa_pss_rsae_sha384 */
        0x0806, /* rsa_pss_rsae_sha512 */
        0x0807  /* ed25519 */
    };
#else
    static const uint16_t algs[] = {
        0x0403, /* ecdsa_secp256r1_sha256 */
        0x0503, /* ecdsa_secp384r1_sha384 */
        0x0804, /* rsa_pss_rsae_sha256 */
        0x0805, /* rsa_pss_rsae_sha384 */
        0x0806  /* rsa_pss_rsae_sha512 */
    };
#endif
    w_u16(w, 0x000d);
    w_u16(w, (uint16_t)(2 + sizeof(algs)));
    w_u16(w, (uint16_t)sizeof(algs));
    for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++)
        w_u16(w, algs[i]);
}

static void ext_cookie(wbuf *w, const uint8_t *cookie, size_t cookie_len)
{
    if (!cookie || !cookie_len || cookie_len > 65530u)
        return;
    w_u16(w, 0x002c);
    w_u16(w, (uint16_t)(cookie_len + 2));
    w_u16(w, (uint16_t)cookie_len);
    w_bytes(w, cookie, cookie_len);
}

/* Build either ClientHelloInner (with 4-byte hs header + legacy_sid) or
 * EncodedClientHelloInner (no 4-byte hs header, 0-length legacy_sid). */
static int build_ech_inner_ch(const uint8_t random[32], const uint8_t *sid, size_t sid_len,
                              int with_hs_hdr, const char *sni, const char *alpn,
                              int no_pq, const uint8_t *mlkem_ek, const uint8_t pub[32],
                              const uint8_t *cookie, size_t cookie_len,
                              uint8_t *out, size_t cap, size_t *out_len)
{
    wbuf w = { out, 0, cap, 0 };
    if (with_hs_hdr) {
        w_u8(&w, 1);
        w_u24(&w, 0);
    }
    w_u16(&w, 0x0303);
    w_bytes(&w, random, 32);
    w_u8(&w, (uint8_t)sid_len);
    if (sid_len)
        w_bytes(&w, sid, sid_len);

    w_u16(&w, 4);
    int aes = nk_prefer_aes();
    w_u16(&w, aes ? 0x1301 : 0x1303);
    w_u16(&w, aes ? 0x1303 : 0x1301);
    w_u8(&w, 1);
    w_u8(&w, 0);

    size_t extlen_at = w.len;
    w_u16(&w, 0);

    if (sni && *sni && !nk_ip_is_literal(sni)) {
        if (strlen(sni) > 255)
            return -1;
        ext_server_name(&w, sni);
    }
    ext_supported_groups(&w, no_pq);
    ext_ech_sig_algs(&w);
    ext_supported_versions(&w);
    ext_key_share(&w, no_pq, mlkem_ek, pub);
    if (alpn && *alpn)
        ext_alpn(&w, alpn);
    ext_psk_modes(&w);
    if (cookie && cookie_len)
        ext_cookie(&w, cookie, cookie_len);
    /* RFC 9849 §5.1: ECH inner extension = type 0xfe0d, data { 0x01 (inner) } */
    w_u16(&w, NK_ECH_EXT_TYPE);
    w_u16(&w, 1);
    w_u8(&w, 1);

    if (w.ovf)
        return -1;
    patch_u16(out + extlen_at, w.len - extlen_at - 2);
    if (with_hs_hdr) {
        out[1] = (uint8_t)((w.len - 4) >> 16);
        out[2] = (uint8_t)((w.len - 4) >> 8);
        out[3] = (uint8_t)(w.len - 4);
    }
    *out_len = w.len;
    return 0;
}

/* Build ClientHelloOuter with placeholder zeros for ECH payload, returning
 * payload_off so the caller can compute ClientHelloOuterAAD = out[4..len]
 * and then seal the HPKE ciphertext straight into out[payload_off..]. */
static int build_ech_outer_ch(const uint8_t outer_random[32], const uint8_t sid[32],
                              const nk_ech_config *ech, const char *alpn,
                              const uint8_t outer_pub[32],
                              const uint8_t *enc, size_t enc_len, size_t payload_len,
                              const uint8_t *cookie, size_t cookie_len,
                              uint8_t *out, size_t cap, size_t *out_len, size_t *payload_off)
{
    wbuf w = { out, 0, cap, 0 };
    w_u8(&w, 1);
    w_u24(&w, 0);
    w_u16(&w, 0x0303);
    w_bytes(&w, outer_random, 32);
    w_u8(&w, 32);
    w_bytes(&w, sid, 32);

    w_u16(&w, 4);
    int aes = nk_prefer_aes();
    w_u16(&w, aes ? 0x1301 : 0x1303);
    w_u16(&w, aes ? 0x1303 : 0x1301);
    w_u8(&w, 1);
    w_u8(&w, 0);

    size_t extlen_at = w.len;
    w_u16(&w, 0);

    ext_server_name(&w, ech->public_name);
    ext_supported_groups(&w, 1); /* compact X25519 for outer */
    ext_ech_sig_algs(&w);
    ext_supported_versions(&w);
    ext_key_share(&w, 1, NULL, outer_pub);
    if (alpn && *alpn)
        ext_alpn(&w, alpn);
    ext_psk_modes(&w);
    if (cookie && cookie_len)
        ext_cookie(&w, cookie, cookie_len);

    /* RFC 9849 §5.1: ECH outer extension */
    size_t ech_ext_len = 1 + 2 + 2 + 1 + 2 + enc_len + 2 + payload_len;
    if (ech_ext_len > 0xffffu)
        return -1;
    w_u16(&w, NK_ECH_EXT_TYPE);
    w_u16(&w, (uint16_t)ech_ext_len);
    w_u8(&w, 0); /* ECHClientHelloType.outer */
    w_u16(&w, ech->kdf_id);
    w_u16(&w, ech->aead_id);
    w_u8(&w, ech->config_id);
    w_u16(&w, (uint16_t)enc_len);
    if (enc_len)
        w_bytes(&w, enc, enc_len);
    w_u16(&w, (uint16_t)payload_len);
    *payload_off = w.len;
    if (w.len + payload_len > w.cap)
        return -1;
    memset(w.p + w.len, 0, payload_len);
    w.len += payload_len;

    if (w.ovf)
        return -1;
    patch_u16(out + extlen_at, w.len - extlen_at - 2);
    out[1] = (uint8_t)((w.len - 4) >> 16);
    out[2] = (uint8_t)((w.len - 4) >> 8);
    out[3] = (uint8_t)(w.len - 4);
    *out_len = w.len;
    return 0;
}

static size_t ech_padded_inner_len(size_t enc_len, const char *sni, uint8_t max_name_len)
{
    size_t pad = 0;
    if (sni && *sni && !nk_ip_is_literal(sni)) {
        size_t slen = strlen(sni);
        if (max_name_len > slen)
            pad = (size_t)max_name_len - slen;
    } else {
        pad = (size_t)max_name_len + 9u;
    }
    size_t total = enc_len + pad;
    if (total > 0)
        total += 31u - ((total - 1u) % 32u);
    return total;
}

/* Compute RFC 9849 §7.2 / §7.2.1 8-byte ECH accept confirmation. */
static int ech_compute_confirmation(const uint8_t inner_random[32], const char *label,
                                    const uint8_t *tr, size_t tr_len,
                                    const uint8_t *msg_zeroed, size_t msg_len,
                                    uint8_t out[8])
{
    size_t full = tr_len + msg_len;
    uint8_t *buf = (uint8_t *)malloc(full);
    if (!buf)
        return -1;
    memcpy(buf, tr, tr_len);
    memcpy(buf + tr_len, msg_zeroed, msg_len);
    uint8_t th[32], ext_secret[32];
    int rc = nk_sha256(buf, full, th);
    free(buf);
    if (rc == 0)
        rc = nk_hkdf_extract_sha256(NULL, 0, inner_random, 32, ext_secret);
    if (rc == 0)
        rc = expand_label(ext_secret, label, th, 32, out, 8);
    nk_memzero(ext_secret, sizeof(ext_secret));
    return rc;
}

static int parse_hrr_body(const uint8_t *body, size_t len,
                          uint16_t *selected_group,
                          uint8_t *cookie, size_t cookie_cap, size_t *cookie_len,
                          int *has_ech_conf, size_t *ech_conf_off, uint8_t ech_conf[8],
                          char *err, size_t errlen)
{
    *selected_group = 0;
    *cookie_len = 0;
    *has_ech_conf = 0;
    *ech_conf_off = 0;
    if (len < 2 + 32 + 1 + 2 + 1 + 2) {
        snprintf(err, errlen, "ech: short HelloRetryRequest");
        return -1;
    }
    const uint8_t *p = body + 2 + 32;
    size_t sid = *p++;
    if (sid > 32 || (size_t)(body + len - p) < sid + 2 + 1 + 2) {
        snprintf(err, errlen, "ech: malformed HelloRetryRequest");
        return -1;
    }
    p += sid;
    uint16_t suite = rd_u16(p);
    if ((suite != 0x1301 && suite != 0x1303) || p[2] != 0) {
        snprintf(err, errlen, "ech: unsupported HelloRetryRequest cipher 0x%04x", suite);
        return -1;
    }
    p += 3;
    size_t extlen = rd_u16(p);
    p += 2;
    if ((size_t)(body + len - p) != extlen) {
        snprintf(err, errlen, "ech: malformed HelloRetryRequest extensions");
        return -1;
    }
    int have_v = 0;
    const uint8_t *ep = p;
    const uint8_t *ee = p + extlen;
    while (ep < ee) {
        if ((size_t)(ee - ep) < 4)
            return -1;
        uint16_t et = rd_u16(ep);
        size_t el = rd_u16(ep + 2);
        ep += 4;
        if ((size_t)(ee - ep) < el)
            return -1;
        if (et == 0x002b) {
            if (el != 2 || rd_u16(ep) != 0x0304) {
                snprintf(err, errlen, "ech: HRR did not select TLS 1.3");
                return -1;
            }
            have_v = 1;
        } else if (et == 0x0033) {
            if (el != 2) {
                snprintf(err, errlen, "ech: malformed HRR key_share");
                return -1;
            }
            *selected_group = rd_u16(ep);
        } else if (et == 0x002c) {
            if (el < 2)
                return -1;
            size_t cl = rd_u16(ep);
            if (cl + 2 != el || cl > cookie_cap) {
                snprintf(err, errlen, "ech: malformed HRR cookie");
                return -1;
            }
            memcpy(cookie, ep + 2, cl);
            *cookie_len = cl;
        } else if (et == NK_ECH_EXT_TYPE) {
            if (el != 8) {
                snprintf(err, errlen, "ech: invalid HRR ECH extension length (%zu)", el);
                return -1;
            }
            *has_ech_conf = 1;
            *ech_conf_off = (size_t)(ep - body);
            memcpy(ech_conf, ep, 8);
        }
        ep += el;
    }
    if (!have_v) {
        snprintf(err, errlen, "ech: HRR missing supported_versions");
        return -1;
    }
    return 0;
}

static int parse_ee_ech_retry(const uint8_t *body, size_t len, int *has_ech_ext,
                              uint8_t *retry_out, size_t retry_cap, size_t *retry_len)
{
    *has_ech_ext = 0;
    *retry_len = 0;
    if (len < 2)
        return -1;
    size_t elen = rd_u16(body);
    if (elen + 2 != len)
        return -1;
    const uint8_t *ep = body + 2;
    const uint8_t *ee = ep + elen;
    while (ep < ee) {
        if ((size_t)(ee - ep) < 4)
            return -1;
        uint16_t et = rd_u16(ep);
        size_t l = rd_u16(ep + 2);
        ep += 4;
        if ((size_t)(ee - ep) < l)
            return -1;
        if (et == NK_ECH_EXT_TYPE) {
            *has_ech_ext = 1;
            if (l > 0 && l <= retry_cap) {
                memcpy(retry_out, ep, l);
                *retry_len = l;
            }
        }
        ep += l;
    }
    return 0;
}

/* Parse TLS 1.3 Certificate message into borrowed pointers to DER certs. */
static int parse_tls13_cert_chain(const uint8_t *body, size_t len,
                                  const uint8_t **certs, size_t *cert_lens,
                                  size_t max_certs, size_t *ncerts,
                                  char *err, size_t errlen)
{
    if (len < 4) {
        snprintf(err, errlen, "ech: truncated Certificate message");
        return -1;
    }
    size_t ctx_len = body[0];
    if (1 + ctx_len + 3 > len) {
        snprintf(err, errlen, "ech: malformed Certificate context");
        return -1;
    }
    const uint8_t *p = body + 1 + ctx_len;
    size_t list_len = rd_u24(p);
    p += 3;
    if ((size_t)(body + len - p) != list_len) {
        snprintf(err, errlen, "ech: malformed Certificate list length");
        return -1;
    }
    const uint8_t *end = p + list_len;
    size_t n = 0;
    while (p < end) {
        if ((size_t)(end - p) < 3) {
            snprintf(err, errlen, "ech: truncated Certificate entry");
            return -1;
        }
        size_t clen = rd_u24(p);
        p += 3;
        if (clen == 0 || (size_t)(end - p) < clen + 2) {
            snprintf(err, errlen, "ech: malformed Certificate entry length");
            return -1;
        }
        if (n < max_certs) {
            certs[n] = p;
            cert_lens[n] = clen;
            n++;
        }
        p += clen;
        size_t exlen = rd_u16(p);
        p += 2;
        if ((size_t)(end - p) < exlen) {
            snprintf(err, errlen, "ech: malformed Certificate entry extensions");
            return -1;
        }
        p += exlen;
    }
    if (n == 0) {
        snprintf(err, errlen, "ech: empty Certificate list");
        return -1;
    }
    *ncerts = n;
    return 0;
}

nk_reality *nk_tls13_ech_connect(int fd, const nk_tls_cfg *cfg, int *ech_retry,
                                 char *err, size_t errlen)
{
    if (ech_retry)
        *ech_retry = 0;
    if (!cfg || !cfg->ech_config || !*cfg->ech_config) {
        snprintf(err, errlen, "ech: missing ECH configuration");
        return NULL;
    }

    const char *inner_sni = (cfg->sni && *cfg->sni) ? cfg->sni : "";
    uint8_t ech_list[2048];
    size_t ech_list_len = 0;
    if (nk_ech_resolve(cfg->ech_config, inner_sni, cfg->ca_file, cfg->verify,
                       ech_list, sizeof(ech_list), &ech_list_len, err, errlen) != 0)
        return NULL;

    nk_ech_config ech;
    if (nk_ech_select_config(ech_list, ech_list_len, &ech) != 0) {
        snprintf(err, errlen, "ech: no supported ECHConfig in list");
        return NULL;
    }

    nk_reality *t = (nk_reality *)calloc(1, sizeof(*t));
    if (!t) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    if (pthread_mutex_init(&t->writer, NULL)) {
        free(t);
        snprintf(err, errlen, "ech: cannot initialize writer");
        return NULL;
    }
    t->fd = fd;
    t->no_pq = cfg->no_pq ? 1 : 0;
    if (cfg->tcp_frag && cfg->tcp_frag->enabled) {
        t->frag = *cfg->tcp_frag;
        t->has_frag = 1;
    }

    uint8_t *hs_body = NULL;
    uint8_t *cert_copy = NULL;
    uint8_t *outer_tr = NULL;
    size_t outer_tr_len = 0;
    uint8_t *ch_inner = NULL, *enc_inner = NULL, *ch_outer = NULL;
    uint8_t outer_priv[32], outer_pub[32], outer_random[32], legacy_sid[32];
    nk_hpke_ctx hpke;
    memset(&hpke, 0, sizeof(hpke));

    const size_t HS_MAX = 24576u;
    const size_t CH_CAP = 6144u;
    hs_body = (uint8_t *)malloc(HS_MAX);
    ch_inner = (uint8_t *)malloc(CH_CAP);
    enc_inner = (uint8_t *)malloc(CH_CAP);
    ch_outer = (uint8_t *)malloc(CH_CAP);
    outer_tr = (uint8_t *)malloc(CH_CAP * 2 + 4096);
    if (!hs_body || !ch_inner || !enc_inner || !ch_outer || !outer_tr) {
        snprintf(err, errlen, "out of memory");
        goto fail;
    }

    if (nk_x25519_keypair(t->client_pub, t->client_priv) != 0 ||
        (!t->no_pq && nk_mlkem768_keypair(t->mlkem_ek, t->mlkem_dk) != 0) ||
        nk_x25519_keypair(outer_pub, outer_priv) != 0 ||
        nk_rand_bytes(t->random, 32) != 0 ||
        nk_rand_bytes(outer_random, 32) != 0 ||
        nk_rand_bytes(legacy_sid, 32) != 0) {
        snprintf(err, errlen, "ech: key generation failed");
        goto fail;
    }

    uint8_t hpke_info[8 + sizeof(ech.raw)];
    memcpy(hpke_info, "tls ech\0", 8);
    memcpy(hpke_info + 8, ech.raw, ech.raw_len);
    uint8_t hpke_enc[32];
    if (nk_hpke_setup_base_s(&hpke, ech.aead_id, ech.pub, hpke_info, 8 + ech.raw_len,
                             hpke_enc) != 0) {
        snprintf(err, errlen, "ech: HPKE setup failed");
        goto fail;
    }

    int inner_no_pq = t->no_pq;
    uint8_t cookie[512];
    size_t cookie_len = 0;
    int ech_accepted = 1; /* provisionally until HRR/SH confirmation check */
    int did_hrr = 0;

    hs_reader r;
    memset(&r, 0, sizeof(r));
    r.t = t;
    r.epoch = EPOCH_PLAIN;

    uint8_t server_share[NK_MLKEM768_CT + 32];
    size_t share_len = 0;
    int share_group = 0;

    for (;;) {
        size_t ch_inner_len = 0, enc_inner_len = 0, ch_outer_len = 0, payload_off = 0;
        if (build_ech_inner_ch(t->random, legacy_sid, 32, 1, inner_sni, cfg->alpn,
                               inner_no_pq, t->mlkem_ek, t->client_pub,
                               cookie_len ? cookie : NULL, cookie_len,
                               ch_inner, CH_CAP, &ch_inner_len) != 0 ||
            build_ech_inner_ch(t->random, NULL, 0, 0, inner_sni, cfg->alpn,
                               inner_no_pq, t->mlkem_ek, t->client_pub,
                               cookie_len ? cookie : NULL, cookie_len,
                               enc_inner, CH_CAP, &enc_inner_len) != 0) {
            snprintf(err, errlen, "ech: ClientHelloInner build failed");
            goto fail;
        }
        size_t padded_len = ech_padded_inner_len(enc_inner_len, inner_sni, ech.max_name_len);
        if (padded_len > CH_CAP) {
            snprintf(err, errlen, "ech: padded ClientHelloInner too large");
            goto fail;
        }
        if (padded_len > enc_inner_len)
            memset(enc_inner + enc_inner_len, 0, padded_len - enc_inner_len);
        size_t payload_len = padded_len + 16u;

        if (build_ech_outer_ch(outer_random, legacy_sid, &ech, cfg->alpn, outer_pub,
                               did_hrr ? NULL : hpke_enc, did_hrr ? 0 : 32, payload_len,
                               cookie_len ? cookie : NULL, cookie_len,
                               ch_outer, CH_CAP, &ch_outer_len, &payload_off) != 0) {
            snprintf(err, errlen, "ech: ClientHelloOuter build failed");
            goto fail;
        }
        size_t sealed_len = 0;
        if (nk_hpke_seal(&hpke, ch_outer + 4, ch_outer_len - 4,
                         enc_inner, padded_len,
                         ch_outer + payload_off, &sealed_len) != 0 ||
            sealed_len != payload_len) {
            snprintf(err, errlen, "ech: HPKE seal failed");
            goto fail;
        }

        if (transcript_append(t, ch_inner, ch_inner_len) != 0) {
            snprintf(err, errlen, "ech: inner transcript overflow");
            goto fail;
        }
        if (outer_tr_len + ch_outer_len > CH_CAP * 2 + 4096) {
            snprintf(err, errlen, "ech: outer transcript overflow");
            goto fail;
        }
        memcpy(outer_tr + outer_tr_len, ch_outer, ch_outer_len);
        outer_tr_len += ch_outer_len;

        if (write_record(t, EPOCH_PLAIN, 22, ch_outer, ch_outer_len, err, errlen) != 0)
            goto fail;

        uint8_t type = 0;
        size_t blen = 0;
        if (hsr_msg(&r, &type, hs_body, HS_MAX, &blen, err, errlen) != 0)
            goto fail;
        if (type != 2) {
            snprintf(err, errlen, "ech: expected ServerHello, got %u", type);
            goto fail;
        }
        if (r.pos != r.len) {
            snprintf(err, errlen, "ech: trailing plaintext after ServerHello");
            goto fail;
        }

        int hrr = 0;
        if (parse_server_hello(t, hs_body, blen, server_share, &share_len, &share_group,
                               &hrr, err, errlen) != 0)
            goto fail;

        uint8_t sh_hdr[4] = { 2, (uint8_t)(blen >> 16), (uint8_t)(blen >> 8), (uint8_t)blen };
        if (hrr) {
            if (did_hrr) {
                snprintf(err, errlen, "ech: duplicate HelloRetryRequest");
                goto fail;
            }
            did_hrr = 1;
            uint16_t sel_grp = 0;
            int has_hrr_ech = 0;
            size_t hrr_ech_off = 0;
            uint8_t hrr_ech_conf[8];
            if (parse_hrr_body(hs_body, blen, &sel_grp, cookie, sizeof(cookie), &cookie_len,
                               &has_hrr_ech, &hrr_ech_off, hrr_ech_conf, err, errlen) != 0)
                goto fail;
            if (sel_grp && sel_grp != 29 && (sel_grp != 4588 || t->no_pq)) {
                snprintf(err, errlen, "ech: HRR selected unsupported group %u", sel_grp);
                goto fail;
            }
            if (sel_grp == 29)
                inner_no_pq = 1;

            /* RFC 8446 §4.4.1 synthetic message_hash replaces CH1 in both transcripts */
            uint8_t h_in[32], h_out[32];
            if (nk_sha256(t->transcript, t->transcript_len, h_in) != 0 ||
                nk_sha256(outer_tr, outer_tr_len, h_out) != 0) {
                snprintf(err, errlen, "ech: HRR transcript hash failed");
                goto fail;
            }
            uint8_t mh_in[36] = { 254, 0, 0, 32 };
            uint8_t mh_out[36] = { 254, 0, 0, 32 };
            memcpy(mh_in + 4, h_in, 32);
            memcpy(mh_out + 4, h_out, 32);
            t->transcript_len = 0;
            if (transcript_append(t, mh_in, 36) != 0) {
                snprintf(err, errlen, "ech: HRR message_hash append failed");
                goto fail;
            }
            memcpy(outer_tr, mh_out, 36);
            outer_tr_len = 36;

            /* Verify HRR ECH acceptance confirmation */
            if (has_hrr_ech) {
                uint8_t *hrr_z = (uint8_t *)malloc(4 + blen);
                if (!hrr_z) {
                    snprintf(err, errlen, "out of memory");
                    goto fail;
                }
                memcpy(hrr_z, sh_hdr, 4);
                memcpy(hrr_z + 4, hs_body, blen);
                memset(hrr_z + 4 + hrr_ech_off, 0, 8);
                uint8_t expect[8];
                int crc = ech_compute_confirmation(t->random, "hrr ech accept confirmation",
                                                   t->transcript, t->transcript_len,
                                                   hrr_z, 4 + blen, expect);
                free(hrr_z);
                if (crc != 0) {
                    snprintf(err, errlen, "ech: HRR confirmation compute failed");
                    goto fail;
                }
                ech_accepted = (nk_ct_memcmp(expect, hrr_ech_conf, 8) == 0);
            } else {
                ech_accepted = 0;
            }

            if (transcript_append(t, sh_hdr, 4) != 0 || transcript_append(t, hs_body, blen) != 0) {
                snprintf(err, errlen, "ech: HRR transcript append failed");
                goto fail;
            }
            if (outer_tr_len + 4 + blen > CH_CAP * 2 + 4096) {
                snprintf(err, errlen, "ech: HRR outer transcript overflow");
                goto fail;
            }
            memcpy(outer_tr + outer_tr_len, sh_hdr, 4);
            memcpy(outer_tr + outer_tr_len + 4, hs_body, blen);
            outer_tr_len += 4 + blen;
            continue;
        }

        /* Non-HRR ServerHello: verify RFC 9849 §7.2 accept_confirmation */
        if (ech_accepted) {
            uint8_t *sh_z = (uint8_t *)malloc(4 + blen);
            if (!sh_z) {
                snprintf(err, errlen, "out of memory");
                goto fail;
            }
            memcpy(sh_z, sh_hdr, 4);
            memcpy(sh_z + 4, hs_body, blen);
            memset(sh_z + 4 + 2 + 24, 0, 8);
            uint8_t expect[8];
            int crc = ech_compute_confirmation(t->random, "ech accept confirmation",
                                               t->transcript, t->transcript_len,
                                               sh_z, 4 + blen, expect);
            free(sh_z);
            if (crc != 0) {
                snprintf(err, errlen, "ech: accept confirmation compute failed");
                goto fail;
            }
            ech_accepted = (nk_ct_memcmp(expect, hs_body + 2 + 24, 8) == 0);
        }

        if (ech_accepted) {
            if (transcript_append(t, sh_hdr, 4) != 0 || transcript_append(t, hs_body, blen) != 0) {
                snprintf(err, errlen, "ech: ServerHello transcript append failed");
                goto fail;
            }
            NK_LOGD("ech: accepted (outer=%s, inner=%s)", ech.public_name, inner_sni);
        } else {
            /* Switch active transcript to outer so we can verify public_name cert
             * and safely extract retry_configs from EncryptedExtensions. */
            t->transcript_len = 0;
            if (transcript_append(t, outer_tr, outer_tr_len) != 0 ||
                transcript_append(t, sh_hdr, 4) != 0 ||
                transcript_append(t, hs_body, blen) != 0) {
                snprintf(err, errlen, "ech: outer transcript append failed");
                goto fail;
            }
            NK_LOGD("ech: rejected by server (outer=%s), checking retry_configs", ech.public_name);
        }
        break;
    }

    /* Key schedule using inner keys if accepted, outer keys if rejected */
    {
        uint8_t shared[64];
        size_t shared_len = 0;
        if (share_group == 4588) {
            if (!ech_accepted || inner_no_pq) {
                snprintf(err, errlen, "ech: unexpected hybrid key share");
                goto fail;
            }
            uint8_t mss[32], xss[32];
            int krc = nk_mlkem768_decaps(mss, server_share, t->mlkem_dk) != 0 ||
                      nk_x25519_shared(xss, t->client_priv, server_share + NK_MLKEM768_CT) != 0;
            if (!krc) {
                memcpy(shared, mss, 32);
                memcpy(shared + 32, xss, 32);
                shared_len = 64;
            }
            nk_memzero(mss, sizeof(mss));
            nk_memzero(xss, sizeof(xss));
            if (krc) {
                nk_memzero(shared, sizeof(shared));
                snprintf(err, errlen, "ech: hybrid key agreement failed");
                goto fail;
            }
        } else {
            const uint8_t *priv = ech_accepted ? t->client_priv : outer_priv;
            if (nk_x25519_shared(shared, priv, server_share) != 0) {
                nk_memzero(shared, sizeof(shared));
                snprintf(err, errlen, "ech: shared secret failed");
                goto fail;
            }
            shared_len = 32;
        }
        uint8_t zeros[32] = { 0 };
        uint8_t early[32], derived[32], empty_hash[32], th[32];
        int ksrc = nk_sha256("", 0, empty_hash) != 0 ||
                   nk_hkdf_extract_sha256(NULL, 0, zeros, 32, early) != 0 ||
                   derive_secret_th(early, "derived", empty_hash, derived) != 0 ||
                   nk_hkdf_extract_sha256(derived, 32, shared, shared_len, t->hs_secret) != 0 ||
                   transcript_hash(t, th) != 0 ||
                   derive_secret_th(t->hs_secret, "c hs traffic", th, t->c_hs_secret) != 0 ||
                   derive_secret_th(t->hs_secret, "s hs traffic", th, t->s_hs_secret) != 0 ||
                   derive_key_iv(t->c_hs_secret, t->key_len, t->c_hs_key, t->c_hs_iv) != 0 ||
                   derive_key_iv(t->s_hs_secret, t->key_len, t->s_hs_key, t->s_hs_iv) != 0;
        nk_memzero(shared, sizeof(shared));
        nk_memzero(early, sizeof(early));
        nk_memzero(derived, sizeof(derived));
        if (ksrc) {
            snprintf(err, errlen, "ech: handshake key derivation failed");
            goto fail;
        }
        t->hs_read_active = 1;
        t->hs_write_active = 1;
        t->c_hs_seq = t->s_hs_seq = 0;
    }

    /* EncryptedExtensions -> Certificate -> CertificateVerify -> Finished */
    r.epoch = EPOCH_HS_S2C;
    int state = 0;
    const uint8_t *certs[16];
    size_t cert_lens[16];
    size_t ncerts = 0;
    uint8_t retry_configs[2048];
    size_t retry_len = 0;
    const char *verify_sni = ech_accepted ? inner_sni : ech.public_name;

    while (state < 4) {
        uint8_t type = 0;
        size_t blen = 0;
        if (hsr_msg(&r, &type, hs_body, HS_MAX, &blen, err, errlen) != 0)
            goto fail;
        uint8_t mhdr[4] = { type, (uint8_t)(blen >> 16), (uint8_t)(blen >> 8), (uint8_t)blen };

        if (type == 8 && state == 0) { /* EncryptedExtensions */
            int has_ech_ext = 0;
            if (parse_ee_ech_retry(hs_body, blen, &has_ech_ext, retry_configs,
                                   sizeof(retry_configs), &retry_len) != 0) {
                snprintf(err, errlen, "ech: malformed EncryptedExtensions");
                goto fail;
            }
            if (ech_accepted && has_ech_ext) {
                snprintf(err, errlen, "ech: unexpected ECH extension in accepted EncryptedExtensions");
                goto fail;
            }
            if (transcript_append(t, mhdr, 4) != 0 || transcript_append(t, hs_body, blen) != 0)
                goto fail;
            state = 1;
        } else if (type == 11 && state == 1) { /* Certificate */
            cert_copy = (uint8_t *)malloc(blen);
            if (!cert_copy) {
                snprintf(err, errlen, "out of memory");
                goto fail;
            }
            memcpy(cert_copy, hs_body, blen);
            if (parse_tls13_cert_chain(cert_copy, blen, certs, cert_lens, 16, &ncerts,
                                       err, errlen) != 0)
                goto fail;
            if (transcript_append(t, mhdr, 4) != 0 || transcript_append(t, hs_body, blen) != 0)
                goto fail;
            state = 2;
        } else if (type == 15 && state == 2) { /* CertificateVerify */
            if (blen < 4) {
                snprintf(err, errlen, "ech: truncated CertificateVerify");
                goto fail;
            }
            uint16_t sig_alg = rd_u16(hs_body);
            size_t sig_len = rd_u16(hs_body + 2);
            if (4 + sig_len != blen) {
                snprintf(err, errlen, "ech: malformed CertificateVerify");
                goto fail;
            }
            uint8_t th[32], cv_in[64 + 34 + 32];
            memset(cv_in, 0x20, 64);
            memcpy(cv_in + 64, "TLS 1.3, server CertificateVerify", 34);
            if (transcript_hash(t, th) != 0) {
                snprintf(err, errlen, "ech: transcript hash failed");
                goto fail;
            }
            memcpy(cv_in + 64 + 34, th, 32);
            if (nk_x509_verify_chain_and_sig(certs, cert_lens, ncerts, verify_sni,
                                             cfg->ca_file, cfg->verify,
                                             sig_alg, cv_in, sizeof(cv_in),
                                             hs_body + 4, sig_len, err, errlen) != 0)
                goto fail;
            if (transcript_append(t, mhdr, 4) != 0 || transcript_append(t, hs_body, blen) != 0)
                goto fail;
            state = 3;
        } else if (type == 20 && state == 3) { /* Finished */
            uint8_t th[32], fk[32], want[32];
            int fok = transcript_hash(t, th) == 0 &&
                      expand_label(t->s_hs_secret, "finished", NULL, 0, fk, 32) == 0 &&
                      nk_hmac_sha256(fk, 32, th, 32, want) == 0 && blen == 32 &&
                      nk_ct_memcmp(want, hs_body, 32) == 0;
            nk_memzero(fk, sizeof(fk));
            nk_memzero(want, sizeof(want));
            if (!fok) {
                snprintf(err, errlen, "ech: server Finished verification failed");
                goto fail;
            }
            if (r.pos != r.len) {
                snprintf(err, errlen, "ech: trailing handshake data after Finished");
                goto fail;
            }
            if (transcript_append(t, mhdr, 4) != 0 || transcript_append(t, hs_body, blen) != 0)
                goto fail;
            state = 4;
        } else {
            snprintf(err, errlen, "ech: unexpected handshake message %u (state %d)", type, state);
            goto fail;
        }
    }

    /* RFC 9849 §6.1.6: if ECH was rejected, outer cert+Finished are now verified.
     * Cache retry_configs if present and abort without leaking inner data! */
    if (!ech_accepted) {
        if (retry_len > 0) {
            nk_ech_config probe;
            if (nk_ech_select_config(retry_configs, retry_len, &probe) == 0) {
                nk_ech_cache_update(cfg->ech_config, inner_sni, retry_configs, retry_len);
                if (ech_retry)
                    *ech_retry = 1;
                snprintf(err, errlen, "ech: rejected, received valid retry_configs");
                goto fail;
            }
        }
        snprintf(err, errlen, "ech: rejected by server without retry_configs");
        goto fail;
    }

    /* Application traffic secrets */
    {
        uint8_t zeros[32] = { 0 };
        uint8_t empty_hash[32], derived[32], th[32];
        if (nk_sha256("", 0, empty_hash) != 0 ||
            derive_secret_th(t->hs_secret, "derived", empty_hash, derived) != 0 ||
            nk_hkdf_extract_sha256(derived, 32, zeros, 32, t->master) != 0 ||
            transcript_hash(t, th) != 0 ||
            derive_secret_th(t->master, "c ap traffic", th, t->c_ap_secret) != 0 ||
            derive_secret_th(t->master, "s ap traffic", th, t->s_ap_secret) != 0 ||
            derive_key_iv(t->c_ap_secret, t->key_len, t->c_ap_key, t->c_ap_iv) != 0 ||
            derive_key_iv(t->s_ap_secret, t->key_len, t->s_ap_key, t->s_ap_iv) != 0) {
            snprintf(err, errlen, "ech: application key derivation failed");
            goto fail;
        }
    }

    /* Optional middlebox-compat CCS + client Finished */
    {
        uint8_t ccs[1] = { 1 };
        (void)write_record(t, EPOCH_PLAIN, 20, ccs, 1, err, errlen);
        uint8_t th[32], fk[32], verify[32];
        int crc = transcript_hash(t, th) != 0 ||
                  expand_label(t->c_hs_secret, "finished", NULL, 0, fk, 32) != 0 ||
                  nk_hmac_sha256(fk, 32, th, 32, verify) != 0;
        nk_memzero(fk, sizeof(fk));
        if (crc) {
            nk_memzero(verify, sizeof(verify));
            snprintf(err, errlen, "ech: client Finished failed");
            goto fail;
        }
        uint8_t msg[36] = { 20, 0, 0, 32 };
        memcpy(msg + 4, verify, 32);
        nk_memzero(verify, sizeof(verify));
        if (write_record(t, EPOCH_HS_C2S, 22, msg, sizeof(msg), err, errlen) != 0)
            goto fail;
    }

    t->c_ap_ctx = nk_aead_ctx_new(t->aead, t->c_ap_key);
    t->s_ap_ctx = nk_aead_ctx_new(t->aead, t->s_ap_key);
    if (!t->c_ap_ctx || !t->s_ap_ctx) {
        snprintf(err, errlen, "ech: aead context init failed");
        goto fail;
    }

    free(t->transcript);
    t->transcript = NULL;
    t->transcript_len = t->transcript_cap = 0;

    nk_memzero(t->client_priv, sizeof(t->client_priv));
    nk_memzero(t->mlkem_dk, sizeof(t->mlkem_dk));
    nk_memzero(t->hs_secret, sizeof(t->hs_secret));
    nk_memzero(t->master, sizeof(t->master));
    nk_memzero(t->c_hs_secret, sizeof(t->c_hs_secret));
    nk_memzero(t->s_hs_secret, sizeof(t->s_hs_secret));
    nk_memzero(t->c_hs_key, sizeof(t->c_hs_key));
    nk_memzero(t->s_hs_key, sizeof(t->s_hs_key));
    nk_memzero(t->c_hs_iv, sizeof(t->c_hs_iv));
    nk_memzero(t->s_hs_iv, sizeof(t->s_hs_iv));
    nk_memzero(outer_priv, sizeof(outer_priv));
    nk_memzero(&hpke, sizeof(hpke));
    t->hs_read_active = 0;
    t->hs_write_active = 0;
    t->ap_read_active = 1;
    t->ap_write_active = 1;
    t->c_ap_seq = t->s_ap_seq = 0;

    free(hs_body);
    free(cert_copy);
    free(outer_tr);
    free(ch_inner);
    free(enc_inner);
    free(ch_outer);
    return t;

fail:
    nk_memzero(outer_priv, sizeof(outer_priv));
    nk_memzero(&hpke, sizeof(hpke));
    free(hs_body);
    free(cert_copy);
    free(outer_tr);
    free(ch_inner);
    free(enc_inner);
    free(ch_outer);
    nk_reality_close(t);
    return NULL;
}
