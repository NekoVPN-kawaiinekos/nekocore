/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void sleep_ms_capped(int ms)
{
    if (ms <= 0)
        return;
    if (ms > 5000)
        ms = 5000;
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

/* ================================================================== */
/* RFC 7693 BLAKE2b-256 (unkeyed, 32-byte digest)                     */
/* ================================================================== */

static uint64_t rotr64(uint64_t x, unsigned n)
{
    return (x >> n) | (x << (64u - n));
}

static uint64_t load64_le(const uint8_t *p)
{
    return ((uint64_t)p[0]) | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static void store64_le(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (i * 8));
}

static const uint64_t B2B_IV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
};

static const uint8_t B2B_SIGMA[12][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 }
};

#define B2B_G(v, a, b, c, d, x, y)        \
    do {                                  \
        v[a] = v[a] + v[b] + (x);         \
        v[d] = rotr64(v[d] ^ v[a], 32);   \
        v[c] = v[c] + v[d];               \
        v[b] = rotr64(v[b] ^ v[c], 24);   \
        v[a] = v[a] + v[b] + (y);         \
        v[d] = rotr64(v[d] ^ v[a], 16);   \
        v[c] = v[c] + v[d];               \
        v[b] = rotr64(v[b] ^ v[c], 63);   \
    } while (0)

static void blake2b_compress(uint64_t h[8], const uint8_t block[128], uint64_t t, int last)
{
    uint64_t m[16], v[16];
    for (int i = 0; i < 16; i++)
        m[i] = load64_le(block + i * 8);
    for (int i = 0; i < 8; i++) {
        v[i] = h[i];
        v[i + 8] = B2B_IV[i];
    }
    v[12] ^= t;
    if (last)
        v[14] = ~v[14];
    for (int r = 0; r < 12; r++) {
        const uint8_t *s = B2B_SIGMA[r];
        B2B_G(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        B2B_G(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        B2B_G(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        B2B_G(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        B2B_G(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        B2B_G(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        B2B_G(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        B2B_G(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; i++)
        h[i] ^= v[i] ^ v[i + 8];
}

void nk_blake2b256(const void *data, size_t len, uint8_t out[32])
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h[8];
    memcpy(h, B2B_IV, sizeof(h));
    /* Parameter block: digest_len = 32, fanout = 1, depth = 1 */
    h[0] ^= 0x01010000ULL ^ 32ULL;

    uint64_t t = 0;
    while (len > 128) {
        t += 128;
        blake2b_compress(h, p, t, 0);
        p += 128;
        len -= 128;
    }
    uint8_t last[128];
    memset(last, 0, sizeof(last));
    if (len)
        memcpy(last, p, len);
    t += (uint64_t)len;
    blake2b_compress(h, last, t, 1);
    for (int i = 0; i < 4; i++)
        store64_le(out + i * 8, h[i]);
}

/* ================================================================== */
/* UDP finalmask pipeline (salamander, mkcp-legacy, headers, noise)    */
/* ================================================================== */

typedef struct {
    int type;
    /* salamander */
    uint8_t *psk_buf; /* password || 8-byte salt scratch */
    size_t psk_len;
    /* mkcp-aes128gcm */
    nk_aead_ctx *aead;
    /* header-dns */
    uint8_t dns_hdr[300];
    size_t dns_len;
    /* stateful header counters */
    uint16_t dtls_epoch, dtls_len;
    uint32_t dtls_seq;
    uint16_t srtp_hdr, srtp_num;
    uint16_t utp_cid;
    uint32_t wechat_sn;
    /* noise */
    const nk_noise_item *noise;
    size_t nnoise;
} udpmask_layer;

struct nk_udpmask {
    udpmask_layer *layers;
    size_t count;
    size_t overhead;
};

static size_t build_dns_header(const char *domain, uint8_t out[300])
{
    const char *dom = domain && *domain ? domain : "www.baidu.com";
    size_t o = 0;
    /* TXID (filled per packet), flags=0x0100, QDCOUNT=1, AN/NS/AR=0 */
    memset(out, 0, 12);
    out[2] = 0x01;
    out[5] = 0x01;
    o = 12;

    const char *p = dom;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen == 0) {
            if (!dot)
                break;
            p = dot + 1;
            continue;
        }
        if (llen >= 64 || o + 1 + llen + 5 > 300)
            return 0;
        out[o++] = (uint8_t)llen;
        memcpy(out + o, p, llen);
        o += llen;
        if (!dot)
            break;
        p = dot + 1;
    }
    out[o++] = 0;
    /* QTYPE = A (1), QCLASS = IN (1) */
    out[o++] = 0;
    out[o++] = 1;
    out[o++] = 0;
    out[o++] = 1;
    return o;
}

static uint32_t fnv1a_32(const uint8_t *p, size_t n)
{
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

nk_udpmask *nk_udpmask_new(const nk_udp_mask_spec *specs, size_t count)
{
    if (!specs || !count)
        return NULL;
    nk_udpmask *m = (nk_udpmask *)calloc(1, sizeof(*m));
    if (!m)
        return NULL;
    m->layers = (udpmask_layer *)calloc(count, sizeof(*m->layers));
    if (!m->layers) {
        free(m);
        return NULL;
    }
    m->count = count;

    for (size_t i = 0; i < count; i++) {
        const nk_udp_mask_spec *s = &specs[i];
        udpmask_layer *l = &m->layers[i];
        l->type = s->type;
        switch (s->type) {
        case NK_UDP_MASK_SALAMANDER: {
            size_t plen = s->password ? strlen(s->password) : 0;
            if (plen < 4)
                goto fail;
            l->psk_buf = (uint8_t *)malloc(plen + 8);
            if (!l->psk_buf)
                goto fail;
            memcpy(l->psk_buf, s->password, plen);
            l->psk_len = plen;
            m->overhead += 8;
            break;
        }
        case NK_UDP_MASK_MKCP_ORIG:
            m->overhead += 6;
            break;
        case NK_UDP_MASK_MKCP_AES128GCM: {
            uint8_t digest[32];
            const char *pw = s->password ? s->password : "";
            if (nk_sha256(pw, strlen(pw), digest) != 0)
                goto fail;
            l->aead = nk_aead_ctx_new(NK_AEAD_AES128GCM, digest);
            nk_memzero(digest, sizeof(digest));
            if (!l->aead)
                goto fail;
            m->overhead += 12 + 16;
            break;
        }
        case NK_UDP_MASK_HEADER_DNS:
            l->dns_len = build_dns_header(s->domain, l->dns_hdr);
            if (!l->dns_len)
                goto fail;
            m->overhead += l->dns_len;
            break;
        case NK_UDP_MASK_HEADER_DTLS:
            l->dtls_epoch = (uint16_t)nk_rand32();
            l->dtls_len = (uint16_t)(nk_rand32() % 50u + 50u);
            l->dtls_seq = 0;
            m->overhead += 13;
            break;
        case NK_UDP_MASK_HEADER_SRTP:
            l->srtp_hdr = 0x8000u | (uint16_t)(nk_rand32() & 0x7fffu);
            l->srtp_num = (uint16_t)nk_rand32();
            m->overhead += 4;
            break;
        case NK_UDP_MASK_HEADER_UTP:
            l->utp_cid = (uint16_t)nk_rand32();
            m->overhead += 4;
            break;
        case NK_UDP_MASK_HEADER_WECHAT:
            l->wechat_sn = nk_rand32() & 0xffffu;
            m->overhead += 13;
            break;
        case NK_UDP_MASK_HEADER_WG:
            m->overhead += 4;
            break;
        case NK_UDP_MASK_NOISE:
            l->noise = s->noise;
            l->nnoise = s->nnoise;
            break;
        default:
            goto fail;
        }
    }
    return m;

fail:
    nk_udpmask_free(m);
    return NULL;
}

void nk_udpmask_free(nk_udpmask *m)
{
    if (!m)
        return;
    for (size_t i = 0; i < m->count; i++) {
        if (m->layers[i].psk_buf)
            nk_memzero(m->layers[i].psk_buf, m->layers[i].psk_len + 8);
        free(m->layers[i].psk_buf);
        nk_aead_ctx_free(m->layers[i].aead);
    }
    free(m->layers);
    free(m);
}

size_t nk_udpmask_overhead(const nk_udpmask *m)
{
    return m ? m->overhead : 0;
}

void nk_udpmask_send_noise(nk_udpmask *m, int fd)
{
    if (!m || fd < 0)
        return;
    for (size_t i = 0; i < m->count; i++) {
        udpmask_layer *l = &m->layers[i];
        if (l->type != NK_UDP_MASK_NOISE || !l->noise)
            continue;
        for (size_t j = 0; j < l->nnoise; j++) {
            const nk_noise_item *it = &l->noise[j];
            if (it->packet && it->packet_len > 0) {
                (void)send(fd, it->packet, it->packet_len, NK_MSG_NOSIGNAL);
            } else if (it->rand_max > 0) {
                int len = nk_range_rand(it->rand_min > 0 ? it->rand_min : 1, it->rand_max);
                if (len > 1500)
                    len = 1500;
                if (len > 0) {
                    uint8_t buf[1500];
                    if (nk_rand_bytes(buf, (size_t)len) != 0)
                        continue;
                    int lo = it->range_min >= 0 && it->range_min <= 255 ? it->range_min : 0;
                    int hi = it->range_max >= lo && it->range_max <= 255 ? it->range_max : 255;
                    if (lo != 0 || hi != 255) {
                        unsigned span = (unsigned)(hi - lo + 1);
                        for (int k = 0; k < len; k++)
                            buf[k] = (uint8_t)(lo + (int)(buf[k] % span));
                    }
                    (void)send(fd, buf, (size_t)len, NK_MSG_NOSIGNAL);
                }
            }
            if (it->delay_max > 0) {
                int ms = nk_range_rand(it->delay_min > 0 ? it->delay_min : 0, it->delay_max);
                sleep_ms_capped(ms);
            }
        }
    }
}

static ssize_t encode_one(udpmask_layer *l, const uint8_t *in, size_t inlen, uint8_t *out,
                          size_t outcap)
{
    switch (l->type) {
    case NK_UDP_MASK_SALAMANDER: {
        if (outcap < 8 || inlen > outcap - 8)
            return -1;
        if (nk_rand_bytes(out, 8) != 0)
            return -1;
        memcpy(l->psk_buf + l->psk_len, out, 8);
        uint8_t key[32];
        nk_blake2b256(l->psk_buf, l->psk_len + 8, key);
        for (size_t i = 0; i < inlen; i++)
            out[8 + i] = in[i] ^ key[i & 31u];
        nk_memzero(key, sizeof(key));
        return (ssize_t)(inlen + 8);
    }
    case NK_UDP_MASK_MKCP_ORIG: {
        if (inlen > 65535 || outcap < 6 || inlen > outcap - 6)
            return -1;
        size_t total = inlen + 6;
        out[4] = (uint8_t)(inlen >> 8);
        out[5] = (uint8_t)(inlen & 0xff);
        if (inlen)
            memcpy(out + 6, in, inlen);
        uint32_t sum = fnv1a_32(out + 4, inlen + 2);
        out[0] = (uint8_t)(sum >> 24);
        out[1] = (uint8_t)(sum >> 16);
        out[2] = (uint8_t)(sum >> 8);
        out[3] = (uint8_t)(sum & 0xff);
        for (size_t i = 4; i < total; i++)
            out[i] ^= out[i - 4];
        return (ssize_t)total;
    }
    case NK_UDP_MASK_MKCP_AES128GCM: {
        if (outcap < 28 || inlen > outcap - 28)
            return -1;
        if (nk_rand_bytes(out, 12) != 0)
            return -1;
        size_t clen = 0;
        if (nk_aead_ctx_seal(l->aead, out, NULL, 0, in, inlen, out + 12, &clen) != 0)
            return -1;
        return (ssize_t)(12 + clen);
    }
    case NK_UDP_MASK_HEADER_DNS:
        if (outcap < l->dns_len || inlen > outcap - l->dns_len)
            return -1;
        memcpy(out, l->dns_hdr, l->dns_len);
        if (nk_rand_bytes(out, 2) != 0)
            return -1;
        if (inlen)
            memcpy(out + l->dns_len, in, inlen);
        return (ssize_t)(inlen + l->dns_len);
    case NK_UDP_MASK_HEADER_DTLS: {
        if (outcap < 13 || inlen > outcap - 13)
            return -1;
        out[0] = 23;
        out[1] = 254;
        out[2] = 253;
        out[3] = (uint8_t)(l->dtls_epoch >> 8);
        out[4] = (uint8_t)(l->dtls_epoch & 0xff);
        out[5] = 0;
        out[6] = 0;
        out[7] = (uint8_t)(l->dtls_seq >> 24);
        out[8] = (uint8_t)(l->dtls_seq >> 16);
        out[9] = (uint8_t)(l->dtls_seq >> 8);
        out[10] = (uint8_t)(l->dtls_seq & 0xff);
        l->dtls_seq++;
        out[11] = (uint8_t)(l->dtls_len >> 8);
        out[12] = (uint8_t)(l->dtls_len & 0xff);
        l->dtls_len = (uint16_t)(l->dtls_len + 17);
        if (l->dtls_len > 100)
            l->dtls_len = (uint16_t)(l->dtls_len - 50);
        memcpy(out + 13, in, inlen);
        return (ssize_t)(inlen + 13);
    }
    case NK_UDP_MASK_HEADER_SRTP:
        if (outcap < 4 || inlen > outcap - 4)
            return -1;
        l->srtp_num++;
        out[0] = (uint8_t)(l->srtp_hdr >> 8);
        out[1] = (uint8_t)(l->srtp_hdr & 0xff);
        out[2] = (uint8_t)(l->srtp_num >> 8);
        out[3] = (uint8_t)(l->srtp_num & 0xff);
        if (inlen)
            memcpy(out + 4, in, inlen);
        return (ssize_t)(inlen + 4);
    case NK_UDP_MASK_HEADER_UTP:
        if (outcap < 4 || inlen > outcap - 4)
            return -1;
        out[0] = (uint8_t)(l->utp_cid >> 8);
        out[1] = (uint8_t)(l->utp_cid & 0xff);
        out[2] = 1;
        out[3] = 0;
        if (inlen)
            memcpy(out + 4, in, inlen);
        return (ssize_t)(inlen + 4);
    case NK_UDP_MASK_HEADER_WECHAT:
        if (outcap < 13 || inlen > outcap - 13)
            return -1;
        l->wechat_sn++;
        out[0] = 0xa1;
        out[1] = 0x08;
        out[2] = (uint8_t)(l->wechat_sn >> 24);
        out[3] = (uint8_t)(l->wechat_sn >> 16);
        out[4] = (uint8_t)(l->wechat_sn >> 8);
        out[5] = (uint8_t)(l->wechat_sn & 0xff);
        out[6] = 0x00;
        out[7] = 0x10;
        out[8] = 0x11;
        out[9] = 0x18;
        out[10] = 0x30;
        out[11] = 0x22;
        out[12] = 0x30;
        if (inlen)
            memcpy(out + 13, in, inlen);
        return (ssize_t)(inlen + 13);
    case NK_UDP_MASK_HEADER_WG:
        if (outcap < 4 || inlen > outcap - 4)
            return -1;
        out[0] = 0x04;
        out[1] = 0x00;
        out[2] = 0x00;
        out[3] = 0x00;
        if (inlen)
            memcpy(out + 4, in, inlen);
        return (ssize_t)(inlen + 4);
    case NK_UDP_MASK_NOISE:
        if (inlen > outcap)
            return -1;
        memcpy(out, in, inlen);
        return (ssize_t)inlen;
    default:
        return -1;
    }
}

static ssize_t decode_one(udpmask_layer *l, const uint8_t *in, size_t inlen, uint8_t *out,
                          size_t outcap)
{
    switch (l->type) {
    case NK_UDP_MASK_SALAMANDER: {
        if (inlen <= 8 || inlen - 8 > outcap)
            return -1;
        memcpy(l->psk_buf + l->psk_len, in, 8);
        uint8_t key[32];
        nk_blake2b256(l->psk_buf, l->psk_len + 8, key);
        size_t n = inlen - 8;
        for (size_t i = 0; i < n; i++)
            out[i] = in[8 + i] ^ key[i & 31u];
        nk_memzero(key, sizeof(key));
        return (ssize_t)n;
    }
    case NK_UDP_MASK_MKCP_ORIG: {
        if (inlen < 6)
            return -1;
        uint8_t tmp[2048];
        if (inlen > sizeof(tmp) || inlen - 6 > outcap)
            return -1;
        memcpy(tmp, in, inlen);
        for (size_t i = inlen; i-- > 4;)
            tmp[i] ^= tmp[i - 4];
        uint32_t want = ((uint32_t)tmp[0] << 24) | ((uint32_t)tmp[1] << 16) |
                        ((uint32_t)tmp[2] << 8) | tmp[3];
        if (want != fnv1a_32(tmp + 4, inlen - 4))
            return -1;
        size_t plen = ((size_t)tmp[4] << 8) | tmp[5];
        if (plen != inlen - 6)
            return -1;
        if (plen)
            memcpy(out, tmp + 6, plen);
        return (ssize_t)plen;
    }
    case NK_UDP_MASK_MKCP_AES128GCM: {
        if (inlen < 12 + 16 || inlen - 28 > outcap)
            return -1;
        size_t plen = 0;
        if (nk_aead_ctx_open(l->aead, in, NULL, 0, in + 12, inlen - 12, out, &plen) != 0)
            return -1;
        return (ssize_t)plen;
    }
    case NK_UDP_MASK_HEADER_DNS:
        if (inlen <= l->dns_len || inlen - l->dns_len > outcap)
            return -1;
        memcpy(out, in + l->dns_len, inlen - l->dns_len);
        return (ssize_t)(inlen - l->dns_len);
    case NK_UDP_MASK_HEADER_DTLS:
    case NK_UDP_MASK_HEADER_WECHAT:
        if (inlen <= 13 || inlen - 13 > outcap)
            return -1;
        memcpy(out, in + 13, inlen - 13);
        return (ssize_t)(inlen - 13);
    case NK_UDP_MASK_HEADER_SRTP:
    case NK_UDP_MASK_HEADER_UTP:
    case NK_UDP_MASK_HEADER_WG:
        if (inlen <= 4 || inlen - 4 > outcap)
            return -1;
        memcpy(out, in + 4, inlen - 4);
        return (ssize_t)(inlen - 4);
    case NK_UDP_MASK_NOISE:
        if (inlen > outcap)
            return -1;
        memcpy(out, in, inlen);
        return (ssize_t)inlen;
    default:
        return -1;
    }
}

ssize_t nk_udpmask_encode(nk_udpmask *m, const uint8_t *in, size_t inlen, uint8_t *out,
                          size_t outcap)
{
    if (!m || !m->count) {
        if (inlen > outcap)
            return -1;
        memcpy(out, in, inlen);
        return (ssize_t)inlen;
    }
    if (m->count == 1)
        return encode_one(&m->layers[0], in, inlen, out, outcap);

    uint8_t tmp[2048];
    const uint8_t *src = in;
    size_t slen = inlen;
    for (size_t i = 0; i < m->count; i++) {
        uint8_t *dst = (i & 1u) ? out : tmp;
        size_t dcap = (dst == out) ? outcap : sizeof(tmp);
        ssize_t n = encode_one(&m->layers[i], src, slen, dst, dcap);
        if (n < 0)
            return -1;
        src = dst;
        slen = (size_t)n;
    }
    if (src != out) {
        if (slen > outcap)
            return -1;
        memcpy(out, src, slen);
    }
    return (ssize_t)slen;
}

ssize_t nk_udpmask_decode(nk_udpmask *m, const uint8_t *in, size_t inlen, uint8_t *out,
                          size_t outcap)
{
    if (!m || !m->count) {
        if (inlen > outcap)
            return -1;
        memcpy(out, in, inlen);
        return (ssize_t)inlen;
    }
    if (m->count == 1)
        return decode_one(&m->layers[0], in, inlen, out, outcap);

    uint8_t tmp[2048];
    const uint8_t *src = in;
    size_t slen = inlen;
    for (size_t step = 0; step < m->count; step++) {
        size_t idx = m->count - 1 - step;
        uint8_t *dst = (step & 1u) ? out : tmp;
        size_t dcap = (dst == out) ? outcap : sizeof(tmp);
        ssize_t n = decode_one(&m->layers[idx], src, slen, dst, dcap);
        if (n < 0)
            return -1;
        src = dst;
        slen = (size_t)n;
    }
    if (src != out) {
        if (slen > outcap)
            return -1;
        memcpy(out, src, slen);
    }
    return (ssize_t)slen;
}

/* ================================================================== */
/* SNI-aware TLS fragmentation (sing-box tlsfragment) + Xray fragment */
/* ================================================================== */

static uint64_t frag_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static ssize_t send_raw_all(int fd, const uint8_t *p, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, p + off, len - off, NK_MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        off += (size_t)n;
    }
    return (ssize_t)off;
}

/* Locate the SNI hostname byte range inside a single TLS ClientHello record.
 * Matches sing-box common/tlsfragment/index.go. Returns 1 if found, 0 otherwise. */
int nk_tls_find_sni(const uint8_t *buf, size_t len, size_t *sni_off, size_t *sni_len)
{
    if (!buf || len < 5 || buf[0] != 22)
        return 0;
    size_t rec_len = ((size_t)buf[3] << 8) | buf[4];
    if (len < 5 + rec_len)
        return 0;
    const uint8_t *hs = buf + 5;
    size_t hlen = rec_len;
    if (hlen < 6 + 32 + 1 || hs[0] != 1)
        return 0;
    uint32_t msg_len = ((uint32_t)hs[1] << 16) | ((uint32_t)hs[2] << 8) | hs[3];
    if (hlen - 4 != (size_t)msg_len)
        return 0;
    uint16_t ver = (uint16_t)(((uint16_t)hs[4] << 8) | hs[5]);
    if ((ver & 0xFFFCu) != 0x0300u && ver != 0x0304u)
        return 0;
    size_t o = 38;
    size_t sid_len = hs[o++];
    if (o + sid_len + 2 > hlen)
        return 0;
    o += sid_len;
    size_t cs_len = ((size_t)hs[o] << 8) | hs[o + 1];
    o += 2;
    if (o + cs_len + 1 > hlen)
        return 0;
    o += cs_len;
    size_t cm_len = hs[o++];
    if (o + cm_len + 2 > hlen)
        return 0;
    o += cm_len;
    size_t exts_len = ((size_t)hs[o] << 8) | hs[o + 1];
    o += 2;
    if (o + exts_len > hlen)
        return 0;
    size_t end = o + exts_len;
    while (o + 4 <= end) {
        uint16_t etype = (uint16_t)(((uint16_t)hs[o] << 8) | hs[o + 1]);
        size_t elen = ((size_t)hs[o + 2] << 8) | hs[o + 3];
        o += 4;
        if (o + elen > end)
            return 0;
        if (etype == 0) {
            if (elen < 5)
                return 0;
            if (hs[o + 2] != 0)
                return 0;
            size_t nlen = ((size_t)hs[o + 3] << 8) | hs[o + 4];
            if (nlen == 0 || 5 + nlen > elen)
                return 0;
            if (sni_off)
                *sni_off = 5 + o + 5;
            if (sni_len)
                *sni_len = nlen;
            return 1;
        }
        o += elen;
    }
    return 0;
}

static int is_dummy_ccs(const uint8_t *buf, size_t len)
{
    if (!buf || len < 6 || buf[0] != 20)
        return 0;
    uint16_t ver = (uint16_t)(((uint16_t)buf[1] << 8) | buf[2]);
    if ((ver & 0xFFFCu) != 0x0300u && ver != 0x0304u)
        return 0;
    return buf[3] == 0x00 && buf[4] == 0x01 && buf[5] == 0x01;
}

static int write_and_wait_ack(int fd, const uint8_t *data, size_t len, int fallback_ms)
{
    if (send_raw_all(fd, data, len) < 0)
        return -1;
    if (fallback_ms <= 0)
        fallback_ms = 500;
#if defined(__linux__) && defined(TCP_INFO)
    uint64_t start = frag_mono_ms();
    uint64_t deadline = start + (uint64_t)fallback_ms + 2000ULL;
    for (;;) {
        struct tcp_info ti;
        socklen_t tilen = sizeof(ti);
        if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &tilen) != 0) {
            sleep_ms_capped(fallback_ms);
            return 0;
        }
        if (ti.tcpi_unacked == 0) {
            /* Only fall back to sleep when TCP_INFO returned 0 unacked immediately
             * (e.g. broken stack or loopback), not after a real remote RTT ACK. */
            if (frag_mono_ms() - start <= 2ULL)
                sleep_ms_capped(fallback_ms);
            return 0;
        }
        if (frag_mono_ms() >= deadline)
            return 0;
        sleep_ms_capped(10);
    }
#else
    sleep_ms_capped(fallback_ms);
    return 0;
#endif
}

static ssize_t sni_frag_write_hello(int fd, const nk_tcp_frag_spec *spec, const uint8_t *buf,
                                    size_t len, size_t prefix_len, size_t sni_off, size_t sni_len)
{
    const uint8_t *hello = buf + prefix_len;
    size_t hlen = len - prefix_len;
    size_t rec_len = 5u + (((size_t)hello[3] << 8) | hello[4]);
    if (rec_len > hlen || sni_off < 5 || sni_off + sni_len > rec_len)
        return send_raw_all(fd, buf, len);

    int orig_nodelay = 0;
    socklen_t optlen = sizeof(orig_nodelay);
    int had_nodelay = (getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &orig_nodelay, &optlen) == 0);
    if (spec->sni_split_packet) {
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }

    /* Split SNI into dot-separated labels; pick a split point inside each
     * non-TLD label (and always at least one split inside the SNI). */
    size_t label_off[32], label_len[32];
    size_t nlabels = 0;
    size_t cur = 0;
    while (cur < sni_len && nlabels < 32) {
        size_t next = cur;
        while (next < sni_len && hello[sni_off + next] != '.')
            next++;
        label_off[nlabels] = sni_off + cur;
        label_len[nlabels] = next - cur;
        nlabels++;
        cur = next < sni_len ? next + 1 : sni_len;
    }
    size_t split_labels = nlabels > 1 ? nlabels - 1 : nlabels;
    /* Skip common 2-level ccTLD second label (e.g. co.uk, com.au, org.ru) if 3+ labels */
    if (nlabels >= 3 && label_len[nlabels - 1] == 2 && label_len[nlabels - 2] <= 3)
        split_labels = nlabels - 2;

    size_t splits[32];
    size_t nsplits = 0;
    for (size_t i = 0; i < split_labels && nsplits < 32; i++) {
        if (label_len[i] == 0)
            continue;
        size_t pos = label_off[i];
        if (label_len[i] > 1)
            pos += (size_t)nk_range_rand(1, (int)label_len[i] - 1);
        else if (pos == 5)
            pos = 6;
        if (pos > 5 && pos < rec_len && (nsplits == 0 || pos > splits[nsplits - 1]))
            splits[nsplits++] = pos;
    }
    if (nsplits == 0 && sni_len > 1)
        splits[nsplits++] = sni_off + (sni_len / 2);
    if (nsplits == 0)
        return send_raw_all(fd, buf, len);

    int fallback_ms = spec->fallback_delay_ms > 0 ? spec->fallback_delay_ms : 500;
    const uint8_t *trailing = hello + rec_len;
    size_t trailing_len = hlen - rec_len;
    ssize_t rc = (ssize_t)len;

    if (spec->sni_split_record) {
        size_t out_cap = len + (nsplits + 1) * 5 + 16;
        uint8_t *out = (uint8_t *)malloc(out_cap);
        if (!out)
            return send_raw_all(fd, buf, len);
        size_t o = 0;
        if (!spec->sni_split_packet && prefix_len > 0) {
            memcpy(out + o, buf, prefix_len);
            o += prefix_len;
        }
        for (size_t i = 0; i <= nsplits; i++) {
            size_t seg_start = (i == 0) ? 5 : splits[i - 1];
            size_t seg_end = (i == nsplits) ? rec_len : splits[i];
            size_t seg_len = seg_end - seg_start;
            if (spec->sni_split_packet) {
                o = 0;
                if (i == 0 && prefix_len > 0) {
                    memcpy(out + o, buf, prefix_len);
                    o += prefix_len;
                }
            }
            out[o++] = hello[0];
            out[o++] = hello[1];
            out[o++] = hello[2];
            out[o++] = (uint8_t)(seg_len >> 8);
            out[o++] = (uint8_t)(seg_len & 0xff);
            memcpy(out + o, hello + seg_start, seg_len);
            o += seg_len;
            if (i == nsplits && trailing_len > 0) {
                memcpy(out + o, trailing, trailing_len);
                o += trailing_len;
            }
            if (spec->sni_split_packet) {
                int wr = (i < nsplits) ? write_and_wait_ack(fd, out, o, fallback_ms)
                                       : (send_raw_all(fd, out, o) < 0 ? -1 : 0);
                if (wr < 0) {
                    rc = -1;
                    break;
                }
            }
        }
        if (rc >= 0 && !spec->sni_split_packet) {
            if (send_raw_all(fd, out, o) < 0)
                rc = -1;
        }
        free(out);
    } else {
        /* TCP packet fragmentation only */
        for (size_t i = 0; i <= nsplits; i++) {
            const uint8_t *seg_p;
            size_t seg_len;
            if (i == 0) {
                seg_p = buf;
                seg_len = prefix_len + splits[0];
            } else if (i == nsplits) {
                seg_p = buf + prefix_len + splits[i - 1];
                seg_len = len - (prefix_len + splits[i - 1]);
            } else {
                seg_p = hello + splits[i - 1];
                seg_len = splits[i] - splits[i - 1];
            }
            int wr = (i < nsplits) ? write_and_wait_ack(fd, seg_p, seg_len, fallback_ms)
                                   : (send_raw_all(fd, seg_p, seg_len) < 0 ? -1 : 0);
            if (wr < 0) {
                rc = -1;
                break;
            }
        }
    }

    if (spec->sni_split_packet && had_nodelay && !orig_nodelay) {
        int zero = 0;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &zero, sizeof(zero));
    }
    return rc;
}

ssize_t nk_tcp_frag_write(int fd, nk_tcp_frag_state *st, const nk_tcp_frag_spec *spec,
                          const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    if (!spec || !spec->enabled || !st || len == 0)
        return send_raw_all(fd, p, len);

    if (spec->sni_split_packet || spec->sni_split_record) {
        if (st->handshake_done)
            return send_raw_all(fd, p, len);
        size_t prefix_len = 0;
        if (!st->first_ch_written) {
            size_t soff = 0, slen = 0;
            if (!nk_tls_find_sni(p, len, &soff, &slen)) {
                st->handshake_done = 1;
                return send_raw_all(fd, p, len);
            }
            st->first_ch_written = 1;
            return sni_frag_write_hello(fd, spec, p, len, 0, soff, slen);
        }
        if (!st->dummy_ccs_written && is_dummy_ccs(p, len)) {
            st->dummy_ccs_written = 1;
            if (len == 6)
                return send_raw_all(fd, p, len);
            prefix_len = 6;
        }
        st->handshake_done = 1;
        size_t soff = 0, slen = 0;
        if (!nk_tls_find_sni(p + prefix_len, len - prefix_len, &soff, &slen))
            return send_raw_all(fd, p, len);
        return sni_frag_write_hello(fd, spec, p, len, prefix_len, soff, slen);
    }

    st->writes++;
    int len_min = spec->len_from > 0 ? spec->len_from : 10;
    int len_max = spec->len_to >= len_min ? spec->len_to : len_min;
    int del_min = spec->delay_from > 0 ? spec->delay_from : 0;
    int del_max = spec->delay_to >= del_min ? spec->delay_to : del_min;
    int max_split = spec->max_split_to > 0
                        ? nk_range_rand(spec->max_split_from > 0 ? spec->max_split_from : 1,
                                        spec->max_split_to)
                        : 0;

    if (spec->tlshello) {
        if (st->writes != 1 || len <= 5 || p[0] != 22)
            return send_raw_all(fd, p, len);
        size_t rlen = 5u + (((size_t)p[3] << 8) | p[4]);
        if (len < rlen)
            return send_raw_all(fd, p, len);
        const uint8_t *data = p + 5;
        size_t dlen = rlen - 5;
        size_t from = 0;
        int splits = 0;
        while (from < dlen) {
            int step = nk_range_rand(len_min, len_max);
            if (step < 1)
                step = 1;
            size_t to = from + (size_t)step;
            if (to > dlen || (max_split > 0 && splits + 1 >= max_split))
                to = dlen;
            size_t seg = to - from;
            uint8_t rec_hdr[5];
            rec_hdr[0] = p[0];
            rec_hdr[1] = p[1];
            rec_hdr[2] = p[2];
            rec_hdr[3] = (uint8_t)(seg >> 8);
            rec_hdr[4] = (uint8_t)(seg & 0xff);
            if (send_raw_all(fd, rec_hdr, 5) < 0 || send_raw_all(fd, data + from, seg) < 0)
                return -1;
            from = to;
            splits++;
            if (from < dlen && del_max > 0) {
                int ms = nk_range_rand(del_min, del_max);
                sleep_ms_capped(ms);
            }
        }
        if (len > rlen && send_raw_all(fd, p + rlen, len - rlen) < 0)
            return -1;
        return (ssize_t)len;
    }

    if (spec->packets_from > 0 &&
        (spec->packets_to < spec->packets_from || st->writes < (uint64_t)spec->packets_from ||
         st->writes > (uint64_t)spec->packets_to))
        return send_raw_all(fd, p, len);

    size_t from = 0;
    int splits = 0;
    while (from < len) {
        int step = nk_range_rand(len_min, len_max);
        if (step < 1)
            step = 1;
        size_t to = from + (size_t)step;
        if (to > len || (max_split > 0 && splits + 1 >= max_split))
            to = len;
        if (send_raw_all(fd, p + from, to - from) < 0)
            return -1;
        from = to;
        splits++;
        if (from < len && del_max > 0) {
            int ms = nk_range_rand(del_min, del_max);
            sleep_ms_capped(ms);
        }
    }
    return (ssize_t)len;
}
