/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <strings.h>
#include <time.h>

/* AnyTLS v2 multiplexed TLS proxy protocol + SagerNet UoT v2 (UDP-over-TCP)
 * - Self-contained RFC 1321 MD5 for padding-md5 (no OpenSSL/mbedTLS MD5 deps)
 * - Early-write packet splitting + CheckMark ('c') + cmdWaste padding scheme
 * - Dynamic cmdUpdatePaddingScheme + cmdSettings / cmdServerSettings / cmdSYNACK
 * - Keepalive cmdHeartRequest / cmdHeartResponse
 * - Reusable client TLS session pool (works over TLS, TLS+ECH, or REALITY)
 */

#define ANYTLS_HDR_LEN         7u
#define ANYTLS_MAX_FRAME       32768u
#define ANYTLS_MAX_STREAMS     128
#define ANYTLS_STREAM_MAX_BUF  (2u * 1024u * 1024u)
#define ANYTLS_POOL_CAP        16
#define ANYTLS_STACK_SIZE      (96u * 1024u)

static inline uint16_t rd_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline uint32_t rd_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static inline void wr_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static inline void wr_u32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

/* ------------------------------------------------------------------ */
/* Self-contained RFC 1321 MD5 (for AnyTLS padding-md5)                */
/* ------------------------------------------------------------------ */

static inline uint32_t md5_rotl(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32u - n));
}

static void md5_transform(uint32_t st[4], const uint8_t blk[64])
{
    static const uint32_t k[64] = {
        0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu,
        0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
        0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
        0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
        0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau,
        0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
        0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu,
        0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
        0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
        0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
        0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u,
        0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
        0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u,
        0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
        0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
        0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u
    };
    static const unsigned s[64] = {
        7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
        5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
        4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
        6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21
    };
    uint32_t m[16];
    for (int i = 0; i < 16; i++) {
        m[i] = (uint32_t)blk[i * 4] | ((uint32_t)blk[i * 4 + 1] << 8) |
               ((uint32_t)blk[i * 4 + 2] << 16) | ((uint32_t)blk[i * 4 + 3] << 24);
    }
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3];
    for (unsigned i = 0; i < 64; i++) {
        uint32_t f, g;
        if (i < 16) {
            f = (b & c) | ((~b) & d);
            g = i;
        } else if (i < 32) {
            f = (d & b) | ((~d) & c);
            g = (5u * i + 1u) & 15u;
        } else if (i < 48) {
            f = b ^ c ^ d;
            g = (3u * i + 5u) & 15u;
        } else {
            f = c ^ (b | (~d));
            g = (7u * i) & 15u;
        }
        uint32_t tmp = d;
        d = c;
        c = b;
        b = b + md5_rotl(a + f + k[i] + m[g], s[i]);
        a = tmp;
    }
    st[0] += a;
    st[1] += b;
    st[2] += c;
    st[3] += d;
}

void nk_md5(const void *data, size_t len, uint8_t out[16])
{
    uint32_t st[4] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u };
    const uint8_t *p = (const uint8_t *)data;
    size_t rem = len;
    while (rem >= 64) {
        md5_transform(st, p);
        p += 64;
        rem -= 64;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    if (rem)
        memcpy(tail, p, rem);
    tail[rem] = 0x80;
    size_t pad_len = (rem < 56) ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++)
        tail[pad_len - 8 + i] = (uint8_t)(bits >> (8 * i));
    md5_transform(st, tail);
    if (pad_len == 128)
        md5_transform(st, tail + 64);
    for (int i = 0; i < 4; i++) {
        out[i * 4 + 0] = (uint8_t)st[i];
        out[i * 4 + 1] = (uint8_t)(st[i] >> 8);
        out[i * 4 + 2] = (uint8_t)(st[i] >> 16);
        out[i * 4 + 3] = (uint8_t)(st[i] >> 24);
    }
}

void nk_md5_hex(const void *data, size_t len, char out[33])
{
    static const char hex[] = "0123456789abcdef";
    uint8_t d[16];
    nk_md5(data, len, d);
    for (int i = 0; i < 16; i++) {
        out[i * 2] = hex[d[i] >> 4];
        out[i * 2 + 1] = hex[d[i] & 15];
    }
    out[32] = '\0';
}

/* ------------------------------------------------------------------ */
/* AnyTLS Padding Scheme                                               */
/* ------------------------------------------------------------------ */

static const char k_default_padding[] =
    "stop=8\n"
    "0=30-30\n"
    "1=100-400\n"
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n"
    "3=9-9,500-1000\n"
    "4=500-1000\n"
    "5=500-1000\n"
    "6=500-1000\n"
    "7=500-1000";

int nk_anytls_padding_parse(nk_anytls_padding *p, const char *scheme, size_t len)
{
    if (!p || !scheme || len == 0 || len >= sizeof(p->raw))
        return -1;
    memset(p, 0, sizeof(*p));
    memcpy(p->raw, scheme, len);
    p->raw[len] = '\0';
    p->raw_len = len;
    nk_md5_hex(scheme, len, p->md5_hex);

    const char *s = p->raw;
    const char *end = p->raw + len;
    while (s < end) {
        const char *nl = (const char *)memchr(s, '\n', (size_t)(end - s));
        const char *le = nl ? nl : end;
        while (le > s && (le[-1] == '\r' || le[-1] == ' ' || le[-1] == '\t'))
            le--;
        while (s < le && (*s == ' ' || *s == '\t'))
            s++;
        if (s < le) {
            const char *eq = (const char *)memchr(s, '=', (size_t)(le - s));
            if (eq && eq > s && eq + 1 < le) {
                size_t klen = (size_t)(eq - s);
                const char *val = eq + 1;
                size_t vlen = (size_t)(le - val);
                if (klen == 4 && !memcmp(s, "stop", 4)) {
                    int st = 0;
                    for (size_t i = 0; i < vlen; i++) {
                        if (val[i] < '0' || val[i] > '9') {
                            st = -1;
                            break;
                        }
                        st = st * 10 + (val[i] - '0');
                        if (st > NK_ANYTLS_PAD_MAX_PKTS)
                            st = NK_ANYTLS_PAD_MAX_PKTS;
                    }
                    if (st >= 0)
                        p->stop = st;
                } else {
                    int idx = 0;
                    int ok = 1;
                    for (size_t i = 0; i < klen; i++) {
                        if (s[i] < '0' || s[i] > '9') {
                            ok = 0;
                            break;
                        }
                        idx = idx * 10 + (s[i] - '0');
                    }
                    if (ok && idx >= 0 && idx < NK_ANYTLS_PAD_MAX_PKTS) {
                        nk_anytls_pad_rule *r = &p->rules[idx];
                        r->count = 0;
                        const char *tp = val;
                        while (tp < le && r->count < NK_ANYTLS_PAD_MAX_ITEMS) {
                            const char *cm = (const char *)memchr(tp, ',', (size_t)(le - tp));
                            const char *te = cm ? cm : le;
                            if (te - tp == 1 && *tp == 'c') {
                                r->items[r->count].is_check = 1;
                                r->items[r->count].min = 0;
                                r->items[r->count].max = 0;
                                r->count++;
                            } else if (te > tp) {
                                uint32_t lo = 0, hi = 0;
                                const char *dash = (const char *)memchr(tp, '-', (size_t)(te - tp));
                                int valid = 1;
                                const char *a_end = dash ? dash : te;
                                if (a_end == tp)
                                    valid = 0;
                                for (const char *q = tp; q < a_end; q++) {
                                    if (*q < '0' || *q > '9') { valid = 0; break; }
                                    lo = lo * 10u + (uint32_t)(*q - '0');
                                    if (lo > 65535u) lo = 65535u;
                                }
                                if (dash) {
                                    if (dash + 1 >= te)
                                        valid = 0;
                                    for (const char *q = dash + 1; q < te; q++) {
                                        if (*q < '0' || *q > '9') { valid = 0; break; }
                                        hi = hi * 10u + (uint32_t)(*q - '0');
                                        if (hi > 65535u) hi = 65535u;
                                    }
                                } else {
                                    hi = lo;
                                }
                                if (valid) {
                                    if (hi < lo) { uint32_t t = lo; lo = hi; hi = t; }
                                    r->items[r->count].is_check = 0;
                                    r->items[r->count].min = lo;
                                    r->items[r->count].max = hi;
                                    r->count++;
                                }
                            }
                            tp = cm ? cm + 1 : le;
                        }
                    }
                }
            }
        }
        s = nl ? nl + 1 : end;
    }
    return 0;
}

void nk_anytls_padding_default(nk_anytls_padding *p)
{
    (void)nk_anytls_padding_parse(p, k_default_padding, sizeof(k_default_padding) - 1);
}

static uint32_t pick_range(uint32_t lo, uint32_t hi)
{
    if (hi <= lo)
        return lo;
    return lo + (nk_rand32() % (hi - lo + 1u));
}

/* ------------------------------------------------------------------ */
/* Address codecs: SOCKS5 (AnyTLS dest) & AddrParser (UoT v2)          */
/* ------------------------------------------------------------------ */

static int stream_read_full(nk_anytls_stream *st, uint8_t *out, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = nk_anytls_stream_read(st, out + got, n - got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

size_t nk_anytls_encode_socksaddr(uint8_t *out, size_t cap, const char *host, int port)
{
    if (!out || !host || !*host || port < 0 || port > 65535)
        return 0;
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, host, &v4) == 1) {
        if (cap < 7)
            return 0;
        out[0] = 0x01;
        memcpy(out + 1, &v4, 4);
        wr_u16(out + 5, (uint16_t)port);
        return 7;
    }
    if (inet_pton(AF_INET6, host, &v6) == 1) {
        if (cap < 19)
            return 0;
        out[0] = 0x04;
        memcpy(out + 1, &v6, 16);
        wr_u16(out + 17, (uint16_t)port);
        return 19;
    }
    size_t hlen = strlen(host);
    if (hlen > 255 || cap < 1 + 1 + hlen + 2)
        return 0;
    out[0] = 0x03;
    out[1] = (uint8_t)hlen;
    memcpy(out + 2, host, hlen);
    wr_u16(out + 2 + hlen, (uint16_t)port);
    return 4 + hlen;
}

int nk_anytls_read_socksaddr(nk_anytls_stream *st, char host[256], int *port)
{
    uint8_t atyp = 0;
    if (stream_read_full(st, &atyp, 1) != 0)
        return -1;
    if (atyp == 0x01) {
        uint8_t b[6];
        if (stream_read_full(st, b, 6) != 0 || !inet_ntop(AF_INET, b, host, 256))
            return -1;
        *port = (int)rd_u16(b + 4);
        return 0;
    }
    if (atyp == 0x04) {
        uint8_t b[18];
        if (stream_read_full(st, b, 18) != 0 || !inet_ntop(AF_INET6, b, host, 256))
            return -1;
        *port = (int)rd_u16(b + 16);
        return 0;
    }
    if (atyp == 0x03) {
        uint8_t dlen = 0;
        if (stream_read_full(st, &dlen, 1) != 0 || dlen == 0)
            return -1;
        uint8_t b[258];
        if (stream_read_full(st, b, (size_t)dlen + 2u) != 0)
            return -1;
        memcpy(host, b, dlen);
        host[dlen] = '\0';
        *port = (int)rd_u16(b + dlen);
        return 0;
    }
    return -1;
}

/* SagerNet UoT AddrParser: 0x00=IPv4, 0x01=IPv6, 0x02=Domain */
size_t nk_uot_encode_addr(uint8_t *out, size_t cap, const char *host, int port)
{
    if (!out || !host || !*host || port < 0 || port > 65535)
        return 0;
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, host, &v4) == 1) {
        if (cap < 7)
            return 0;
        out[0] = 0x00;
        memcpy(out + 1, &v4, 4);
        wr_u16(out + 5, (uint16_t)port);
        return 7;
    }
    if (inet_pton(AF_INET6, host, &v6) == 1) {
        if (cap < 19)
            return 0;
        out[0] = 0x01;
        memcpy(out + 1, &v6, 16);
        wr_u16(out + 17, (uint16_t)port);
        return 19;
    }
    size_t hlen = strlen(host);
    if (hlen > 255 || cap < 1 + 1 + hlen + 2)
        return 0;
    out[0] = 0x02;
    out[1] = (uint8_t)hlen;
    memcpy(out + 2, host, hlen);
    wr_u16(out + 2 + hlen, (uint16_t)port);
    return 4 + hlen;
}

int nk_uot_read_addr(nk_anytls_stream *st, char host[256], int *port)
{
    uint8_t atyp = 0;
    if (stream_read_full(st, &atyp, 1) != 0)
        return -1;
    if (atyp == 0x00) {
        uint8_t b[6];
        if (stream_read_full(st, b, 6) != 0 || !inet_ntop(AF_INET, b, host, 256))
            return -1;
        *port = (int)rd_u16(b + 4);
        return 0;
    }
    if (atyp == 0x01) {
        uint8_t b[18];
        if (stream_read_full(st, b, 18) != 0 || !inet_ntop(AF_INET6, b, host, 256))
            return -1;
        *port = (int)rd_u16(b + 16);
        return 0;
    }
    if (atyp == 0x02) {
        uint8_t dlen = 0;
        if (stream_read_full(st, &dlen, 1) != 0 || dlen == 0)
            return -1;
        uint8_t b[258];
        if (stream_read_full(st, b, (size_t)dlen + 2u) != 0)
            return -1;
        memcpy(host, b, dlen);
        host[dlen] = '\0';
        *port = (int)rd_u16(b + dlen);
        return 0;
    }
    return -1;
}

size_t nk_uot_encode_req(uint8_t *out, size_t cap, int is_connect, const char *host, int port)
{
    if (!out || cap < 8)
        return 0;
    out[0] = is_connect ? 1 : 0;
    size_t alen = nk_uot_encode_addr(out + 1, cap - 1, host, port);
    return alen ? 1 + alen : 0;
}

int nk_uot_read_req(nk_anytls_stream *st, int *is_connect, char host[256], int *port)
{
    uint8_t ic = 0;
    if (stream_read_full(st, &ic, 1) != 0)
        return -1;
    *is_connect = ic ? 1 : 0;
    return nk_uot_read_addr(st, host, port);
}

/* ------------------------------------------------------------------ */
/* AnyTLS Session & Multiplexed Stream                                 */
/* ------------------------------------------------------------------ */

struct nk_anytls_stream {
    nk_anytls_session *sess;
    uint32_t id;
    int refs;
    int in_table;
    int peer_eof;
    int local_closed;
    int aborted;

    int synack_rcvd;
    char synack_err[192];

    uint8_t *buf;
    size_t cap, head, len;

    pthread_cond_t cond;
    struct nk_anytls_stream *accept_next;
};

struct nk_anytls_session {
    nk_anytls_io io;
    int is_server;
    nk_anytls_padding padding;
    nk_anytls_padding_cb on_padding_update;
    void *cb_user;

    pthread_mutex_t wlock;
    int pkt_counter;
    uint8_t *init_buf;
    size_t init_len;

    pthread_mutex_t lock;
    pthread_cond_t accept_cond;
    pthread_t reader;
    int reader_started;
    int closed;
    int dead;
    int refs;

    int peer_version;
    uint32_t next_sid;
    uint64_t last_active_ms;

    nk_anytls_stream *streams[ANYTLS_MAX_STREAMS];
    size_t nstreams;
    nk_anytls_stream *accept_head;
    nk_anytls_stream *accept_tail;
};

static int io_read_full(const nk_anytls_io *io, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = io->read(io->ctx, buf + got, n - got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static void stream_unref_locked(nk_anytls_stream *st)
{
    if (--st->refs > 0)
        return;
    pthread_cond_destroy(&st->cond);
    free(st->buf);
    free(st);
}

static void session_destroy(nk_anytls_session *s)
{
    if (s->io.close)
        s->io.close(s->io.ctx);
    free(s->init_buf);
    pthread_cond_destroy(&s->accept_cond);
    pthread_mutex_destroy(&s->lock);
    pthread_mutex_destroy(&s->wlock);
    free(s);
}

static void session_unref(nk_anytls_session *s)
{
    int last = 0;
    pthread_mutex_lock(&s->lock);
    if (--s->refs == 0)
        last = 1;
    pthread_mutex_unlock(&s->lock);
    if (last)
        session_destroy(s);
}

static void session_mark_dead_locked(nk_anytls_session *s)
{
    if (s->dead)
        return;
    s->dead = 1;
    for (size_t i = 0; i < s->nstreams; i++) {
        nk_anytls_stream *st = s->streams[i];
        st->peer_eof = 1;
        st->synack_rcvd = 1;
        pthread_cond_broadcast(&st->cond);
    }
    pthread_cond_broadcast(&s->accept_cond);
}

/* Write `data[0..len]` applying AnyTLS early-write splitting + cmdWaste padding
 * while `s->pkt_counter < s->padding.stop`. Caller holds `s->wlock`. */
static int session_write_raw_locked(nk_anytls_session *s, const uint8_t *data, size_t len)
{
    /* Prepend buffered client auth + cmdSettings to the very first write. */
    uint8_t *combined = NULL;
    if (s->init_buf && s->init_len > 0) {
        combined = (uint8_t *)malloc(s->init_len + len);
        if (!combined)
            return -1;
        memcpy(combined, s->init_buf, s->init_len);
        if (len)
            memcpy(combined + s->init_len, data, len);
        data = combined;
        len += s->init_len;
        free(s->init_buf);
        s->init_buf = NULL;
        s->init_len = 0;
    }

    int rc = 0;
    if (!s->is_server && s->pkt_counter < s->padding.stop) {
        int pkt = s->pkt_counter;
        s->pkt_counter++;
        const nk_anytls_pad_rule *rule = (pkt >= 1 && pkt < NK_ANYTLS_PAD_MAX_PKTS)
                                             ? &s->padding.rules[pkt]
                                             : NULL;
        if (rule && rule->count > 0) {
            const uint8_t *p = data;
            size_t rem = len;
            for (size_t i = 0; i < rule->count; i++) {
                const nk_anytls_pad_item *it = &rule->items[i];
                if (it->is_check) {
                    if (rem == 0)
                        break;
                    continue;
                }
                size_t target = (size_t)pick_range(it->min, it->max);
                if (rem > target) {
                    if (target > 0 && s->io.write_all(s->io.ctx, p, target) != 0) {
                        rc = -1;
                        goto done;
                    }
                    p += target;
                    rem -= target;
                } else if (rem > 0) {
                    size_t need = target - rem;
                    if (need >= ANYTLS_HDR_LEN) {
                        size_t pad_body = need - ANYTLS_HDR_LEN;
                        if (pad_body > 65535u)
                            pad_body = 65535u;
                        size_t chunk_len = rem + ANYTLS_HDR_LEN + pad_body;
                        uint8_t *chunk = (uint8_t *)calloc(1, chunk_len);
                        if (!chunk) {
                            rc = -1;
                            goto done;
                        }
                        memcpy(chunk, p, rem);
                        chunk[rem] = NK_ANYTLS_CMD_WASTE;
                        wr_u32(chunk + rem + 1, 0);
                        wr_u16(chunk + rem + 5, (uint16_t)pad_body);
                        rc = s->io.write_all(s->io.ctx, chunk, chunk_len);
                        free(chunk);
                        if (rc != 0)
                            goto done;
                        p += rem;
                        rem = 0;
                    } else {
                        if (s->io.write_all(s->io.ctx, p, rem) != 0) {
                            rc = -1;
                            goto done;
                        }
                        p += rem;
                        rem = 0;
                    }
                } else if (target >= ANYTLS_HDR_LEN) {
                    size_t pad_body = target - ANYTLS_HDR_LEN;
                    if (pad_body > 65535u)
                        pad_body = 65535u;
                    size_t chunk_len = ANYTLS_HDR_LEN + pad_body;
                    uint8_t *chunk = (uint8_t *)calloc(1, chunk_len);
                    if (!chunk) {
                        rc = -1;
                        goto done;
                    }
                    chunk[0] = NK_ANYTLS_CMD_WASTE;
                    wr_u32(chunk + 1, 0);
                    wr_u16(chunk + 5, (uint16_t)pad_body);
                    rc = s->io.write_all(s->io.ctx, chunk, chunk_len);
                    free(chunk);
                    if (rc != 0)
                        goto done;
                }
            }
            if (rem > 0)
                rc = s->io.write_all(s->io.ctx, p, rem);
            goto done;
        }
    }

    if (len > 0)
        rc = s->io.write_all(s->io.ctx, data, len);

done:
    free(combined);
    return rc;
}

static int session_send_frame(nk_anytls_session *s, uint8_t cmd, uint32_t sid,
                              const uint8_t *data, size_t len)
{
    if (len > 65535u)
        return -1;
    uint8_t stack[ANYTLS_HDR_LEN + 1024];
    uint8_t *buf = (ANYTLS_HDR_LEN + len <= sizeof(stack))
                       ? stack
                       : (uint8_t *)malloc(ANYTLS_HDR_LEN + len);
    if (!buf)
        return -1;
    buf[0] = cmd;
    wr_u32(buf + 1, sid);
    wr_u16(buf + 5, (uint16_t)len);
    if (len)
        memcpy(buf + ANYTLS_HDR_LEN, data, len);

    pthread_mutex_lock(&s->lock);
    int dead = s->dead || s->closed;
    pthread_mutex_unlock(&s->lock);
    if (dead) {
        if (buf != stack)
            free(buf);
        return -1;
    }

    pthread_mutex_lock(&s->wlock);
    int rc = session_write_raw_locked(s, buf, ANYTLS_HDR_LEN + len);
    pthread_mutex_unlock(&s->wlock);

    if (buf != stack)
        free(buf);
    if (rc != 0) {
        pthread_mutex_lock(&s->lock);
        session_mark_dead_locked(s);
        pthread_mutex_unlock(&s->lock);
    }
    return rc;
}

static nk_anytls_stream *session_find_stream_locked(nk_anytls_session *s, uint32_t sid)
{
    for (size_t i = 0; i < s->nstreams; i++) {
        if (s->streams[i]->id == sid)
            return s->streams[i];
    }
    return NULL;
}

static void session_remove_stream_locked(nk_anytls_session *s, nk_anytls_stream *st)
{
    if (!st->in_table)
        return;
    for (size_t i = 0; i < s->nstreams; i++) {
        if (s->streams[i] == st) {
            s->streams[i] = s->streams[--s->nstreams];
            st->in_table = 0;
            stream_unref_locked(st);
            return;
        }
    }
}

static nk_anytls_stream *stream_alloc_locked(nk_anytls_session *s, uint32_t sid)
{
    if (s->nstreams >= ANYTLS_MAX_STREAMS)
        return NULL;
    nk_anytls_stream *st = (nk_anytls_stream *)calloc(1, sizeof(*st));
    if (!st)
        return NULL;
    st->sess = s;
    st->id = sid;
    st->refs = 2; /* 1 for table, 1 for owner */
    st->in_table = 1;
    pthread_cond_init(&st->cond, NULL);
    s->streams[s->nstreams++] = st;
    s->refs++; /* stream holds a ref to session */
    return st;
}

static int stream_push_locked(nk_anytls_stream *st, const uint8_t *data, size_t len)
{
    if (st->local_closed || st->aborted || len == 0)
        return 0;
    if (st->len + len > ANYTLS_STREAM_MAX_BUF)
        return -1;
    if (st->len + len > st->cap) {
        size_t ncap = st->cap ? st->cap * 2 : 16384u;
        while (ncap < st->len + len)
            ncap = ncap > ANYTLS_STREAM_MAX_BUF / 2 ? ANYTLS_STREAM_MAX_BUF : ncap * 2;
        uint8_t *nb = (uint8_t *)malloc(ncap);
        if (!nb)
            return -1;
        if (st->len > 0) {
            size_t first = st->cap - st->head;
            if (first > st->len)
                first = st->len;
            memcpy(nb, st->buf + st->head, first);
            if (st->len > first)
                memcpy(nb + first, st->buf, st->len - first);
        }
        free(st->buf);
        st->buf = nb;
        st->cap = ncap;
        st->head = 0;
    }
    size_t tail = (st->head + st->len) % st->cap;
    size_t first = st->cap - tail;
    if (first > len)
        first = len;
    memcpy(st->buf + tail, data, first);
    if (len > first)
        memcpy(st->buf, data + first, len - first);
    st->len += len;
    pthread_cond_broadcast(&st->cond);
    return 0;
}

static void parse_kv_settings(const char *data, size_t len, int *ver_out, char md5_out[33])
{
    if (ver_out)
        *ver_out = 1;
    if (md5_out)
        md5_out[0] = '\0';
    const char *p = data;
    const char *end = data + len;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        const char *le = nl ? nl : end;
        while (le > p && le[-1] == '\r')
            le--;
        const char *eq = (const char *)memchr(p, '=', (size_t)(le - p));
        if (eq && eq > p) {
            size_t klen = (size_t)(eq - p);
            const char *v = eq + 1;
            size_t vlen = (size_t)(le - v);
            if (ver_out && klen == 1 && p[0] == 'v' && vlen > 0) {
                int val = 0;
                for (size_t i = 0; i < vlen && v[i] >= '0' && v[i] <= '9'; i++)
                    val = val * 10 + (v[i] - '0');
                if (val > 0)
                    *ver_out = val;
            } else if (md5_out && klen == 11 && !memcmp(p, "padding-md5", 11) && vlen == 32) {
                memcpy(md5_out, v, 32);
                md5_out[32] = '\0';
            }
        }
        p = nl ? nl + 1 : end;
    }
}

static void *anytls_reader_main(void *arg)
{
    nk_anytls_session *s = (nk_anytls_session *)arg;
    uint8_t *payload = (uint8_t *)malloc(65536u);
    if (!payload)
        goto die;

    for (;;) {
        uint8_t hdr[ANYTLS_HDR_LEN];
        if (io_read_full(&s->io, hdr, ANYTLS_HDR_LEN) != 0)
            break;
        uint8_t cmd = hdr[0];
        uint32_t sid = rd_u32(hdr + 1);
        uint16_t dlen = rd_u16(hdr + 5);
        if (dlen > 0 && io_read_full(&s->io, payload, dlen) != 0)
            break;

        pthread_mutex_lock(&s->lock);
        s->last_active_ms = mono_ms();
        pthread_mutex_unlock(&s->lock);

        if (cmd == NK_ANYTLS_CMD_WASTE) {
            continue;
        } else if (cmd == NK_ANYTLS_CMD_SYN && s->is_server) {
            pthread_mutex_lock(&s->lock);
            if (!session_find_stream_locked(s, sid)) {
                nk_anytls_stream *st = stream_alloc_locked(s, sid);
                if (st) {
                    if (s->accept_tail)
                        s->accept_tail->accept_next = st;
                    else
                        s->accept_head = st;
                    s->accept_tail = st;
                    pthread_cond_signal(&s->accept_cond);
                }
            }
            pthread_mutex_unlock(&s->lock);
        } else if (cmd == NK_ANYTLS_CMD_PSH) {
            pthread_mutex_lock(&s->lock);
            nk_anytls_stream *st = session_find_stream_locked(s, sid);
            if (st) {
                if (stream_push_locked(st, payload, dlen) != 0) {
                    st->peer_eof = 1;
                    pthread_cond_broadcast(&st->cond);
                }
            }
            pthread_mutex_unlock(&s->lock);
        } else if (cmd == NK_ANYTLS_CMD_FIN) {
            pthread_mutex_lock(&s->lock);
            nk_anytls_stream *st = session_find_stream_locked(s, sid);
            if (st) {
                st->peer_eof = 1;
                st->synack_rcvd = 1;
                pthread_cond_broadcast(&st->cond);
                if (st->local_closed)
                    session_remove_stream_locked(s, st);
            }
            pthread_mutex_unlock(&s->lock);
        } else if (cmd == NK_ANYTLS_CMD_SETTINGS && s->is_server) {
            int cver = 1;
            char cmd5[33];
            parse_kv_settings((const char *)payload, dlen, &cver, cmd5);
            pthread_mutex_lock(&s->lock);
            s->peer_version = cver;
            pthread_mutex_unlock(&s->lock);
            if (cver >= 2) {
                static const char srv_set[] = "v=2";
                (void)session_send_frame(s, NK_ANYTLS_CMD_SERVER_SETTINGS, 0,
                                         (const uint8_t *)srv_set, sizeof(srv_set) - 1);
            }
            if (s->padding.raw_len > 0 && strcasecmp(cmd5, s->padding.md5_hex) != 0) {
                (void)session_send_frame(s, NK_ANYTLS_CMD_UPDATE_PADDING, 0,
                                         (const uint8_t *)s->padding.raw, s->padding.raw_len);
            }
        } else if (cmd == NK_ANYTLS_CMD_SERVER_SETTINGS && !s->is_server) {
            int sver = 1;
            parse_kv_settings((const char *)payload, dlen, &sver, NULL);
            pthread_mutex_lock(&s->lock);
            s->peer_version = sver;
            pthread_mutex_unlock(&s->lock);
        } else if (cmd == NK_ANYTLS_CMD_UPDATE_PADDING && !s->is_server) {
            if (dlen > 0 && dlen < sizeof(s->padding.raw)) {
                nk_anytls_padding np;
                if (nk_anytls_padding_parse(&np, (const char *)payload, dlen) == 0) {
                    if (s->on_padding_update)
                        s->on_padding_update(s->cb_user, (const char *)payload, dlen);
                    NK_LOGD("anytls: updated padding scheme (md5=%s, stop=%d)",
                            np.md5_hex, np.stop);
                }
            }
        } else if (cmd == NK_ANYTLS_CMD_SYNACK && !s->is_server) {
            pthread_mutex_lock(&s->lock);
            nk_anytls_stream *st = session_find_stream_locked(s, sid);
            if (st) {
                st->synack_rcvd = 1;
                if (dlen > 0) {
                    size_t n = dlen < sizeof(st->synack_err) - 1 ? dlen : sizeof(st->synack_err) - 1;
                    memcpy(st->synack_err, payload, n);
                    st->synack_err[n] = '\0';
                    st->peer_eof = 1;
                }
                pthread_cond_broadcast(&st->cond);
            }
            pthread_mutex_unlock(&s->lock);
        } else if (cmd == NK_ANYTLS_CMD_HEART_REQ) {
            (void)session_send_frame(s, NK_ANYTLS_CMD_HEART_RESP, sid, NULL, 0);
        } else if (cmd == NK_ANYTLS_CMD_HEART_RESP) {
            /* last_active_ms already updated above */
        } else if (cmd == NK_ANYTLS_CMD_ALERT) {
            char msg[192];
            size_t n = dlen < sizeof(msg) - 1 ? dlen : sizeof(msg) - 1;
            memcpy(msg, payload, n);
            msg[n] = '\0';
            NK_LOGW("anytls: peer alert: %s", msg);
            break;
        }
    }

die:
    free(payload);
    pthread_mutex_lock(&s->lock);
    session_mark_dead_locked(s);
    /* Drain any unaccepted server streams so they don't leak. */
    while (s->accept_head) {
        nk_anytls_stream *st = s->accept_head;
        s->accept_head = st->accept_next;
        st->local_closed = 1;
        session_remove_stream_locked(s, st);
        stream_unref_locked(st);
        s->refs--; /* balance stream's session ref */
    }
    s->accept_tail = NULL;
    /* Drop table references for all streams still listed. */
    while (s->nstreams > 0) {
        nk_anytls_stream *st = s->streams[s->nstreams - 1];
        session_remove_stream_locked(s, st);
    }
    pthread_mutex_unlock(&s->lock);
    session_unref(s);
    return NULL;
}

nk_anytls_session *nk_anytls_session_new(nk_anytls_io io, const nk_anytls_sess_cfg *cfg)
{
    if (!cfg || !io.read || !io.write_all)
        return NULL;
    nk_anytls_session *s = (nk_anytls_session *)calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    s->io = io;
    s->is_server = cfg->is_server ? 1 : 0;
    s->on_padding_update = cfg->on_padding_update;
    s->cb_user = cfg->cb_user;
    if (cfg->padding)
        s->padding = *cfg->padding;
    else
        nk_anytls_padding_default(&s->padding);
    s->pkt_counter = 1; /* packet 0 is auth padding0 */
    s->next_sid = 1;
    s->peer_version = 1;
    s->last_active_ms = mono_ms();
    s->refs = 2; /* 1 for caller, 1 for reader thread */
    pthread_mutex_init(&s->wlock, NULL);
    pthread_mutex_init(&s->lock, NULL);
    pthread_cond_init(&s->accept_cond, NULL);

    if (!s->is_server) {
        /* Build buffered auth header + cmdSettings frame to coalesce with first stream. */
        uint32_t pad0 = 30;
        if (s->padding.stop > 0 && s->padding.rules[0].count > 0 &&
            !s->padding.rules[0].items[0].is_check) {
            pad0 = pick_range(s->padding.rules[0].items[0].min,
                              s->padding.rules[0].items[0].max);
            if (pad0 > 4096)
                pad0 = 4096;
        }
        char settings[256];
        const char *meta = (cfg->client_meta && *cfg->client_meta) ? cfg->client_meta : "";
        int slen = snprintf(settings, sizeof(settings), "v=2\nclient=%s\npadding-md5=%s",
                            meta, s->padding.md5_hex);
        if (slen <= 0 || (size_t)slen >= sizeof(settings))
            goto fail;

        size_t total = 32u + 2u + pad0 + ANYTLS_HDR_LEN + (size_t)slen;
        s->init_buf = (uint8_t *)calloc(1, total);
        if (!s->init_buf)
            goto fail;
        size_t o = 0;
        memcpy(s->init_buf + o, cfg->pw_hash, 32);
        o += 32;
        wr_u16(s->init_buf + o, (uint16_t)pad0);
        o += 2;
        /* pad0 zero bytes already zeroed by calloc */
        o += pad0;
        s->init_buf[o] = NK_ANYTLS_CMD_SETTINGS;
        wr_u32(s->init_buf + o + 1, 0);
        wr_u16(s->init_buf + o + 5, (uint16_t)slen);
        memcpy(s->init_buf + o + ANYTLS_HDR_LEN, settings, (size_t)slen);
        s->init_len = total;
    }

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, ANYTLS_STACK_SIZE);
    if (pthread_create(&s->reader, &attr, anytls_reader_main, s) != 0) {
        pthread_attr_destroy(&attr);
        goto fail;
    }
    pthread_attr_destroy(&attr);
    s->reader_started = 1;
    return s;

fail:
    free(s->init_buf);
    pthread_cond_destroy(&s->accept_cond);
    pthread_mutex_destroy(&s->lock);
    pthread_mutex_destroy(&s->wlock);
    free(s);
    return NULL;
}

int nk_anytls_session_dead(nk_anytls_session *s)
{
    if (!s)
        return 1;
    pthread_mutex_lock(&s->lock);
    int d = s->dead || s->closed;
    pthread_mutex_unlock(&s->lock);
    return d;
}

uint32_t nk_anytls_session_active(nk_anytls_session *s)
{
    if (!s)
        return 0;
    pthread_mutex_lock(&s->lock);
    uint32_t n = (uint32_t)s->nstreams;
    pthread_mutex_unlock(&s->lock);
    return n;
}

int nk_anytls_session_peer_version(nk_anytls_session *s)
{
    if (!s)
        return 1;
    pthread_mutex_lock(&s->lock);
    int v = s->peer_version;
    pthread_mutex_unlock(&s->lock);
    return v;
}

void nk_anytls_session_close(nk_anytls_session *s)
{
    if (!s)
        return;
    pthread_mutex_lock(&s->lock);
    s->closed = 1;
    session_mark_dead_locked(s);
    int started = s->reader_started;
    s->reader_started = 0;
    pthread_mutex_unlock(&s->lock);
    if (s->io.shutdown)
        s->io.shutdown(s->io.ctx);
    if (started)
        pthread_detach(s->reader);
    session_unref(s);
}

void nk_anytls_session_wait_close(nk_anytls_session *s)
{
    if (!s)
        return;
    pthread_mutex_lock(&s->lock);
    s->closed = 1;
    session_mark_dead_locked(s);
    int started = s->reader_started;
    s->reader_started = 0;
    pthread_mutex_unlock(&s->lock);
    if (s->io.shutdown)
        s->io.shutdown(s->io.ctx);
    if (started)
        pthread_join(s->reader, NULL);
    session_unref(s);
}

nk_anytls_stream *nk_anytls_session_open(nk_anytls_session *s, char *err, size_t errlen)
{
    if (!s || s->is_server) {
        snprintf(err, errlen, "anytls: invalid session");
        return NULL;
    }
    pthread_mutex_lock(&s->lock);
    if (s->dead || s->closed) {
        pthread_mutex_unlock(&s->lock);
        snprintf(err, errlen, "anytls: session closed");
        return NULL;
    }
    uint32_t sid = s->next_sid++;
    nk_anytls_stream *st = stream_alloc_locked(s, sid);
    pthread_mutex_unlock(&s->lock);
    if (!st) {
        snprintf(err, errlen, "anytls: stream limit reached");
        return NULL;
    }
    /* Buffer SYN into init_buf if this is the very first stream, or send SYN directly. */
    pthread_mutex_lock(&s->wlock);
    if (s->init_buf && s->init_len > 0) {
        uint8_t *nb = (uint8_t *)realloc(s->init_buf, s->init_len + ANYTLS_HDR_LEN);
        if (!nb) {
            pthread_mutex_unlock(&s->wlock);
            nk_anytls_stream_close(st);
            snprintf(err, errlen, "out of memory");
            return NULL;
        }
        s->init_buf = nb;
        s->init_buf[s->init_len] = NK_ANYTLS_CMD_SYN;
        wr_u32(s->init_buf + s->init_len + 1, sid);
        wr_u16(s->init_buf + s->init_len + 5, 0);
        s->init_len += ANYTLS_HDR_LEN;
        pthread_mutex_unlock(&s->wlock);
        return st;
    }
    pthread_mutex_unlock(&s->wlock);

    if (session_send_frame(s, NK_ANYTLS_CMD_SYN, sid, NULL, 0) != 0) {
        nk_anytls_stream_close(st);
        snprintf(err, errlen, "anytls: failed to send SYN");
        return NULL;
    }
    return st;
}

nk_anytls_stream *nk_anytls_session_accept(nk_anytls_session *s, int timeout_ms)
{
    if (!s || !s->is_server)
        return NULL;
    pthread_mutex_lock(&s->lock);
    struct timespec ts;
    if (timeout_ms > 0) {
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += timeout_ms / 1000;
        ts.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000L;
        }
    }
    while (!s->accept_head && !s->dead && !s->closed) {
        if (timeout_ms > 0) {
            if (pthread_cond_timedwait(&s->accept_cond, &s->lock, &ts) == ETIMEDOUT)
                break;
        } else {
            pthread_cond_wait(&s->accept_cond, &s->lock);
        }
    }
    nk_anytls_stream *st = s->accept_head;
    if (st) {
        s->accept_head = st->accept_next;
        if (!s->accept_head)
            s->accept_tail = NULL;
        st->accept_next = NULL;
    }
    pthread_mutex_unlock(&s->lock);
    return st;
}

int nk_anytls_stream_send_synack(nk_anytls_stream *st, const char *err_msg)
{
    if (!st || !st->sess || !st->sess->is_server)
        return -1;
    if (nk_anytls_session_peer_version(st->sess) < 2)
        return 0;
    size_t len = (err_msg && *err_msg) ? strlen(err_msg) : 0;
    if (len > 190)
        len = 190;
    return session_send_frame(st->sess, NK_ANYTLS_CMD_SYNACK, st->id,
                              (const uint8_t *)err_msg, len);
}

int nk_anytls_stream_wait_synack(nk_anytls_stream *st, char *err, size_t errlen)
{
    if (!st || !st->sess)
        return -1;
    nk_anytls_session *s = st->sess;
    pthread_mutex_lock(&s->lock);
    /* Wait until either SYNACK arrives, data arrives (v1 server), or EOF/dead. */
    while (!st->synack_rcvd && st->len == 0 && !st->peer_eof && !st->aborted && !s->dead)
        pthread_cond_wait(&st->cond, &s->lock);
    int rc = 0;
    if (st->synack_err[0]) {
        snprintf(err, errlen, "anytls: server error: %s", st->synack_err);
        rc = -1;
    } else if (st->aborted) {
        snprintf(err, errlen, "anytls: stream aborted");
        rc = -1;
    } else if (!st->synack_rcvd && st->len == 0 && (st->peer_eof || s->dead)) {
        snprintf(err, errlen, "anytls: stream closed before SYNACK");
        rc = -1;
    }
    pthread_mutex_unlock(&s->lock);
    return rc;
}

ssize_t nk_anytls_stream_read(nk_anytls_stream *st, void *buf, size_t len)
{
    if (!st || !st->sess || len == 0)
        return -1;
    nk_anytls_session *s = st->sess;
    pthread_mutex_lock(&s->lock);
    while (st->len == 0 && !st->peer_eof && !st->aborted && !s->dead)
        pthread_cond_wait(&st->cond, &s->lock);
    if (st->len == 0) {
        int err = st->aborted || st->synack_err[0] != '\0';
        pthread_mutex_unlock(&s->lock);
        return err ? -1 : 0;
    }
    size_t take = st->len < len ? st->len : len;
    size_t first = st->cap - st->head;
    if (first > take)
        first = take;
    memcpy(buf, st->buf + st->head, first);
    if (take > first)
        memcpy((uint8_t *)buf + first, st->buf, take - first);
    st->head = (st->head + take) % st->cap;
    st->len -= take;
    pthread_mutex_unlock(&s->lock);
    return (ssize_t)take;
}

int nk_anytls_stream_write(nk_anytls_stream *st, const void *data, size_t len,
                           char *err, size_t errlen)
{
    if (!st || !st->sess) {
        snprintf(err, errlen, "anytls: invalid stream");
        return -1;
    }
    nk_anytls_session *s = st->sess;
    const uint8_t *p = (const uint8_t *)data;
    while (len > 0) {
        size_t chunk = len > ANYTLS_MAX_FRAME ? ANYTLS_MAX_FRAME : len;
        if (session_send_frame(s, NK_ANYTLS_CMD_PSH, st->id, p, chunk) != 0) {
            snprintf(err, errlen, "anytls: write failed");
            return -1;
        }
        p += chunk;
        len -= chunk;
    }
    return 0;
}

void nk_anytls_stream_abort(nk_anytls_stream *st)
{
    if (!st || !st->sess)
        return;
    nk_anytls_session *s = st->sess;
    pthread_mutex_lock(&s->lock);
    st->aborted = 1;
    pthread_cond_broadcast(&st->cond);
    pthread_mutex_unlock(&s->lock);
}

void nk_anytls_stream_close(nk_anytls_stream *st)
{
    if (!st || !st->sess)
        return;
    nk_anytls_session *s = st->sess;
    int send_fin = 0;
    uint32_t sid = st->id;
    pthread_mutex_lock(&s->lock);
    if (!st->local_closed) {
        st->local_closed = 1;
        send_fin = !s->dead && !s->closed;
    }
    st->aborted = 1;
    pthread_cond_broadcast(&st->cond);
    session_remove_stream_locked(s, st);
    stream_unref_locked(st);
    pthread_mutex_unlock(&s->lock);
    if (send_fin)
        (void)session_send_frame(s, NK_ANYTLS_CMD_FIN, sid, NULL, 0);
    session_unref(s);
}

uint32_t nk_anytls_stream_id(const nk_anytls_stream *st)
{
    return st ? st->id : 0;
}

/* ------------------------------------------------------------------ */
/* Client Session Pool (nk_anytls_pool)                                */
/* ------------------------------------------------------------------ */

typedef struct {
    nk_hconn hc;
} anytls_hconn_io;

static ssize_t hconn_io_read(void *ctx, void *buf, size_t len)
{
    anytls_hconn_io *h = (anytls_hconn_io *)ctx;
    return h->hc.tls ? nk_tls_read(h->hc.tls, buf, len) : recv(h->hc.fd, buf, len, 0);
}

static int hconn_io_write_all(void *ctx, const void *buf, size_t len)
{
    anytls_hconn_io *h = (anytls_hconn_io *)ctx;
    char err[128];
    return nk_hconn_write(&h->hc, buf, len, err, sizeof(err));
}

static void hconn_io_shutdown(void *ctx)
{
    anytls_hconn_io *h = (anytls_hconn_io *)ctx;
    if (h->hc.fd >= 0)
        shutdown(h->hc.fd, SHUT_RDWR);
}

static void hconn_io_close(void *ctx)
{
    anytls_hconn_io *h = (anytls_hconn_io *)ctx;
    nk_hconn_close(&h->hc);
    free(h);
}

struct nk_anytls_pool {
    const nk_outbound *ob;
    nk_tls_cfg tls;
    uint8_t pw_hash[32];
    int max_sessions;
    uint64_t idle_timeout_ms;
    int min_idle;

    pthread_mutex_t lock;
    int stopped;
    nk_anytls_padding padding;
    nk_anytls_session *sessions[ANYTLS_POOL_CAP];
    size_t nsessions;
};

static void pool_on_padding_update(void *user, const char *scheme, size_t len)
{
    nk_anytls_pool *p = (nk_anytls_pool *)user;
    nk_anytls_padding np;
    if (nk_anytls_padding_parse(&np, scheme, len) != 0)
        return;
    pthread_mutex_lock(&p->lock);
    p->padding = np;
    pthread_mutex_unlock(&p->lock);
}

nk_anytls_pool *nk_anytls_pool_new(const nk_outbound *ob, const nk_tls_cfg *tls, int max_conns)
{
    if (!ob || !ob->auth || !*ob->auth || !tls)
        return NULL;
    nk_anytls_pool *p = (nk_anytls_pool *)calloc(1, sizeof(*p));
    if (!p)
        return NULL;
    p->ob = ob;
    p->tls = *tls;
    p->tls.anytls = NULL;
    if (nk_sha256(ob->auth, strlen(ob->auth), p->pw_hash) != 0) {
        free(p);
        return NULL;
    }
    p->max_sessions = max_conns > 0 && max_conns < ANYTLS_POOL_CAP ? max_conns : 4;
    p->idle_timeout_ms = (ob->anytls_idle_timeout_s > 0 ? (uint64_t)ob->anytls_idle_timeout_s : 30ULL) * 1000ULL;
    p->min_idle = ob->anytls_min_idle > 0 ? ob->anytls_min_idle : 0;
    nk_anytls_padding_default(&p->padding);
    pthread_mutex_init(&p->lock, NULL);
    return p;
}

static nk_anytls_session *pool_dial_session(nk_anytls_pool *p, char *err, size_t errlen)
{
    anytls_hconn_io *hio = (anytls_hconn_io *)calloc(1, sizeof(*hio));
    if (!hio) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    const nk_tls_cfg *tcfg = p->ob->security == NK_SEC_NONE ? NULL : &p->tls;
    if (nk_hconn_open_raw(&hio->hc, p->ob->addr, p->ob->port, tcfg, err, errlen) != 0) {
        free(hio);
        return NULL;
    }
    nk_anytls_padding pad;
    pthread_mutex_lock(&p->lock);
    pad = p->padding;
    pthread_mutex_unlock(&p->lock);

    nk_anytls_io io = {
        .ctx = hio,
        .read = hconn_io_read,
        .write_all = hconn_io_write_all,
        .shutdown = hconn_io_shutdown,
        .close = hconn_io_close
    };
    nk_anytls_sess_cfg scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.is_server = 0;
    memcpy(scfg.pw_hash, p->pw_hash, 32);
    scfg.padding = &pad;
    scfg.client_meta = p->ob->anytls_client_meta;
    scfg.on_padding_update = pool_on_padding_update;
    scfg.cb_user = p;

    nk_anytls_session *s = nk_anytls_session_new(io, &scfg);
    if (!s) {
        hconn_io_close(hio);
        snprintf(err, errlen, "anytls: failed to start session");
        return NULL;
    }
    return s;
}

nk_anytls_stream *nk_anytls_pool_open(nk_anytls_pool *p, const char *host, int port, int is_udp,
                                      char *err, size_t errlen)
{
    if (!p || !host || !*host) {
        snprintf(err, errlen, "anytls: invalid destination");
        return NULL;
    }

    /* Prepare destination header bytes before opening stream. */
    uint8_t dest[600];
    size_t dlen = 0;
    if (!is_udp) {
        dlen = nk_anytls_encode_socksaddr(dest, sizeof(dest), host, port);
    } else {
        size_t mlen = nk_anytls_encode_socksaddr(dest, sizeof(dest), NK_UOT_MAGIC_V2, 0);
        size_t ulen = mlen ? nk_uot_encode_req(dest + mlen, sizeof(dest) - mlen, 1, host, port) : 0;
        dlen = ulen ? mlen + ulen : 0;
    }
    if (!dlen) {
        snprintf(err, errlen, "anytls: failed to encode destination");
        return NULL;
    }

    for (int attempt = 0; attempt < 2; attempt++) {
        nk_anytls_session *pick = NULL;
        nk_anytls_session *evict[ANYTLS_POOL_CAP];
        size_t nevict = 0;
        uint64_t now = mono_ms();

        pthread_mutex_lock(&p->lock);
        if (p->stopped) {
            pthread_mutex_unlock(&p->lock);
            snprintf(err, errlen, "anytls: pool stopped");
            return NULL;
        }
        /* Reap dead & expired idle sessions (respecting min_idle). */
        int idle_kept = 0;
        size_t out_n = 0;
        for (size_t i = 0; i < p->nsessions; i++) {
            nk_anytls_session *s = p->sessions[i];
            int dead = nk_anytls_session_dead(s);
            uint32_t act = nk_anytls_session_active(s);
            if (dead) {
                evict[nevict++] = s;
                continue;
            }
            if (act == 0 && now - s->last_active_ms > p->idle_timeout_ms) {
                if (idle_kept < p->min_idle) {
                    idle_kept++;
                } else {
                    evict[nevict++] = s;
                    continue;
                }
            }
            p->sessions[out_n++] = s;
        }
        p->nsessions = out_n;

        /* Pick least-loaded healthy session if under stream threshold. */
        uint32_t best_load = 32;
        for (size_t i = 0; i < p->nsessions; i++) {
            uint32_t load = nk_anytls_session_active(p->sessions[i]);
            if (load < best_load) {
                best_load = load;
                pick = p->sessions[i];
            }
        }
        if (pick) {
            pthread_mutex_lock(&pick->lock);
            pick->refs++;
            pthread_mutex_unlock(&pick->lock);
        }
        pthread_mutex_unlock(&p->lock);

        for (size_t i = 0; i < nevict; i++)
            nk_anytls_session_close(evict[i]);

        int fresh = 0;
        if (!pick) {
            pick = pool_dial_session(p, err, errlen);
            if (!pick)
                return NULL;
            fresh = 1;
            pthread_mutex_lock(&p->lock);
            if (!p->stopped && (int)p->nsessions < p->max_sessions) {
                pthread_mutex_lock(&pick->lock);
                pick->refs++; /* pool ref */
                pthread_mutex_unlock(&pick->lock);
                p->sessions[p->nsessions++] = pick;
            } else {
                pthread_mutex_lock(&pick->lock);
                if (pick->reader_started) {
                    pick->reader_started = 0;
                    pthread_detach(pick->reader);
                }
                pthread_mutex_unlock(&pick->lock);
            }
            pthread_mutex_unlock(&p->lock);
        }

        nk_anytls_stream *st = nk_anytls_session_open(pick, err, errlen);
        session_unref(pick);
        if (!st) {
            if (!fresh && attempt == 0)
                continue;
            return NULL;
        }
        if (nk_anytls_stream_write(st, dest, dlen, err, errlen) != 0) {
            nk_anytls_stream_close(st);
            if (!fresh && attempt == 0)
                continue;
            return NULL;
        }
        return st;
    }
    return NULL;
}

int nk_anytls_stream_begin_down(nk_anytls_stream *st, char *err, size_t errlen)
{
    return nk_anytls_stream_wait_synack(st, err, errlen);
}

void nk_anytls_pool_stop(nk_anytls_pool *p)
{
    if (!p)
        return;
    nk_anytls_session *to_close[ANYTLS_POOL_CAP];
    size_t n = 0;
    pthread_mutex_lock(&p->lock);
    p->stopped = 1;
    for (size_t i = 0; i < p->nsessions; i++)
        to_close[n++] = p->sessions[i];
    p->nsessions = 0;
    pthread_mutex_unlock(&p->lock);
    for (size_t i = 0; i < n; i++)
        nk_anytls_session_wait_close(to_close[i]);
}

void nk_anytls_pool_free(nk_anytls_pool *p)
{
    if (!p)
        return;
    nk_anytls_pool_stop(p);
    pthread_mutex_destroy(&p->lock);
    free(p);
}
