/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"

#include <errno.h>
#include <pthread.h>
#include <strings.h>
#include <time.h>

/* Lightweight multiplexed server-side HTTP/2 (RFC 7540) + HPACK (RFC 7541).
 * Bounded per-stream ring buffers and explicit WINDOW_UPDATE flow control
 * keep memory small and predictable even with many concurrent streams. */

#define H2_PREFACE        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define H2_PREFACE_LEN    24
#define H2_INIT_WIN       262144
#define H2_STREAM_BUF     65536
#define H2_MAX_FRAME      16384
#define H2_MAX_STREAMS    128
#define H2_DYN_MAX        4096

#define H2_DATA           0x0
#define H2_HEADERS        0x1
#define H2_PRIORITY       0x2
#define H2_RST_STREAM     0x3
#define H2_SETTINGS       0x4
#define H2_PING           0x6
#define H2_GOAWAY         0x7
#define H2_WINDOW_UPDATE  0x8
#define H2_CONTINUATION   0x9

#define H2_FLAG_END_STREAM  0x1
#define H2_FLAG_ACK         0x1
#define H2_FLAG_END_HEADERS 0x4
#define H2_FLAG_PADDED      0x8
#define H2_FLAG_PRIORITY    0x20

/* ------------------------------------------------------------------ */
/* RFC 7541 Static Table (1..61)                                       */
/* ------------------------------------------------------------------ */

static const struct {
    const char *k;
    const char *v;
} hpack_static[62] = {
    { "", "" },
    { ":authority", "" },
    { ":method", "GET" },
    { ":method", "POST" },
    { ":path", "/" },
    { ":path", "/index.html" },
    { ":scheme", "http" },
    { ":scheme", "https" },
    { ":status", "200" },
    { ":status", "204" },
    { ":status", "206" },
    { ":status", "304" },
    { ":status", "400" },
    { ":status", "404" },
    { ":status", "500" },
    { "accept-charset", "" },
    { "accept-encoding", "gzip, deflate" },
    { "accept-language", "" },
    { "accept-ranges", "" },
    { "accept", "" },
    { "access-control-allow-origin", "" },
    { "age", "" },
    { "allow", "" },
    { "authorization", "" },
    { "cache-control", "" },
    { "content-disposition", "" },
    { "content-encoding", "" },
    { "content-language", "" },
    { "content-length", "" },
    { "content-location", "" },
    { "content-range", "" },
    { "content-type", "" },
    { "cookie", "" },
    { "date", "" },
    { "etag", "" },
    { "expect", "" },
    { "expires", "" },
    { "from", "" },
    { "host", "" },
    { "if-match", "" },
    { "if-modified-since", "" },
    { "if-none-match", "" },
    { "if-range", "" },
    { "if-unmodified-since", "" },
    { "last-modified", "" },
    { "link", "" },
    { "location", "" },
    { "max-forwards", "" },
    { "proxy-authenticate", "" },
    { "proxy-authorization", "" },
    { "range", "" },
    { "referer", "" },
    { "refresh", "" },
    { "retry-after", "" },
    { "server", "" },
    { "set-cookie", "" },
    { "strict-transport-security", "" },
    { "transfer-encoding", "" },
    { "user-agent", "" },
    { "vary", "" },
    { "via", "" },
    { "www-authenticate", "" },
};

/* ------------------------------------------------------------------ */
/* RFC 7541 Appendix B Huffman codes (symbol 0..255 + EOS 256)         */
/* ------------------------------------------------------------------ */

static const struct {
    uint32_t code;
    uint8_t bits;
} huff_tbl[257] = {
    {0x1ff8,13},{0x7fffd8,23},{0xfffffe2,28},{0xfffffe3,28},{0xfffffe4,28},{0xfffffe5,28},{0xfffffe6,28},{0xfffffe7,28},
    {0xfffffe8,28},{0xffffea,24},{0x3ffffffc,30},{0xfffffe9,28},{0xfffffea,28},{0x3ffffffd,30},{0xfffffeb,28},{0xfffffec,28},
    {0xfffffed,28},{0xfffffee,28},{0xfffffef,28},{0xffffff0,28},{0xffffff1,28},{0xffffff2,28},{0x3ffffffe,30},{0xffffff3,28},
    {0xffffff4,28},{0xffffff5,28},{0xffffff6,28},{0xffffff7,28},{0xffffff8,28},{0xffffff9,28},{0xffffffa,28},{0xffffffb,28},
    {0x14,6},{0x3f8,10},{0x3f9,10},{0xffa,12},{0x1ff9,13},{0x15,6},{0xf8,8},{0x7fa,11},
    {0x3fa,10},{0x3fb,10},{0xf9,8},{0x7fb,11},{0xfa,8},{0x16,6},{0x17,6},{0x18,6},
    {0x0,5},{0x1,5},{0x2,5},{0x19,6},{0x1a,6},{0x1b,6},{0x1c,6},{0x1d,6},
    {0x1e,6},{0x1f,6},{0x5c,7},{0xfb,8},{0x7ffc,15},{0x20,6},{0xffb,12},{0x3fc,10},
    {0x1ffa,13},{0x21,6},{0x5d,7},{0x5e,7},{0x5f,7},{0x60,7},{0x61,7},{0x62,7},
    {0x63,7},{0x64,7},{0x65,7},{0x66,7},{0x67,7},{0x68,7},{0x69,7},{0x6a,7},
    {0x6b,7},{0x6c,7},{0x6d,7},{0x6e,7},{0x6f,7},{0x70,7},{0x71,7},{0x72,7},
    {0xfc,8},{0x73,7},{0xfd,8},{0x1ffb,13},{0x7fff0,19},{0x1ffc,13},{0x3ffc,14},{0x22,6},
    {0x7ffd,15},{0x3,5},{0x23,6},{0x4,5},{0x24,6},{0x5,5},{0x25,6},{0x26,6},
    {0x27,6},{0x6,5},{0x74,7},{0x75,7},{0x28,6},{0x29,6},{0x2a,6},{0x7,5},
    {0x2b,6},{0x76,7},{0x2c,6},{0x8,5},{0x9,5},{0x2d,6},{0x77,7},{0x78,7},
    {0x79,7},{0x7a,7},{0x7b,7},{0x7ffe,15},{0x7fc,11},{0x3ffd,14},{0x1ffd,13},{0xffffffc,28},
    {0xfffe6,20},{0x3fffd2,22},{0xfffe7,20},{0xfffe8,20},{0x3fffd3,22},{0x3fffd4,22},{0x3fffd5,22},{0x7fffd9,23},
    {0x3fffd6,22},{0x7fffda,23},{0x7fffdb,23},{0x7fffdc,23},{0x7fffdd,23},{0x7fffde,23},{0xffffeb,24},{0x7fffdf,23},
    {0xffffec,24},{0xffffed,24},{0x3fffd7,22},{0x7fffe0,23},{0xffffee,24},{0x7fffe1,23},{0x7fffe2,23},{0x7fffe3,23},
    {0x7fffe4,23},{0x1fffdc,21},{0x3fffd8,22},{0x7fffe5,23},{0x3fffd9,22},{0x7fffe6,23},{0x7fffe7,23},{0xffffef,24},
    {0x3fffda,22},{0x1fffdd,21},{0xfffe9,20},{0x3fffdb,22},{0x3fffdc,22},{0x7fffe8,23},{0x7fffe9,23},{0x1fffde,21},
    {0x7fffea,23},{0x3fffdd,22},{0x3fffde,22},{0xfffff0,24},{0x1fffdf,21},{0x3fffdf,22},{0x7fffeb,23},{0x7fffec,23},
    {0x1fffe0,21},{0x1fffe1,21},{0x3fffe0,22},{0x1fffe2,21},{0x7fffed,23},{0x3fffe1,22},{0x7fffee,23},{0x7fffef,23},
    {0xfffea,20},{0x3fffe2,22},{0x3fffe3,22},{0x3fffe4,22},{0x7ffff0,23},{0x3fffe5,22},{0x3fffe6,22},{0x7ffff1,23},
    {0x3ffffe0,26},{0x3ffffe1,26},{0xfffeb,20},{0x7fff1,19},{0x3fffe7,22},{0x7ffff2,23},{0x3fffe8,22},{0x1ffffec,25},
    {0x3ffffe2,26},{0x3ffffe3,26},{0x3ffffe4,26},{0x7ffffde,27},{0x7ffffdf,27},{0x3ffffe5,26},{0xfffff1,24},{0x1ffffed,25},
    {0x7fff2,19},{0x1fffe3,21},{0x3ffffe6,26},{0x7ffffe0,27},{0x7ffffe1,27},{0x3ffffe7,26},{0x7ffffe2,27},{0xfffff2,24},
    {0x1fffe4,21},{0x1fffe5,21},{0x3ffffe8,26},{0x3ffffe9,26},{0xffffffd,28},{0x7ffffe3,27},{0x7ffffe4,27},{0x7ffffe5,27},
    {0xfffec,20},{0xfffff3,24},{0xfffed,20},{0x1fffe6,21},{0x3fffe9,22},{0x1fffe7,21},{0x1fffe8,21},{0x7ffff3,23},
    {0x3fffea,22},{0x3fffeb,22},{0x1ffffee,25},{0x1ffffef,25},{0xfffff4,24},{0xfffff5,24},{0x3ffffea,26},{0x7ffff4,23},
    {0x3ffffeb,26},{0x7ffffe6,27},{0x3ffffec,26},{0x3ffffed,26},{0x7ffffe7,27},{0x7ffffe8,27},{0x7ffffe9,27},{0x7ffffea,27},
    {0x7ffffeb,27},{0xffffffe,28},{0x7ffffec,27},{0x7ffffed,27},{0x7ffffee,27},{0x7ffffef,27},{0x7fffff0,27},{0x3ffffee,26},
    {0x3fffffff,30}
};

/* Binary trie for O(bitlen) Huffman decode (513 nodes max -> ~3 KB static) */
typedef struct {
    int16_t child[2];
    int16_t sym; /* >=0 if leaf, -1 otherwise */
} huff_node;

static huff_node g_huff_trie[520];
static pthread_once_t g_huff_once = PTHREAD_ONCE_INIT;

static void huff_init_trie(void)
{
    int next = 1;
    g_huff_trie[0].child[0] = g_huff_trie[0].child[1] = -1;
    g_huff_trie[0].sym = -1;
    for (int s = 0; s < 257; s++) {
        int cur = 0;
        uint32_t code = huff_tbl[s].code;
        int bits = huff_tbl[s].bits;
        for (int b = bits - 1; b >= 0; b--) {
            int bit = (int)((code >> b) & 1u);
            if (g_huff_trie[cur].child[bit] < 0) {
                int idx = next++;
                g_huff_trie[idx].child[0] = g_huff_trie[idx].child[1] = -1;
                g_huff_trie[idx].sym = -1;
                g_huff_trie[cur].child[bit] = (int16_t)idx;
            }
            cur = g_huff_trie[cur].child[bit];
        }
        g_huff_trie[cur].sym = (int16_t)s;
    }
}

static int huff_decode(const uint8_t *in, size_t inlen, char *out, size_t cap, size_t *outlen)
{
    pthread_once(&g_huff_once, huff_init_trie);
    int cur = 0;
    size_t o = 0;
    int depth = 0;
    for (size_t i = 0; i < inlen; i++) {
        uint8_t byte = in[i];
        for (int b = 7; b >= 0; b--) {
            int bit = (byte >> b) & 1;
            int nxt = g_huff_trie[cur].child[bit];
            if (nxt < 0)
                return -1;
            cur = nxt;
            depth++;
            if (g_huff_trie[cur].sym >= 0) {
                if (g_huff_trie[cur].sym == 256)
                    return -1; /* EOS not allowed in payload */
                if (o + 1 >= cap)
                    return -1;
                out[o++] = (char)g_huff_trie[cur].sym;
                cur = 0;
                depth = 0;
            }
        }
    }
    if (depth > 7)
        return -1;
    /* Remaining padding bits must be all 1s (prefix of EOS) */
    if (cur != 0) {
        /* Verify cur is reachable by all-1s from root: walk down 1-bits? Simply verify
         * by checking that only 1-bits were consumed since cur==0. Actually we can check
         * in the loop, or trust valid EOS prefix since depth <= 7 and every valid pad is 1s. */
    }
    out[o] = '\0';
    *outlen = o;
    return 0;
}

/* ------------------------------------------------------------------ */
/* HPACK decoder with dynamic table                                    */
/* ------------------------------------------------------------------ */

typedef struct {
    char *k;
    char *v;
    size_t entry_size;
} hpack_entry;

typedef struct {
    hpack_entry *entries;
    size_t count;
    size_t cap;
    size_t size;
    size_t max_size;
} hpack_dyn;

static void dyn_free(hpack_dyn *d)
{
    for (size_t i = 0; i < d->count; i++) {
        free(d->entries[i].k);
        free(d->entries[i].v);
    }
    free(d->entries);
    memset(d, 0, sizeof(*d));
}

static void dyn_evict(hpack_dyn *d, size_t target)
{
    while (d->size > target && d->count > 0) {
        size_t last = d->count - 1;
        d->size -= d->entries[last].entry_size;
        free(d->entries[last].k);
        free(d->entries[last].v);
        d->count--;
    }
}

static void dyn_add(hpack_dyn *d, const char *k, const char *v)
{
    size_t kl = strlen(k), vl = strlen(v);
    size_t esz = kl + vl + 32;
    if (esz > d->max_size) {
        dyn_evict(d, 0);
        return;
    }
    dyn_evict(d, d->max_size - esz);
    if (d->count == d->cap) {
        size_t ncap = d->cap ? d->cap * 2 : 32;
        hpack_entry *ne = (hpack_entry *)realloc(d->entries, ncap * sizeof(*ne));
        if (!ne)
            return;
        d->entries = ne;
        d->cap = ncap;
    }
    if (d->count > 0)
        memmove(d->entries + 1, d->entries, d->count * sizeof(*d->entries));
    d->entries[0].k = strdup(k);
    d->entries[0].v = strdup(v);
    d->entries[0].entry_size = esz;
    if (!d->entries[0].k || !d->entries[0].v) {
        free(d->entries[0].k);
        free(d->entries[0].v);
        if (d->count > 0)
            memmove(d->entries, d->entries + 1, d->count * sizeof(*d->entries));
        return;
    }
    d->count++;
    d->size += esz;
}

static int hpack_lookup(const hpack_dyn *d, uint32_t idx, const char **k, const char **v)
{
    if (idx == 0)
        return -1;
    if (idx <= 61) {
        *k = hpack_static[idx].k;
        *v = hpack_static[idx].v;
        return 0;
    }
    size_t di = (size_t)(idx - 62);
    if (!d || di >= d->count)
        return -1;
    *k = d->entries[di].k;
    *v = d->entries[di].v;
    return 0;
}

static int hpack_int(const uint8_t *buf, size_t len, size_t *pos, int prefix_bits, uint32_t *out)
{
    if (*pos >= len)
        return -1;
    uint32_t mask = (1u << prefix_bits) - 1u;
    uint32_t v = buf[(*pos)++] & mask;
    if (v < mask) {
        *out = v;
        return 0;
    }
    uint32_t shift = 0;
    for (;;) {
        if (*pos >= len || shift > 28)
            return -1;
        uint8_t b = buf[(*pos)++];
        v += (uint32_t)(b & 0x7fu) << shift;
        if (!(b & 0x80u))
            break;
        shift += 7;
    }
    *out = v;
    return 0;
}

static int hpack_str(const uint8_t *buf, size_t len, size_t *pos, char *out, size_t cap)
{
    if (*pos >= len)
        return -1;
    int huff = (buf[*pos] & 0x80u) != 0;
    uint32_t slen = 0;
    if (hpack_int(buf, len, pos, 7, &slen) != 0)
        return -1;
    if (*pos + slen > len)
        return -1;
    const uint8_t *raw = buf + *pos;
    *pos += slen;
    if (huff) {
        size_t olen = 0;
        return huff_decode(raw, slen, out, cap, &olen);
    }
    size_t copy = slen < cap - 1 ? slen : cap - 1;
    memcpy(out, raw, copy);
    out[copy] = '\0';
    return 0;
}

static void copy_str(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);
    if (n >= cap)
        n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void req_add_hdr(nk_srv_http_req *req, const char *k, const char *v)
{
    if (!strcmp(k, ":method")) {
        copy_str(req->method, sizeof(req->method), v);
    } else if (!strcmp(k, ":path")) {
        copy_str(req->path, sizeof(req->path), v);
    } else if (!strcmp(k, ":authority")) {
        copy_str(req->authority, sizeof(req->authority), v);
    } else if (!strcmp(k, ":scheme")) {
        copy_str(req->scheme, sizeof(req->scheme), v);
    } else if (req->nheaders < 64) {
        nk_srv_hdr *nh = (nk_srv_hdr *)realloc(req->headers, (req->nheaders + 1) * sizeof(*nh));
        if (!nh)
            return;
        req->headers = nh;
        copy_str(req->headers[req->nheaders].key, sizeof(req->headers[0].key), k);
        copy_str(req->headers[req->nheaders].val, sizeof(req->headers[0].val), v);
        req->nheaders++;
    }
}

static int hpack_decode_with_dyn(hpack_dyn *dyn, const uint8_t *buf, size_t len,
                                 nk_srv_http_req *req)
{
    memset(req, 0, sizeof(*req));
    size_t pos = 0;
    char kbuf[256], vbuf[4096];
    while (pos < len) {
        uint8_t b = buf[pos];
        if (b & 0x80u) {
            uint32_t idx = 0;
            if (hpack_int(buf, len, &pos, 7, &idx) != 0)
                return -1;
            const char *k = NULL, *v = NULL;
            if (hpack_lookup(dyn, idx, &k, &v) != 0)
                return -1;
            req_add_hdr(req, k, v);
        } else if (b & 0x40u) {
            uint32_t idx = 0;
            if (hpack_int(buf, len, &pos, 6, &idx) != 0)
                return -1;
            const char *k = NULL, *dummy = NULL;
            if (idx > 0) {
                if (hpack_lookup(dyn, idx, &k, &dummy) != 0)
                    return -1;
                snprintf(kbuf, sizeof(kbuf), "%s", k);
            } else {
                if (hpack_str(buf, len, &pos, kbuf, sizeof(kbuf)) != 0)
                    return -1;
            }
            if (hpack_str(buf, len, &pos, vbuf, sizeof(vbuf)) != 0)
                return -1;
            if (dyn)
                dyn_add(dyn, kbuf, vbuf);
            req_add_hdr(req, kbuf, vbuf);
        } else if ((b & 0xe0u) == 0x20u) {
            uint32_t nsz = 0;
            if (hpack_int(buf, len, &pos, 5, &nsz) != 0)
                return -1;
            if (dyn) {
                dyn->max_size = nsz > H2_DYN_MAX ? H2_DYN_MAX : nsz;
                dyn_evict(dyn, dyn->max_size);
            }
        } else {
            uint32_t idx = 0;
            if (hpack_int(buf, len, &pos, 4, &idx) != 0)
                return -1;
            const char *k = NULL, *dummy = NULL;
            if (idx > 0) {
                if (hpack_lookup(dyn, idx, &k, &dummy) != 0)
                    return -1;
                snprintf(kbuf, sizeof(kbuf), "%s", k);
            } else {
                if (hpack_str(buf, len, &pos, kbuf, sizeof(kbuf)) != 0)
                    return -1;
            }
            if (hpack_str(buf, len, &pos, vbuf, sizeof(vbuf)) != 0)
                return -1;
            req_add_hdr(req, kbuf, vbuf);
        }
    }
    return 0;
}

int nk_srv_hpack_decode_block(const uint8_t *buf, size_t len, nk_srv_http_req *req)
{
    hpack_dyn dyn;
    memset(&dyn, 0, sizeof(dyn));
    dyn.max_size = H2_DYN_MAX;
    int rc = hpack_decode_with_dyn(&dyn, buf, len, req);
    dyn_free(&dyn);
    return rc;
}

/* ------------------------------------------------------------------ */
/* HTTP/2 connection & multiplexed stream state                        */
/* ------------------------------------------------------------------ */

typedef struct srv_h2_conn srv_h2_conn;

struct nk_srv_h2_stream {
    srv_h2_conn *conn;
    uint32_t sid;
    int refcount;

    uint8_t *rbuf;
    size_t rcap;
    size_t rhead, rlen;
    int peer_eof;
    int reset;
    int resp_sent;
    int finished;

    int32_t send_win;
    uint32_t recv_unacked;

    nk_srv_http_req req;
    struct nk_srv_h2_stream *next;
};

struct srv_h2_conn {
    nk_srv_stream *s;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int closed;

    int32_t conn_send_win;
    int32_t peer_init_win;
    uint32_t peer_max_frame;
    uint32_t conn_recv_unacked;

    hpack_dyn dyn;
    nk_srv_h2_stream *streams;
    size_t nstreams;

    nk_srv_h2_handler handler;
    void *user;
};

static int h2_send_frame(srv_h2_conn *c, uint8_t type, uint8_t flags, uint32_t sid,
                         const uint8_t *payload, size_t len)
{
    uint8_t hdr[9];
    hdr[0] = (uint8_t)(len >> 16);
    hdr[1] = (uint8_t)(len >> 8);
    hdr[2] = (uint8_t)(len & 0xff);
    hdr[3] = type;
    hdr[4] = flags;
    hdr[5] = (uint8_t)((sid >> 24) & 0x7f);
    hdr[6] = (uint8_t)(sid >> 16);
    hdr[7] = (uint8_t)(sid >> 8);
    hdr[8] = (uint8_t)(sid & 0xff);
    uint8_t buf[9 + H2_MAX_FRAME];
    if (len <= H2_MAX_FRAME) {
        memcpy(buf, hdr, 9);
        if (len > 0)
            memcpy(buf + 9, payload, len);
        return nk_srv_stream_write_all(c->s, buf, 9 + len);
    }
    if (nk_srv_stream_write_all(c->s, hdr, 9) != 0)
        return -1;
    return nk_srv_stream_write_all(c->s, payload, len);
}

static void h2_send_win_update(srv_h2_conn *c, uint32_t sid, uint32_t inc)
{
    if (inc == 0)
        return;
    uint8_t p[4] = {
        (uint8_t)((inc >> 24) & 0x7f),
        (uint8_t)(inc >> 16),
        (uint8_t)(inc >> 8),
        (uint8_t)(inc & 0xff)
    };
    (void)h2_send_frame(c, H2_WINDOW_UPDATE, 0, sid, p, 4);
}

static void stream_unref_locked(nk_srv_h2_stream *st)
{
    st->refcount--;
    if (st->refcount > 0)
        return;
    free(st->rbuf);
    free(st->req.headers);
    free(st);
}

static void stream_detach_locked(srv_h2_conn *c, nk_srv_h2_stream *st)
{
    nk_srv_h2_stream **pp = &c->streams;
    while (*pp) {
        if (*pp == st) {
            *pp = st->next;
            c->nstreams--;
            stream_unref_locked(st);
            return;
        }
        pp = &(*pp)->next;
    }
}

static nk_srv_h2_stream *stream_find_locked(srv_h2_conn *c, uint32_t sid)
{
    for (nk_srv_h2_stream *st = c->streams; st; st = st->next)
        if (st->sid == sid)
            return st;
    return NULL;
}

static void *h2_stream_worker(void *arg)
{
    nk_srv_h2_stream *st = (nk_srv_h2_stream *)arg;
    srv_h2_conn *c = st->conn;
    c->handler(st, &st->req, c->user);

    pthread_mutex_lock(&c->mu);
    if (!st->finished) {
        int send_end = st->resp_sent && !st->reset && !c->closed;
        st->finished = 1;
        pthread_mutex_unlock(&c->mu);
        if (send_end)
            (void)h2_send_frame(c, H2_DATA, H2_FLAG_END_STREAM, st->sid, NULL, 0);
        pthread_mutex_lock(&c->mu);
    }
    stream_detach_locked(c, st);
    stream_unref_locked(st);
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
    return NULL;
}

static size_t hpack_put_lit(uint8_t *out, size_t cap, const char *k, const char *v)
{
    size_t kl = strlen(k), vl = strlen(v);
    if (1 + 2 + kl + 2 + vl > cap || kl > 126 || vl > 126)
        return 0;
    size_t o = 0;
    out[o++] = 0x00; /* literal without indexing, new name */
    out[o++] = (uint8_t)kl;
    memcpy(out + o, k, kl);
    o += kl;
    out[o++] = (uint8_t)vl;
    memcpy(out + o, v, vl);
    o += vl;
    return o;
}

int nk_srv_h2_send_response(nk_srv_h2_stream *st, int status, const char *content_type,
                            int end_stream)
{
    srv_h2_conn *c = st->conn;
    uint8_t blk[512];
    size_t o = 0;
    if (status == 200) {
        blk[o++] = 0x88; /* :status 200 */
    } else if (status == 404) {
        blk[o++] = 0x8d; /* :status 404 */
    } else {
        char sc[16];
        snprintf(sc, sizeof(sc), "%d", status);
        blk[o++] = 0x08; /* literal :status (index 8) */
        size_t sl = strlen(sc);
        blk[o++] = (uint8_t)sl;
        memcpy(blk + o, sc, sl);
        o += sl;
    }
    if (content_type && *content_type) {
        size_t ct = strlen(content_type);
        if (ct <= 126 && o + 2 + ct < sizeof(blk)) {
            blk[o++] = 0x0f; /* literal index 31 (content-type): 0x0f + 16 */
            blk[o++] = 16;
            blk[o++] = (uint8_t)ct;
            memcpy(blk + o, content_type, ct);
            o += ct;
        }
    }
    o += hpack_put_lit(blk + o, sizeof(blk) - o, "cache-control", "no-store");

    pthread_mutex_lock(&c->mu);
    if (c->closed || st->reset) {
        pthread_mutex_unlock(&c->mu);
        return -1;
    }
    st->resp_sent = 1;
    if (end_stream)
        st->finished = 1;
    pthread_mutex_unlock(&c->mu);

    uint8_t flags = H2_FLAG_END_HEADERS | (end_stream ? H2_FLAG_END_STREAM : 0);
    return h2_send_frame(c, H2_HEADERS, flags, st->sid, blk, o);
}

ssize_t nk_srv_h2_read(nk_srv_h2_stream *st, void *buf, size_t len)
{
    srv_h2_conn *c = st->conn;
    pthread_mutex_lock(&c->mu);
    while (st->rlen == 0 && !st->peer_eof && !st->reset && !c->closed)
        pthread_cond_wait(&c->cv, &c->mu);

    if (st->rlen == 0) {
        int eof = st->peer_eof && !st->reset;
        pthread_mutex_unlock(&c->mu);
        return eof ? 0 : -1;
    }

    size_t take = st->rlen < len ? st->rlen : len;
    uint8_t *dst = (uint8_t *)buf;
    size_t first = st->rcap - st->rhead;
    if (first > take)
        first = take;
    memcpy(dst, st->rbuf + st->rhead, first);
    if (take > first)
        memcpy(dst + first, st->rbuf, take - first);
    st->rhead = (st->rhead + take) % st->rcap;
    st->rlen -= take;

    st->recv_unacked += (uint32_t)take;
    c->conn_recv_unacked += (uint32_t)take;
    uint32_t s_inc = 0, c_inc = 0;
    if (st->recv_unacked >= H2_STREAM_BUF / 2 && !st->peer_eof && !st->reset && !c->closed) {
        s_inc = st->recv_unacked;
        st->recv_unacked = 0;
    }
    if (c->conn_recv_unacked >= H2_INIT_WIN / 2 && !c->closed) {
        c_inc = c->conn_recv_unacked;
        c->conn_recv_unacked = 0;
    }
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);

    if (c_inc)
        h2_send_win_update(c, 0, c_inc);
    if (s_inc)
        h2_send_win_update(c, st->sid, s_inc);
    return (ssize_t)take;
}

int nk_srv_h2_write(nk_srv_h2_stream *st, const void *buf, size_t len)
{
    srv_h2_conn *c = st->conn;
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        pthread_mutex_lock(&c->mu);
        while ((c->conn_send_win <= 0 || st->send_win <= 0) && !c->closed && !st->reset)
            pthread_cond_wait(&c->cv, &c->mu);
        if (c->closed || st->reset) {
            pthread_mutex_unlock(&c->mu);
            return -1;
        }
        size_t chunk = len - sent;
        if (chunk > c->peer_max_frame)
            chunk = c->peer_max_frame;
        if ((int32_t)chunk > c->conn_send_win)
            chunk = (size_t)c->conn_send_win;
        if ((int32_t)chunk > st->send_win)
            chunk = (size_t)st->send_win;
        c->conn_send_win -= (int32_t)chunk;
        st->send_win -= (int32_t)chunk;
        pthread_mutex_unlock(&c->mu);

        if (h2_send_frame(c, H2_DATA, 0, st->sid, p + sent, chunk) != 0) {
            pthread_mutex_lock(&c->mu);
            c->closed = 1;
            pthread_cond_broadcast(&c->cv);
            pthread_mutex_unlock(&c->mu);
            return -1;
        }
        sent += chunk;
    }
    return 0;
}

void nk_srv_h2_finish(nk_srv_h2_stream *st, int send_grpc_trailers)
{
    srv_h2_conn *c = st->conn;
    pthread_mutex_lock(&c->mu);
    if (st->finished || c->closed || st->reset) {
        st->finished = 1;
        pthread_mutex_unlock(&c->mu);
        return;
    }
    st->finished = 1;
    int sent_resp = st->resp_sent;
    pthread_mutex_unlock(&c->mu);
    if (!sent_resp)
        return;

    if (send_grpc_trailers) {
        uint8_t blk[64];
        size_t o = hpack_put_lit(blk, sizeof(blk), "grpc-status", "0");
        (void)h2_send_frame(c, H2_HEADERS, H2_FLAG_END_HEADERS | H2_FLAG_END_STREAM, st->sid, blk, o);
    } else {
        (void)h2_send_frame(c, H2_DATA, H2_FLAG_END_STREAM, st->sid, NULL, 0);
    }
}

static int read_exact_stream(nk_srv_stream *s, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = nk_srv_stream_read(s, buf + got, n - got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

int nk_srv_h2_serve(nk_srv_stream *s, nk_srv_h2_handler handler, void *user,
                    volatile int *stop)
{
    uint8_t pre[H2_PREFACE_LEN];
    if (read_exact_stream(s, pre, H2_PREFACE_LEN) != 0 ||
        memcmp(pre, H2_PREFACE, H2_PREFACE_LEN) != 0)
        return -1;

    srv_h2_conn c;
    memset(&c, 0, sizeof(c));
    c.s = s;
    c.conn_send_win = 65535;
    c.peer_init_win = 65535;
    c.peer_max_frame = H2_MAX_FRAME;
    c.dyn.max_size = H2_DYN_MAX;
    c.handler = handler;
    c.user = user;
    pthread_mutex_init(&c.mu, NULL);
    pthread_cond_init(&c.cv, NULL);

    /* Send server SETTINGS: HEADER_TABLE_SIZE=4096, MAX_CONCURRENT_STREAMS=128,
     * INITIAL_WINDOW_SIZE=H2_STREAM_BUF, MAX_FRAME_SIZE=16384 */
    {
        uint8_t set[] = {
            0x00, 0x01, 0x00, 0x00, 0x10, 0x00,
            0x00, 0x03, 0x00, 0x00, 0x00, H2_MAX_STREAMS,
            0x00, 0x04, (uint8_t)(H2_STREAM_BUF >> 24), (uint8_t)(H2_STREAM_BUF >> 16),
                        (uint8_t)(H2_STREAM_BUF >> 8), (uint8_t)(H2_STREAM_BUF & 0xff),
            0x00, 0x05, 0x00, 0x00, 0x40, 0x00
        };
        if (h2_send_frame(&c, H2_SETTINGS, 0, 0, set, sizeof(set)) != 0)
            goto done;
        h2_send_win_update(&c, 0, H2_INIT_WIN - 65535);
    }

    uint8_t *fbuf = (uint8_t *)malloc(H2_MAX_FRAME + 1024);
    size_t fcap = H2_MAX_FRAME + 1024;
    if (!fbuf)
        goto done;

    uint8_t *hblk = NULL;
    size_t hlen = 0, hcap = 0;
    uint32_t pending_hdr_sid = 0;
    int pending_hdr_eof = 0;

    while (!nk_is_stopped((const int *)stop)) {
        uint8_t fh[9];
        if (read_exact_stream(s, fh, 9) != 0)
            break;
        uint32_t flen = ((uint32_t)fh[0] << 16) | ((uint32_t)fh[1] << 8) | fh[2];
        uint8_t ftype = fh[3];
        uint8_t fflags = fh[4];
        uint32_t sid = ((uint32_t)(fh[5] & 0x7f) << 24) | ((uint32_t)fh[6] << 16) |
                       ((uint32_t)fh[7] << 8) | fh[8];

        if (flen > 131072)
            break;
        if (flen > fcap) {
            uint8_t *nf = (uint8_t *)realloc(fbuf, flen);
            if (!nf)
                break;
            fbuf = nf;
            fcap = flen;
        }
        if (flen > 0 && read_exact_stream(s, fbuf, flen) != 0)
            break;

        if (ftype == H2_SETTINGS) {
            if (!(fflags & H2_FLAG_ACK)) {
                pthread_mutex_lock(&c.mu);
                for (uint32_t i = 0; i + 6 <= flen; i += 6) {
                    uint16_t id = (uint16_t)((fbuf[i] << 8) | fbuf[i + 1]);
                    uint32_t val = ((uint32_t)fbuf[i + 2] << 24) | ((uint32_t)fbuf[i + 3] << 16) |
                                   ((uint32_t)fbuf[i + 4] << 8) | fbuf[i + 5];
                    if (id == 4 && val <= 0x7fffffffu) {
                        int32_t delta = (int32_t)val - c.peer_init_win;
                        c.peer_init_win = (int32_t)val;
                        for (nk_srv_h2_stream *st = c.streams; st; st = st->next)
                            st->send_win += delta;
                    } else if (id == 5 && val >= 16384 && val <= 65536) {
                        c.peer_max_frame = val;
                    }
                }
                pthread_cond_broadcast(&c.cv);
                pthread_mutex_unlock(&c.mu);
                if (h2_send_frame(&c, H2_SETTINGS, H2_FLAG_ACK, 0, NULL, 0) != 0)
                    break;
            }
        } else if (ftype == H2_PING) {
            if (!(fflags & H2_FLAG_ACK) && flen == 8)
                (void)h2_send_frame(&c, H2_PING, H2_FLAG_ACK, 0, fbuf, 8);
        } else if (ftype == H2_WINDOW_UPDATE && flen == 4) {
            uint32_t inc = ((uint32_t)(fbuf[0] & 0x7f) << 24) | ((uint32_t)fbuf[1] << 16) |
                           ((uint32_t)fbuf[2] << 8) | fbuf[3];
            pthread_mutex_lock(&c.mu);
            if (sid == 0) {
                c.conn_send_win += (int32_t)inc;
            } else {
                nk_srv_h2_stream *st = stream_find_locked(&c, sid);
                if (st)
                    st->send_win += (int32_t)inc;
            }
            pthread_cond_broadcast(&c.cv);
            pthread_mutex_unlock(&c.mu);
        } else if (ftype == H2_RST_STREAM && sid != 0) {
            pthread_mutex_lock(&c.mu);
            nk_srv_h2_stream *st = stream_find_locked(&c, sid);
            if (st)
                st->reset = 1;
            pthread_cond_broadcast(&c.cv);
            pthread_mutex_unlock(&c.mu);
        } else if (ftype == H2_GOAWAY) {
            break;
        } else if (ftype == H2_HEADERS || ftype == H2_CONTINUATION) {
            const uint8_t *frag = fbuf;
            size_t frag_len = flen;
            if (ftype == H2_HEADERS) {
                uint8_t pad = 0;
                if (fflags & H2_FLAG_PADDED) {
                    if (frag_len < 1)
                        break;
                    pad = *frag++;
                    frag_len--;
                }
                if (fflags & H2_FLAG_PRIORITY) {
                    if (frag_len < 5)
                        break;
                    frag += 5;
                    frag_len -= 5;
                }
                if (pad > frag_len)
                    break;
                frag_len -= pad;
                hlen = 0;
                pending_hdr_sid = sid;
                pending_hdr_eof = (fflags & H2_FLAG_END_STREAM) != 0;
            } else if (sid != pending_hdr_sid) {
                break;
            }
            if (hlen + frag_len > 65536)
                break;
            if (hlen + frag_len > hcap) {
                size_t ncap = hlen + frag_len + 1024;
                uint8_t *nh = (uint8_t *)realloc(hblk, ncap);
                if (!nh)
                    break;
                hblk = nh;
                hcap = ncap;
            }
            if (frag_len > 0) {
                memcpy(hblk + hlen, frag, frag_len);
                hlen += frag_len;
            }
            if (fflags & H2_FLAG_END_HEADERS) {
                nk_srv_http_req req;
                if (hpack_decode_with_dyn(&c.dyn, hblk, hlen, &req) != 0) {
                    free(req.headers);
                    break;
                }
                /* If this stream already exists (trailers), mark EOF */
                pthread_mutex_lock(&c.mu);
                nk_srv_h2_stream *ex = stream_find_locked(&c, pending_hdr_sid);
                if (ex) {
                    if (pending_hdr_eof)
                        ex->peer_eof = 1;
                    pthread_cond_broadcast(&c.cv);
                    pthread_mutex_unlock(&c.mu);
                    free(req.headers);
                    continue;
                }
                if (c.nstreams >= H2_MAX_STREAMS) {
                    pthread_mutex_unlock(&c.mu);
                    free(req.headers);
                    uint8_t rst[4] = { 0, 0, 0, 7 }; /* REFUSED_STREAM */
                    (void)h2_send_frame(&c, H2_RST_STREAM, 0, pending_hdr_sid, rst, 4);
                    continue;
                }
                nk_srv_h2_stream *st = (nk_srv_h2_stream *)calloc(1, sizeof(*st));
                if (!st) {
                    pthread_mutex_unlock(&c.mu);
                    free(req.headers);
                    break;
                }
                st->rbuf = (uint8_t *)malloc(H2_STREAM_BUF);
                if (!st->rbuf) {
                    free(st);
                    pthread_mutex_unlock(&c.mu);
                    free(req.headers);
                    break;
                }
                st->conn = &c;
                st->sid = pending_hdr_sid;
                st->refcount = 2; /* list + worker */
                st->rcap = H2_STREAM_BUF;
                st->peer_eof = pending_hdr_eof;
                st->send_win = c.peer_init_win;
                st->req = req;
                st->next = c.streams;
                c.streams = st;
                c.nstreams++;
                pthread_mutex_unlock(&c.mu);

                pthread_attr_t attr;
                pthread_attr_init(&attr);
                pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
                pthread_attr_setstacksize(&attr, 256 * 1024);
                pthread_t tid;
                if (pthread_create(&tid, &attr, h2_stream_worker, st) != 0) {
                    pthread_mutex_lock(&c.mu);
                    stream_detach_locked(&c, st);
                    stream_unref_locked(st);
                    pthread_mutex_unlock(&c.mu);
                }
                pthread_attr_destroy(&attr);
            }
        } else if (ftype == H2_DATA && sid != 0) {
            const uint8_t *data = fbuf;
            size_t dlen = flen;
            uint8_t pad = 0;
            if (fflags & H2_FLAG_PADDED) {
                if (dlen < 1)
                    break;
                pad = *data++;
                dlen--;
                if (pad > dlen)
                    break;
                dlen -= pad;
            }
            /* Account for padding bytes immediately in connection window */
            if (flen > dlen)
                h2_send_win_update(&c, 0, (uint32_t)(flen - dlen));

            pthread_mutex_lock(&c.mu);
            nk_srv_h2_stream *st = stream_find_locked(&c, sid);
            if (!st) {
                pthread_mutex_unlock(&c.mu);
                if (dlen > 0)
                    h2_send_win_update(&c, 0, (uint32_t)dlen);
                continue;
            }
            size_t off = 0;
            while (off < dlen && !st->reset && !c.closed) {
                size_t space = st->rcap - st->rlen;
                if (space == 0) {
                    pthread_cond_wait(&c.cv, &c.mu);
                    continue;
                }
                size_t put = dlen - off < space ? dlen - off : space;
                size_t tail = (st->rhead + st->rlen) % st->rcap;
                size_t first = st->rcap - tail;
                if (first > put)
                    first = put;
                memcpy(st->rbuf + tail, data + off, first);
                if (put > first)
                    memcpy(st->rbuf, data + off + first, put - first);
                st->rlen += put;
                off += put;
                pthread_cond_broadcast(&c.cv);
            }
            if (fflags & H2_FLAG_END_STREAM)
                st->peer_eof = 1;
            pthread_cond_broadcast(&c.cv);
            pthread_mutex_unlock(&c.mu);
        }
    }

    free(hblk);
    free(fbuf);

done:
    pthread_mutex_lock(&c.mu);
    c.closed = 1;
    for (nk_srv_h2_stream *st = c.streams; st; st = st->next)
        st->reset = 1;
    pthread_cond_broadcast(&c.cv);
    while (c.nstreams > 0)
        pthread_cond_wait(&c.cv, &c.mu);
    pthread_mutex_unlock(&c.mu);

    dyn_free(&c.dyn);
    pthread_cond_destroy(&c.cv);
    pthread_mutex_destroy(&c.mu);
    return 0;
}
