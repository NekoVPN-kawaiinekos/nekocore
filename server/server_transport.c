/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"

#include <ctype.h>
#include <errno.h>
#include <pthread.h>
#include <strings.h>
#include <time.h>

/* Server-side transport layer:
 * - Raw TCP
 * - WebSocket (RFC 6455) & HTTPUpgrade
 * - gRPC over HTTP/2 (Tun / TunMulti)
 * - XHTTP (stream-one, stream-up, packet-up over HTTP/2 and HTTP/1.1)
 */

#define XHTTP_BUF_CAP       131072
#define XHTTP_MAX_OOO       32
#define XHTTP_MAX_SESSIONS  512
#define XHTTP_IDLE_MS       30000

static int64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ------------------------------------------------------------------ */
/* Compact SHA-1 for RFC 6455 Sec-WebSocket-Accept                     */
/* ------------------------------------------------------------------ */

static uint32_t rol32(uint32_t v, int b)
{
    return (v << b) | (v >> (32 - b));
}

static void sha1_block(uint32_t h[5], const uint8_t blk[64])
{
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)blk[i * 4] << 24) | ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) | blk[i * 4 + 3];
    for (int i = 16; i < 80; i++)
        w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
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
        uint32_t tmp = rol32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol32(b, 30); b = a; a = tmp;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

static void sha1_hash(const void *data, size_t len, uint8_t out[20])
{
    uint32_t h[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    const uint8_t *p = (const uint8_t *)data;
    size_t rem = len;
    while (rem >= 64) {
        sha1_block(h, p);
        p += 64;
        rem -= 64;
    }
    uint8_t tail[128] = { 0 };
    memcpy(tail, p, rem);
    tail[rem] = 0x80;
    size_t tlen = rem < 56 ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++)
        tail[tlen - 1 - i] = (uint8_t)(bits >> (i * 8));
    sha1_block(h, tail);
    if (tlen == 128)
        sha1_block(h, tail + 64);
    for (int i = 0; i < 5; i++) {
        out[i * 4] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)h[i];
    }
}

/* ------------------------------------------------------------------ */
/* Raw TCP vstream wrapper                                             */
/* ------------------------------------------------------------------ */

static ssize_t raw_vs_read(void *ctx, void *buf, size_t len)
{
    return nk_srv_stream_read((nk_srv_stream *)ctx, buf, len);
}

static int raw_vs_write(void *ctx, const void *buf, size_t len)
{
    return nk_srv_stream_write_all((nk_srv_stream *)ctx, buf, len);
}

static void raw_vs_close(void *ctx)
{
    (void)ctx;
}

static int raw_vs_fd(void *ctx)
{
    return ((nk_srv_stream *)ctx)->fd;
}

static void serve_raw_tcp(nk_srv_cfg *cfg, nk_srv_inbound *inb,
                          nk_srv_stream *s, volatile int *stop)
{
    nk_srv_vstream vs = { s, raw_vs_read, raw_vs_write, raw_vs_close, raw_vs_fd, NULL, s, { 0 } };
    snprintf(vs.client_ip, sizeof(vs.client_ip), "%s", s->client_ip);
    nk_srv_vless_serve(cfg, inb, &vs, stop);
}

/* ------------------------------------------------------------------ */
/* HTTP/1.1 buffered reader helper                                     */
/* ------------------------------------------------------------------ */

typedef struct {
    nk_srv_stream *s;
    uint8_t buf[16384];
    size_t pos;
    size_t len;
} h1_reader;

static ssize_t h1_read_raw(h1_reader *r, void *out, size_t n)
{
    if (r->pos < r->len) {
        size_t avail = r->len - r->pos;
        size_t take = avail < n ? avail : n;
        memcpy(out, r->buf + r->pos, take);
        r->pos += take;
        if (r->pos == r->len)
            r->pos = r->len = 0;
        return (ssize_t)take;
    }
    return nk_srv_stream_read(r->s, out, n);
}

static int h1_read_exact(h1_reader *r, uint8_t *out, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t k = h1_read_raw(r, out + got, n - got);
        if (k <= 0)
            return -1;
        got += (size_t)k;
    }
    return 0;
}

static int h1_read_line(h1_reader *r, char *line, size_t cap)
{
    size_t o = 0;
    for (;;) {
        uint8_t c;
        if (h1_read_exact(r, &c, 1) != 0)
            return -1;
        if (c == '\n') {
            if (o > 0 && line[o - 1] == '\r')
                o--;
            line[o] = '\0';
            return 0;
        }
        if (o + 1 < cap)
            line[o++] = (char)c;
    }
}

static int h1_read_request(h1_reader *r, nk_srv_http_req *req, long long *content_length,
                           int *chunked, int *conn_close)
{
    memset(req, 0, sizeof(*req));
    *content_length = -1;
    *chunked = 0;
    *conn_close = 0;

    /* Fill buffer until \r\n\r\n */
    size_t head_end = 0;
    for (;;) {
        for (size_t i = r->pos; i + 3 < r->len; i++) {
            if (r->buf[i] == '\r' && r->buf[i + 1] == '\n' &&
                r->buf[i + 2] == '\r' && r->buf[i + 3] == '\n') {
                head_end = i + 4;
                break;
            }
        }
        if (head_end)
            break;
        if (r->pos > 0) {
            memmove(r->buf, r->buf + r->pos, r->len - r->pos);
            r->len -= r->pos;
            r->pos = 0;
        }
        if (r->len >= sizeof(r->buf) - 1)
            return -1;
        ssize_t n = nk_srv_stream_read(r->s, r->buf + r->len, sizeof(r->buf) - 1 - r->len);
        if (n <= 0)
            return -1;
        r->len += (size_t)n;
    }

    char *p = (char *)r->buf + r->pos;
    char *end = (char *)r->buf + head_end;
    r->pos = head_end;
    if (r->pos == r->len)
        r->pos = r->len = 0;

    /* Request line: METHOD PATH HTTP/1.x */
    char *eol = strstr(p, "\r\n");
    if (!eol || eol >= end)
        return -1;
    *eol = '\0';
    char *sp1 = strchr(p, ' ');
    if (!sp1)
        return -1;
    *sp1 = '\0';
    char *sp2 = strchr(sp1 + 1, ' ');
    if (!sp2)
        return -1;
    *sp2 = '\0';
    snprintf(req->method, sizeof(req->method), "%s", p);
    snprintf(req->path, sizeof(req->path), "%s", sp1 + 1);
    if (!strcmp(sp2 + 1, "HTTP/1.0"))
        *conn_close = 1;

    p = eol + 2;
    while (p < end) {
        eol = strstr(p, "\r\n");
        if (!eol || eol == p)
            break;
        *eol = '\0';
        char *colon = strchr(p, ':');
        if (colon) {
            *colon = '\0';
            char *v = colon + 1;
            while (*v == ' ' || *v == '\t')
                v++;
            if (!strcasecmp(p, "Host")) {
                snprintf(req->authority, sizeof(req->authority), "%s", v);
            } else if (!strcasecmp(p, "Content-Length")) {
                *content_length = strtoll(v, NULL, 10);
            } else if (!strcasecmp(p, "Transfer-Encoding") && strcasestr(v, "chunked")) {
                *chunked = 1;
            } else if (!strcasecmp(p, "Connection") && strcasestr(v, "close")) {
                *conn_close = 1;
            }
            if (req->nheaders < 64) {
                nk_srv_hdr *nh = (nk_srv_hdr *)realloc(req->headers,
                                                       (req->nheaders + 1) * sizeof(*nh));
                if (nh) {
                    req->headers = nh;
                    snprintf(req->headers[req->nheaders].key, sizeof(req->headers[0].key), "%s", p);
                    snprintf(req->headers[req->nheaders].val, sizeof(req->headers[0].val), "%s", v);
                    req->nheaders++;
                }
            }
        }
        p = eol + 2;
    }
    return 0;
}

static const char *req_header(const nk_srv_http_req *req, const char *name)
{
    for (size_t i = 0; i < req->nheaders; i++) {
        if (!strcasecmp(req->headers[i].key, name))
            return req->headers[i].val;
    }
    return NULL;
}

static int path_matches_base(const char *req_path, const char *base_path)
{
    if (!base_path || !*base_path || !strcmp(base_path, "/"))
        return 1;
    size_t bl = strlen(base_path);
    while (bl > 1 && base_path[bl - 1] == '/')
        bl--;
    size_t rl = strcspn(req_path, "?");
    if (rl < bl)
        return 0;
    if (memcmp(req_path, base_path, bl) != 0)
        return 0;
    return rl == bl || req_path[bl] == '/';
}

/* ------------------------------------------------------------------ */
/* WebSocket (RFC 6455) & HTTPUpgrade                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    h1_reader r;
    int is_httpupgrade;
    uint64_t frame_left;
    int frame_masked;
    uint8_t frame_mask[4];
    size_t frame_pos;
    int ws_eof;
    pthread_mutex_t wlock;
    uint8_t *wbuf;
    size_t wcap;
} srv_ws_ctx;

static int ws_write_frame(srv_ws_ctx *w, uint8_t opcode, const void *data, size_t len)
{
    pthread_mutex_lock(&w->wlock);
    size_t hlen = 2 + (len <= 125 ? 0 : (len <= 65535 ? 2 : 8));
    size_t need = hlen + len;
    if (need > w->wcap) {
        size_t ncap = need < 4096 ? 4096 : need;
        uint8_t *nb = (uint8_t *)realloc(w->wbuf, ncap);
        if (!nb) {
            pthread_mutex_unlock(&w->wlock);
            return -1;
        }
        w->wbuf = nb;
        w->wcap = ncap;
    }
    uint8_t *p = w->wbuf;
    size_t o = 0;
    p[o++] = (uint8_t)(0x80u | (opcode & 0x0fu));
    if (len <= 125) {
        p[o++] = (uint8_t)len;
    } else if (len <= 65535) {
        p[o++] = 126u;
        p[o++] = (uint8_t)(len >> 8);
        p[o++] = (uint8_t)(len & 0xffu);
    } else {
        p[o++] = 127u;
        for (int i = 7; i >= 0; i--)
            p[o++] = (uint8_t)((uint64_t)len >> (i * 8));
    }
    if (len > 0)
        memcpy(p + o, data, len);
    int rc = nk_srv_stream_write_all(w->r.s, p, o + len);
    pthread_mutex_unlock(&w->wlock);
    return rc;
}

static ssize_t ws_vs_read(void *ctx, void *buf, size_t len)
{
    srv_ws_ctx *w = (srv_ws_ctx *)ctx;
    if (w->is_httpupgrade)
        return h1_read_raw(&w->r, buf, len);
    for (;;) {
        if (w->frame_left > 0) {
            size_t want = len < w->frame_left ? len : (size_t)w->frame_left;
            ssize_t n = h1_read_raw(&w->r, buf, want);
            if (n <= 0)
                return n;
            if (w->frame_masked) {
                uint8_t *p = (uint8_t *)buf;
                for (ssize_t i = 0; i < n; i++)
                    p[i] ^= w->frame_mask[(w->frame_pos + (size_t)i) & 3u];
                w->frame_pos += (size_t)n;
            }
            w->frame_left -= (uint64_t)n;
            return n;
        }
        if (w->ws_eof)
            return 0;
        uint8_t hdr[2];
        if (h1_read_exact(&w->r, hdr, 2) != 0)
            return -1;
        uint8_t op = hdr[0] & 0x0fu;
        int masked = (hdr[1] & 0x80u) != 0;
        uint64_t plen = hdr[1] & 0x7fu;
        if (plen == 126) {
            uint8_t ext[2];
            if (h1_read_exact(&w->r, ext, 2) != 0)
                return -1;
            plen = ((uint64_t)ext[0] << 8) | ext[1];
        } else if (plen == 127) {
            uint8_t ext[8];
            if (h1_read_exact(&w->r, ext, 8) != 0)
                return -1;
            plen = 0;
            for (int i = 0; i < 8; i++)
                plen = (plen << 8) | ext[i];
        }
        uint8_t mask[4] = { 0 };
        if (masked && h1_read_exact(&w->r, mask, 4) != 0)
            return -1;

        if (op == 0x8) { /* Close */
            w->ws_eof = 1;
            return 0;
        }
        if (op == 0x9 || op == 0xA) { /* Ping / Pong */
            uint8_t ctrl[128];
            if (plen > sizeof(ctrl))
                return -1;
            if (plen > 0 && h1_read_exact(&w->r, ctrl, (size_t)plen) != 0)
                return -1;
            if (masked) {
                for (size_t i = 0; i < (size_t)plen; i++)
                    ctrl[i] ^= mask[i & 3u];
            }
            if (op == 0x9)
                (void)ws_write_frame(w, 0xA, ctrl, (size_t)plen);
            continue;
        }
        w->frame_left = plen;
        w->frame_masked = masked;
        memcpy(w->frame_mask, mask, 4);
        w->frame_pos = 0;
    }
}

static int ws_vs_write(void *ctx, const void *buf, size_t len)
{
    srv_ws_ctx *w = (srv_ws_ctx *)ctx;
    if (w->is_httpupgrade)
        return nk_srv_stream_write_all(w->r.s, buf, len);
    return ws_write_frame(w, 0x2, buf, len);
}

static void serve_ws_or_httpupgrade(nk_srv_cfg *cfg, nk_srv_inbound *inb,
                                    nk_srv_stream *s, int is_httpupgrade, volatile int *stop)
{
    srv_ws_ctx *w = (srv_ws_ctx *)calloc(1, sizeof(*w));
    if (!w)
        return;
    w->r.s = s;
    w->is_httpupgrade = is_httpupgrade;
    pthread_mutex_init(&w->wlock, NULL);

    nk_srv_http_req req;
    long long cl = -1;
    int chunked = 0, cclose = 0;
    if (h1_read_request(&w->r, &req, &cl, &chunked, &cclose) != 0) {
        free(req.headers);
        pthread_mutex_destroy(&w->wlock);
        free(w);
        return;
    }

    const char *upg = req_header(&req, "Upgrade");
    const char *ws_key = req_header(&req, "Sec-WebSocket-Key");
    if (!path_matches_base(req.path, inb->path) || !upg || strcasecmp(upg, "websocket") != 0 ||
        (!is_httpupgrade && !ws_key)) {
        static const char bad[] = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        (void)nk_srv_stream_write_all(s, bad, sizeof(bad) - 1);
        free(req.headers);
        pthread_mutex_destroy(&w->wlock);
        free(w);
        return;
    }

    char resp[512];
    int rlen;
    if (is_httpupgrade) {
        rlen = snprintf(resp, sizeof(resp),
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Connection: Upgrade\r\n"
                        "Upgrade: websocket\r\n\r\n");
    } else {
        char concat[256];
        snprintf(concat, sizeof(concat), "%.128s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", ws_key);
        uint8_t digest[20];
        char accept[64];
        sha1_hash(concat, strlen(concat), digest);
        nk_base64_encode_std(digest, 20, accept, sizeof(accept));
        rlen = snprintf(resp, sizeof(resp),
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        "Sec-WebSocket-Accept: %s\r\n\r\n",
                        accept);
    }
    free(req.headers);

    if (rlen > 0 && nk_srv_stream_write_all(s, resp, (size_t)rlen) == 0) {
        nk_srv_vstream vs = { w, ws_vs_read, ws_vs_write, raw_vs_close, NULL, NULL, NULL, { 0 } };
        snprintf(vs.client_ip, sizeof(vs.client_ip), "%s", s->client_ip);
        nk_srv_vless_serve(cfg, inb, &vs, stop);
    }
    free(w->wbuf);
    pthread_mutex_destroy(&w->wlock);
    free(w);
}

/* ------------------------------------------------------------------ */
/* gRPC over HTTP/2                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
    nk_srv_h2_stream *st;
    uint32_t msg_left;
    uint32_t hunk_left;
    uint8_t *wbuf;
    size_t wcap;
} srv_grpc_ctx;

static int grpc_read_exact(nk_srv_h2_stream *st, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = nk_srv_h2_read(st, buf + got, n - got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static int grpc_read_varint(srv_grpc_ctx *g, uint64_t *out)
{
    uint64_t v = 0;
    unsigned shift = 0;
    for (int i = 0; i < 10; i++) {
        if (g->msg_left == 0)
            return -1;
        uint8_t b;
        if (grpc_read_exact(g->st, &b, 1) != 0)
            return -1;
        g->msg_left--;
        v |= (uint64_t)(b & 0x7fu) << shift;
        if (!(b & 0x80u)) {
            *out = v;
            return 0;
        }
        shift += 7;
    }
    return -1;
}

static ssize_t grpc_vs_read(void *ctx, void *buf, size_t len)
{
    srv_grpc_ctx *g = (srv_grpc_ctx *)ctx;
    for (;;) {
        if (g->hunk_left > 0) {
            size_t want = len < g->hunk_left ? len : g->hunk_left;
            ssize_t n = nk_srv_h2_read(g->st, buf, want);
            if (n <= 0)
                return n;
            g->hunk_left -= (uint32_t)n;
            g->msg_left -= (uint32_t)n;
            return n;
        }
        if (g->msg_left == 0) {
            uint8_t fh[5];
            ssize_t first = nk_srv_h2_read(g->st, fh, 1);
            if (first <= 0)
                return first;
            if (grpc_read_exact(g->st, fh + 1, 4) != 0 || fh[0] != 0)
                return -1;
            g->msg_left = ((uint32_t)fh[1] << 24) | ((uint32_t)fh[2] << 16) |
                          ((uint32_t)fh[3] << 8) | fh[4];
            continue;
        }
        uint64_t tag = 0;
        if (grpc_read_varint(g, &tag) != 0)
            return -1;
        uint64_t field = tag >> 3;
        uint64_t wtype = tag & 7u;
        if (field == 1 && wtype == 2) {
            uint64_t flen = 0;
            if (grpc_read_varint(g, &flen) != 0 || flen > g->msg_left)
                return -1;
            g->hunk_left = (uint32_t)flen;
            continue;
        }
        if (wtype == 0) {
            uint64_t dummy;
            if (grpc_read_varint(g, &dummy) != 0)
                return -1;
        } else if (wtype == 1 || wtype == 5) {
            size_t skip = wtype == 1 ? 8 : 4;
            uint8_t tmp[8];
            if (skip > g->msg_left || grpc_read_exact(g->st, tmp, skip) != 0)
                return -1;
            g->msg_left -= (uint32_t)skip;
        } else if (wtype == 2) {
            uint64_t slen = 0;
            if (grpc_read_varint(g, &slen) != 0 || slen > g->msg_left)
                return -1;
            uint8_t tmp[256];
            while (slen > 0) {
                size_t step = slen < sizeof(tmp) ? (size_t)slen : sizeof(tmp);
                if (grpc_read_exact(g->st, tmp, step) != 0)
                    return -1;
                slen -= step;
                g->msg_left -= (uint32_t)step;
            }
        } else {
            return -1;
        }
    }
}

static int grpc_vs_write(void *ctx, const void *buf, size_t len)
{
    srv_grpc_ctx *g = (srv_grpc_ctx *)ctx;
    if (len == 0)
        return 0;
    uint8_t var[10];
    size_t vlen = 0;
    uint64_t v = len;
    while (v >= 0x80u) {
        var[vlen++] = (uint8_t)((v & 0x7fu) | 0x80u);
        v >>= 7;
    }
    var[vlen++] = (uint8_t)v;
    size_t pb_len = 1 + vlen + len;
    size_t need = 5 + pb_len;
    if (need > g->wcap) {
        size_t ncap = need < 4096 ? 4096 : need;
        uint8_t *nb = (uint8_t *)realloc(g->wbuf, ncap);
        if (!nb)
            return -1;
        g->wbuf = nb;
        g->wcap = ncap;
    }
    g->wbuf[0] = 0;
    g->wbuf[1] = (uint8_t)(pb_len >> 24);
    g->wbuf[2] = (uint8_t)(pb_len >> 16);
    g->wbuf[3] = (uint8_t)(pb_len >> 8);
    g->wbuf[4] = (uint8_t)(pb_len & 0xffu);
    g->wbuf[5] = 0x0a;
    memcpy(g->wbuf + 6, var, vlen);
    memcpy(g->wbuf + 6 + vlen, buf, len);
    return nk_srv_h2_write(g->st, g->wbuf, need);
}

typedef struct {
    nk_srv_cfg *cfg;
    nk_srv_inbound *inb;
    nk_srv_stream *s;
    volatile int *stop;
} h2_dispatch_ctx;

static void pick_client_ip(const nk_srv_http_req *req, const nk_srv_stream *s, char out[48])
{
    const char *xff = req ? req_header(req, "X-Forwarded-For") : NULL;
    if (xff && *xff) {
        size_t n = strcspn(xff, ", ");
        if (n > 0 && n < 48) {
            memcpy(out, xff, n);
            out[n] = '\0';
            return;
        }
    }
    snprintf(out, 48, "%s", s ? s->client_ip : "");
}

static void grpc_h2_handler(nk_srv_h2_stream *st, const nk_srv_http_req *req, void *user)
{
    h2_dispatch_ctx *dc = (h2_dispatch_ctx *)user;
    const char *svc = dc->inb->grpc_service && *dc->inb->grpc_service ? dc->inb->grpc_service : "GunService";
    while (*svc == '/')
        svc++;
    char expect1[256], expect2[256];
    snprintf(expect1, sizeof(expect1), "/%s/Tun", svc);
    snprintf(expect2, sizeof(expect2), "/%s/TunMulti", svc);
    if (strcmp(req->path, expect1) != 0 && strcmp(req->path, expect2) != 0) {
        nk_srv_h2_send_response(st, 404, NULL, 1);
        return;
    }
    if (nk_srv_h2_send_response(st, 200, "application/grpc", 0) != 0)
        return;
    srv_grpc_ctx g;
    memset(&g, 0, sizeof(g));
    g.st = st;
    nk_srv_vstream vs = { &g, grpc_vs_read, grpc_vs_write, raw_vs_close, NULL, NULL, NULL, { 0 } };
    pick_client_ip(req, dc->s, vs.client_ip);
    nk_srv_vless_serve(dc->cfg, dc->inb, &vs, dc->stop);
    free(g.wbuf);
    nk_srv_h2_finish(st, 1);
}

/* ------------------------------------------------------------------ */
/* XHTTP session hub (packet-up & stream-up)                           */
/* ------------------------------------------------------------------ */

typedef struct {
    int seq;
    uint8_t *data;
    size_t len;
} xhttp_ooo_pkt;

typedef struct xhttp_sess {
    char id[80];
    int refcount;
    int closed;
    int upload_eof;
    int64_t last_active_ms;

    /* Ordered uplink ring buffer */
    uint8_t *buf;
    size_t cap, head, len;

    /* Packet-up sequence reassembly */
    int next_seq;
    xhttp_ooo_pkt ooo[XHTTP_MAX_OOO];

    pthread_mutex_t mu;
    pthread_cond_t cv;
    struct xhttp_sess *next;
} xhttp_sess;

struct nk_srv_xhttp_hub {
    pthread_mutex_t mu;
    xhttp_sess *sessions;
    size_t nsessions;
};

nk_srv_xhttp_hub *nk_srv_xhttp_hub_new(void)
{
    nk_srv_xhttp_hub *h = (nk_srv_xhttp_hub *)calloc(1, sizeof(*h));
    if (!h)
        return NULL;
    pthread_mutex_init(&h->mu, NULL);
    return h;
}

static void sess_destroy(xhttp_sess *s)
{
    for (int i = 0; i < XHTTP_MAX_OOO; i++)
        free(s->ooo[i].data);
    free(s->buf);
    pthread_cond_destroy(&s->cv);
    pthread_mutex_destroy(&s->mu);
    free(s);
}

static void sess_unref(xhttp_sess *s)
{
    pthread_mutex_lock(&s->mu);
    int left = --s->refcount;
    pthread_mutex_unlock(&s->mu);
    if (left <= 0)
        sess_destroy(s);
}

void nk_srv_xhttp_hub_free(nk_srv_xhttp_hub *hub)
{
    if (!hub)
        return;
    pthread_mutex_lock(&hub->mu);
    xhttp_sess *cur = hub->sessions;
    hub->sessions = NULL;
    hub->nsessions = 0;
    pthread_mutex_unlock(&hub->mu);
    while (cur) {
        xhttp_sess *nxt = cur->next;
        pthread_mutex_lock(&cur->mu);
        cur->closed = 1;
        pthread_cond_broadcast(&cur->cv);
        pthread_mutex_unlock(&cur->mu);
        sess_unref(cur);
        cur = nxt;
    }
    pthread_mutex_destroy(&hub->mu);
    free(hub);
}

void nk_srv_xhttp_hub_reap(nk_srv_xhttp_hub *hub, int max_idle_ms)
{
    if (!hub)
        return;
    int64_t now = mono_ms();
    int64_t lim = max_idle_ms > 0 ? max_idle_ms : XHTTP_IDLE_MS;
    xhttp_sess *dead = NULL;
    pthread_mutex_lock(&hub->mu);
    xhttp_sess **pp = &hub->sessions;
    while (*pp) {
        xhttp_sess *s = *pp;
        pthread_mutex_lock(&s->mu);
        int expired = s->closed || (now - s->last_active_ms > lim);
        if (expired) {
            s->closed = 1;
            pthread_cond_broadcast(&s->cv);
        }
        pthread_mutex_unlock(&s->mu);
        if (expired) {
            *pp = s->next;
            hub->nsessions--;
            s->next = dead;
            dead = s;
        } else {
            pp = &s->next;
        }
    }
    pthread_mutex_unlock(&hub->mu);
    while (dead) {
        xhttp_sess *nxt = dead->next;
        sess_unref(dead);
        dead = nxt;
    }
}

static xhttp_sess *hub_get_or_create(nk_srv_xhttp_hub *hub, const char *id)
{
    nk_srv_xhttp_hub_reap(hub, XHTTP_IDLE_MS);
    pthread_mutex_lock(&hub->mu);
    for (xhttp_sess *s = hub->sessions; s; s = s->next) {
        if (!strcmp(s->id, id)) {
            pthread_mutex_lock(&s->mu);
            s->refcount++;
            s->last_active_ms = mono_ms();
            pthread_mutex_unlock(&s->mu);
            pthread_mutex_unlock(&hub->mu);
            return s;
        }
    }
    if (hub->nsessions >= XHTTP_MAX_SESSIONS) {
        pthread_mutex_unlock(&hub->mu);
        return NULL;
    }
    xhttp_sess *s = (xhttp_sess *)calloc(1, sizeof(*s));
    if (!s) {
        pthread_mutex_unlock(&hub->mu);
        return NULL;
    }
    s->buf = (uint8_t *)malloc(XHTTP_BUF_CAP);
    if (!s->buf) {
        free(s);
        pthread_mutex_unlock(&hub->mu);
        return NULL;
    }
    snprintf(s->id, sizeof(s->id), "%s", id);
    s->cap = XHTTP_BUF_CAP;
    s->refcount = 2; /* hub + caller */
    s->last_active_ms = mono_ms();
    for (int i = 0; i < XHTTP_MAX_OOO; i++)
        s->ooo[i].seq = -1;
    pthread_mutex_init(&s->mu, NULL);
    pthread_cond_init(&s->cv, NULL);
    s->next = hub->sessions;
    hub->sessions = s;
    hub->nsessions++;
    pthread_mutex_unlock(&hub->mu);
    return s;
}

static void hub_remove(nk_srv_xhttp_hub *hub, xhttp_sess *target)
{
    int detached = 0;
    pthread_mutex_lock(&hub->mu);
    xhttp_sess **pp = &hub->sessions;
    while (*pp) {
        if (*pp == target) {
            *pp = target->next;
            hub->nsessions--;
            detached = 1;
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&hub->mu);
    pthread_mutex_lock(&target->mu);
    target->closed = 1;
    pthread_cond_broadcast(&target->cv);
    pthread_mutex_unlock(&target->mu);
    if (detached)
        sess_unref(target);
}

static int sess_push_bytes_locked(xhttp_sess *s, const uint8_t *data, size_t len)
{
    size_t off = 0;
    while (off < len && !s->closed) {
        size_t space = s->cap - s->len;
        if (space == 0) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += 10;
            if (pthread_cond_timedwait(&s->cv, &s->mu, &ts) == ETIMEDOUT)
                return -1;
            continue;
        }
        size_t put = len - off < space ? len - off : space;
        size_t tail = (s->head + s->len) % s->cap;
        size_t first = s->cap - tail;
        if (first > put)
            first = put;
        memcpy(s->buf + tail, data + off, first);
        if (put > first)
            memcpy(s->buf, data + off + first, put - first);
        s->len += put;
        off += put;
        s->last_active_ms = mono_ms();
        pthread_cond_broadcast(&s->cv);
    }
    return s->closed ? -1 : 0;
}

static int sess_push_seq(xhttp_sess *s, int seq, const uint8_t *data, size_t len)
{
    pthread_mutex_lock(&s->mu);
    if (s->closed || seq < s->next_seq) {
        pthread_mutex_unlock(&s->mu);
        return -1;
    }
    if (seq == s->next_seq) {
        int rc = sess_push_bytes_locked(s, data, len);
        s->next_seq++;
        /* Drain any queued out-of-order packets that are now ready */
        for (;;) {
            int hit = -1;
            for (int i = 0; i < XHTTP_MAX_OOO; i++) {
                if (s->ooo[i].seq == s->next_seq) {
                    hit = i;
                    break;
                }
            }
            if (hit < 0)
                break;
            uint8_t *d = s->ooo[hit].data;
            size_t dl = s->ooo[hit].len;
            s->ooo[hit].data = NULL;
            s->ooo[hit].len = 0;
            s->ooo[hit].seq = -1;
            if (rc == 0)
                rc = sess_push_bytes_locked(s, d, dl);
            free(d);
            s->next_seq++;
        }
        pthread_mutex_unlock(&s->mu);
        return rc;
    }
    /* Out-of-order: stash in slot */
    int slot = -1;
    for (int i = 0; i < XHTTP_MAX_OOO; i++) {
        if (s->ooo[i].seq < 0) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        pthread_mutex_unlock(&s->mu);
        return -1;
    }
    uint8_t *copy = (uint8_t *)malloc(len ? len : 1);
    if (!copy) {
        pthread_mutex_unlock(&s->mu);
        return -1;
    }
    if (len > 0)
        memcpy(copy, data, len);
    s->ooo[slot].seq = seq;
    s->ooo[slot].data = copy;
    s->ooo[slot].len = len;
    s->last_active_ms = mono_ms();
    pthread_mutex_unlock(&s->mu);
    return 0;
}

static ssize_t sess_read_bytes(xhttp_sess *s, void *buf, size_t len)
{
    pthread_mutex_lock(&s->mu);
    while (s->len == 0 && !s->closed && !s->upload_eof) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 30;
        if (pthread_cond_timedwait(&s->cv, &s->mu, &ts) == ETIMEDOUT) {
            pthread_mutex_unlock(&s->mu);
            return -1;
        }
    }
    if (s->len == 0) {
        int eof = s->upload_eof && !s->closed;
        pthread_mutex_unlock(&s->mu);
        return eof ? 0 : -1;
    }
    size_t take = s->len < len ? s->len : len;
    uint8_t *dst = (uint8_t *)buf;
    size_t first = s->cap - s->head;
    if (first > take)
        first = take;
    memcpy(dst, s->buf + s->head, first);
    if (take > first)
        memcpy(dst + first, s->buf, take - first);
    s->head = (s->head + take) % s->cap;
    s->len -= take;
    s->last_active_ms = mono_ms();
    pthread_cond_broadcast(&s->cv);
    pthread_mutex_unlock(&s->mu);
    return (ssize_t)take;
}

/* ------------------------------------------------------------------ */
/* XHTTP request classification (stream-one / stream-up / packet-up)   */
/* ------------------------------------------------------------------ */

typedef struct {
    int ok;
    char session[80];
    int has_seq;
    int seq;
} xhttp_route;

static int query_param(const char *path, const char *key, char *out, size_t cap)
{
    const char *q = strchr(path, '?');
    if (!q)
        return 0;
    size_t kl = strlen(key);
    const char *p = q + 1;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t slen = amp ? (size_t)(amp - p) : strlen(p);
        if (slen > kl && memcmp(p, key, kl) == 0 && p[kl] == '=') {
            size_t vlen = slen - kl - 1;
            if (vlen >= cap)
                vlen = cap - 1;
            memcpy(out, p + kl + 1, vlen);
            out[vlen] = '\0';
            return 1;
        }
        if (!amp)
            break;
        p = amp + 1;
    }
    return 0;
}

static int cookie_param(const nk_srv_http_req *req, const char *key, char *out, size_t cap)
{
    size_t kl = strlen(key);
    for (size_t i = 0; i < req->nheaders; i++) {
        if (strcasecmp(req->headers[i].key, "cookie") != 0)
            continue;
        const char *p = req->headers[i].val;
        while (*p) {
            while (*p == ' ' || *p == ';')
                p++;
            const char *semi = strchr(p, ';');
            size_t slen = semi ? (size_t)(semi - p) : strlen(p);
            if (slen > kl && memcmp(p, key, kl) == 0 && p[kl] == '=') {
                size_t vlen = slen - kl - 1;
                if (vlen >= cap)
                    vlen = cap - 1;
                memcpy(out, p + kl + 1, vlen);
                out[vlen] = '\0';
                return 1;
            }
            if (!semi)
                break;
            p = semi + 1;
        }
    }
    return 0;
}

static void parse_xhttp_route(const nk_srv_inbound *inb, const nk_srv_http_req *req,
                              xhttp_route *out)
{
    memset(out, 0, sizeof(*out));
    const char *base = inb->path && *inb->path ? inb->path : "/";
    if (!path_matches_base(req->path, base))
        return;
    out->ok = 1;

    size_t bl = strlen(base);
    while (bl > 1 && base[bl - 1] == '/')
        bl--;
    const char *q = strchr(req->path, '?');
    size_t rl = q ? (size_t)(q - req->path) : strlen(req->path);
    const char *rest = req->path + (bl == 1 && base[0] == '/' ? 1 : bl);
    size_t rlen = rl > (size_t)(rest - req->path) ? rl - (size_t)(rest - req->path) : 0;
    while (rlen > 0 && *rest == '/') {
        rest++;
        rlen--;
    }
    while (rlen > 0 && rest[rlen - 1] == '/')
        rlen--;

    if (rlen > 0) {
        const char *slash = (const char *)memchr(rest, '/', rlen);
        if (!slash) {
            size_t n = rlen < sizeof(out->session) - 1 ? rlen : sizeof(out->session) - 1;
            memcpy(out->session, rest, n);
            out->session[n] = '\0';
        } else {
            size_t n = (size_t)(slash - rest);
            if (n >= sizeof(out->session))
                n = sizeof(out->session) - 1;
            memcpy(out->session, rest, n);
            out->session[n] = '\0';
            const char *sq = slash + 1;
            size_t sql = rlen - (size_t)(sq - rest);
            if (sql > 0 && sql < 16) {
                char num[16];
                memcpy(num, sq, sql);
                num[sql] = '\0';
                int all_dig = 1;
                for (size_t i = 0; i < sql; i++)
                    if (!isdigit((unsigned char)num[i]))
                        all_dig = 0;
                if (all_dig) {
                    out->has_seq = 1;
                    out->seq = atoi(num);
                }
            }
        }
    }

    /* Fallback to query / header / cookie session & seq */
    if (!out->session[0]) {
        const char *h = req_header(req, "X-Session");
        if (h && *h)
            snprintf(out->session, sizeof(out->session), "%.*s",
                     (int)(sizeof(out->session) - 1), h);
        else if (!query_param(req->path, "x_session", out->session, sizeof(out->session)))
            cookie_param(req, "x_session", out->session, sizeof(out->session));
    }
    if (!out->has_seq) {
        char sq[32] = { 0 };
        const char *h = req_header(req, "X-Seq");
        if (h && *h)
            snprintf(sq, sizeof(sq), "%.*s", (int)(sizeof(sq) - 1), h);
        else if (!query_param(req->path, "x_seq", sq, sizeof(sq)))
            cookie_param(req, "x_seq", sq, sizeof(sq));
        if (sq[0] && isdigit((unsigned char)sq[0])) {
            out->has_seq = 1;
            out->seq = atoi(sq);
        }
    }
}

/* Extracts non-body base64url payload from X-Data-N headers, x_data_N cookies, or x_data query. */
static uint8_t *extract_nonbody_data(const nk_srv_http_req *req, size_t *out_len)
{
    *out_len = 0;
    char *enc = NULL;
    size_t elen = 0, ecap = 0;

    /* Try X-Data-0, X-Data-1, ... headers */
    for (size_t idx = 0; idx < 64; idx++) {
        char k[32];
        snprintf(k, sizeof(k), "X-Data-%zu", idx);
        const char *v = req_header(req, k);
        if (!v)
            break;
        size_t vl = strlen(v);
        if (elen + vl + 1 > ecap) {
            ecap = elen + vl + 1024;
            char *ne = (char *)realloc(enc, ecap);
            if (!ne) {
                free(enc);
                return NULL;
            }
            enc = ne;
        }
        memcpy(enc + elen, v, vl);
        elen += vl;
        enc[elen] = '\0';
    }
    /* Try query x_data=... */
    if (!enc) {
        char tmp[4096];
        if (query_param(req->path, "x_data", tmp, sizeof(tmp))) {
            enc = strdup(tmp);
            elen = enc ? strlen(enc) : 0;
        }
    }
    /* Try x_data_0, x_data_1 cookies */
    if (!enc) {
        for (size_t idx = 0; idx < 64; idx++) {
            char k[32], v[4096];
            snprintf(k, sizeof(k), "x_data_%zu", idx);
            if (!cookie_param(req, k, v, sizeof(v)))
                break;
            size_t vl = strlen(v);
            if (elen + vl + 1 > ecap) {
                ecap = elen + vl + 1024;
                char *ne = (char *)realloc(enc, ecap);
                if (!ne) {
                    free(enc);
                    return NULL;
                }
                enc = ne;
            }
            memcpy(enc + elen, v, vl);
            elen += vl;
            enc[elen] = '\0';
        }
    }
    if (!enc || elen == 0) {
        free(enc);
        return NULL;
    }
    size_t cap = elen + 4;
    uint8_t *raw = (uint8_t *)malloc(cap);
    if (!raw) {
        free(enc);
        return NULL;
    }
    if (nk_base64_url_decode(enc, elen, raw, cap, out_len) != 0) {
        free(raw);
        free(enc);
        return NULL;
    }
    free(enc);
    return raw;
}

/* ------------------------------------------------------------------ */
/* XHTTP over HTTP/2                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    void *st;
    const nk_srv_http_stream_ops *ops;
} mux_vs_ctx;

static ssize_t mux_vs_read(void *ctx, void *buf, size_t len)
{
    mux_vs_ctx *m = (mux_vs_ctx *)ctx;
    return m->ops->read(m->st, buf, len);
}

static int mux_vs_write(void *ctx, const void *buf, size_t len)
{
    mux_vs_ctx *m = (mux_vs_ctx *)ctx;
    return m->ops->write(m->st, buf, len);
}

typedef struct {
    xhttp_sess *sess;
    void *mux_down;
    const nk_srv_http_stream_ops *mux_ops;
    nk_srv_stream *h1_down;
} xhttp_down_ctx;

static ssize_t xhttp_down_read(void *ctx, void *buf, size_t len)
{
    return sess_read_bytes(((xhttp_down_ctx *)ctx)->sess, buf, len);
}

static int xhttp_down_write(void *ctx, const void *buf, size_t len)
{
    xhttp_down_ctx *d = (xhttp_down_ctx *)ctx;
    if (len == 0)
        return 0;
    if (d->mux_down && d->mux_ops)
        return d->mux_ops->write(d->mux_down, buf, len);
    char prefix[32];
    int pn = snprintf(prefix, sizeof(prefix), "%zx\r\n", len);
    if (nk_srv_stream_write_all(d->h1_down, prefix, (size_t)pn) != 0 ||
        nk_srv_stream_write_all(d->h1_down, buf, len) != 0 ||
        nk_srv_stream_write_all(d->h1_down, "\r\n", 2) != 0)
        return -1;
    return 0;
}

static void pick_client_ip_str(const nk_srv_http_req *req, const char *peer_ip, char out[48])
{
    const char *xff = req ? req_header(req, "X-Forwarded-For") : NULL;
    if (xff && *xff) {
        size_t n = strcspn(xff, ", ");
        if (n > 0 && n < 48) {
            memcpy(out, xff, n);
            out[n] = '\0';
            return;
        }
    }
    snprintf(out, 48, "%s", peer_ip ? peer_ip : "");
}

void nk_srv_xhttp_handle_mux_req(nk_srv_cfg *cfg, nk_srv_inbound *inb,
                                 const nk_srv_http_req *req, const char *peer_ip,
                                 void *st, const nk_srv_http_stream_ops *ops,
                                 volatile int *stop)
{
    xhttp_route rt;
    parse_xhttp_route(inb, req, &rt);
    if (!rt.ok) {
        ops->send_response(st, 404, NULL, 1);
        return;
    }

    /* Case 1: stream-one (no session ID) */
    if (!rt.session[0]) {
        if (ops->send_response(st, 200, "application/grpc", 0) != 0)
            return;
        mux_vs_ctx mctx = { st, ops };
        nk_srv_vstream vs = { &mctx, mux_vs_read, mux_vs_write, raw_vs_close, NULL, NULL, NULL, { 0 } };
        pick_client_ip_str(req, peer_ip, vs.client_ip);
        nk_srv_vless_serve(cfg, inb, &vs, stop);
        ops->finish(st, 0);
        return;
    }

    xhttp_sess *sess = hub_get_or_create(inb->xhttp_hub, rt.session);
    if (!sess) {
        ops->send_response(st, 503, NULL, 1);
        return;
    }

    /* Case 2: packet-up upload (has seq) */
    if (rt.has_seq) {
        size_t dcap = 0, dlen = 0;
        uint8_t *data = NULL;
        uint8_t tmp[16384];
        for (;;) {
            ssize_t n = ops->read(st, tmp, sizeof(tmp));
            if (n < 0) {
                free(data);
                sess_unref(sess);
                ops->send_response(st, 400, NULL, 1);
                return;
            }
            if (n == 0)
                break;
            if (dlen + (size_t)n > 2u * 1024u * 1024u) {
                free(data);
                sess_unref(sess);
                ops->send_response(st, 413, NULL, 1);
                return;
            }
            if (dlen + (size_t)n > dcap) {
                dcap = (dlen + (size_t)n) < 4096 ? 4096 : (dlen + (size_t)n) * 2;
                uint8_t *nd = (uint8_t *)realloc(data, dcap);
                if (!nd) {
                    free(data);
                    sess_unref(sess);
                    return;
                }
                data = nd;
            }
            memcpy(data + dlen, tmp, (size_t)n);
            dlen += (size_t)n;
        }
        if (dlen == 0) {
            free(data);
            data = extract_nonbody_data(req, &dlen);
        }
        int rc = sess_push_seq(sess, rt.seq, data ? data : (const uint8_t *)"", dlen);
        free(data);
        sess_unref(sess);
        ops->send_response(st, rc == 0 ? 200 : 400, NULL, 1);
        return;
    }

    /* Case 3: stream-up upload (POST/PUT with session, no seq) */
    if (!strcasecmp(req->method, "POST") || !strcasecmp(req->method, "PUT")) {
        uint8_t tmp[16384];
        for (;;) {
            ssize_t n = ops->read(st, tmp, sizeof(tmp));
            if (n <= 0)
                break;
            pthread_mutex_lock(&sess->mu);
            int rc = sess_push_bytes_locked(sess, tmp, (size_t)n);
            pthread_mutex_unlock(&sess->mu);
            if (rc != 0)
                break;
        }
        pthread_mutex_lock(&sess->mu);
        sess->upload_eof = 1;
        pthread_cond_broadcast(&sess->cv);
        pthread_mutex_unlock(&sess->mu);
        sess_unref(sess);
        ops->send_response(st, 200, NULL, 1);
        return;
    }

    /* Case 4: download stream (GET /<base>/<session>) */
    if (ops->send_response(st, 200, "application/octet-stream", 0) != 0) {
        hub_remove(inb->xhttp_hub, sess);
        sess_unref(sess);
        return;
    }
    xhttp_down_ctx dctx = { sess, st, ops, NULL };
    nk_srv_vstream vs = { &dctx, xhttp_down_read, xhttp_down_write, raw_vs_close, NULL, NULL, NULL, { 0 } };
    pick_client_ip_str(req, peer_ip, vs.client_ip);
    nk_srv_vless_serve(cfg, inb, &vs, stop);
    hub_remove(inb->xhttp_hub, sess);
    sess_unref(sess);
    ops->finish(st, 0);
}

static int h2_ops_send_response(void *st, int status, const char *ct, int end_stream)
{
    return nk_srv_h2_send_response((nk_srv_h2_stream *)st, status, ct, end_stream);
}

static ssize_t h2_ops_read(void *st, void *buf, size_t len)
{
    return nk_srv_h2_read((nk_srv_h2_stream *)st, buf, len);
}

static int h2_ops_write(void *st, const void *buf, size_t len)
{
    return nk_srv_h2_write((nk_srv_h2_stream *)st, buf, len);
}

static void h2_ops_finish(void *st, int send_grpc_trailers)
{
    nk_srv_h2_finish((nk_srv_h2_stream *)st, send_grpc_trailers);
}

static const nk_srv_http_stream_ops g_h2_stream_ops = {
    h2_ops_send_response,
    h2_ops_read,
    h2_ops_write,
    h2_ops_finish
};

static void xhttp_h2_handler(nk_srv_h2_stream *st, const nk_srv_http_req *req, void *user)
{
    h2_dispatch_ctx *dc = (h2_dispatch_ctx *)user;
    nk_srv_xhttp_handle_mux_req(dc->cfg, dc->inb, req, dc->s ? dc->s->client_ip : "", st,
                                &g_h2_stream_ops, dc->stop);
}

/* ------------------------------------------------------------------ */
/* XHTTP over HTTP/1.1 (packet-up / stream-up)                         */
/* ------------------------------------------------------------------ */

static int h1_read_body_all(h1_reader *r, long long cl, int chunked, uint8_t **out, size_t *outlen)
{
    *out = NULL;
    *outlen = 0;
    if (chunked) {
        size_t cap = 0, len = 0;
        uint8_t *buf = NULL;
        for (;;) {
            char line[64];
            if (h1_read_line(r, line, sizeof(line)) != 0) {
                free(buf);
                return -1;
            }
            size_t sz = (size_t)strtoull(line, NULL, 16);
            if (sz == 0) {
                char crlf[8];
                (void)h1_read_line(r, crlf, sizeof(crlf));
                break;
            }
            if (len + sz > 2u * 1024u * 1024u) {
                free(buf);
                return -1;
            }
            if (len + sz > cap) {
                cap = (len + sz) < 4096 ? 4096 : (len + sz) * 2;
                uint8_t *nb = (uint8_t *)realloc(buf, cap);
                if (!nb) {
                    free(buf);
                    return -1;
                }
                buf = nb;
            }
            if (h1_read_exact(r, buf + len, sz) != 0) {
                free(buf);
                return -1;
            }
            len += sz;
            uint8_t crlf[2];
            if (h1_read_exact(r, crlf, 2) != 0) {
                free(buf);
                return -1;
            }
        }
        *out = buf;
        *outlen = len;
        return 0;
    }
    if (cl <= 0)
        return 0;
    if (cl > 2LL * 1024LL * 1024LL)
        return -1;
    uint8_t *buf = (uint8_t *)malloc((size_t)cl);
    if (!buf)
        return -1;
    if (h1_read_exact(r, buf, (size_t)cl) != 0) {
        free(buf);
        return -1;
    }
    *out = buf;
    *outlen = (size_t)cl;
    return 0;
}

static void serve_xhttp_h1(nk_srv_cfg *cfg, nk_srv_inbound *inb,
                           nk_srv_stream *s, volatile int *stop)
{
    h1_reader r;
    memset(&r, 0, sizeof(r));
    r.s = s;

    while (!nk_is_stopped((const int *)stop)) {
        nk_srv_http_req req;
        long long cl = -1;
        int chunked = 0, cclose = 0;
        if (h1_read_request(&r, &req, &cl, &chunked, &cclose) != 0) {
            free(req.headers);
            break;
        }
        xhttp_route rt;
        parse_xhttp_route(inb, &req, &rt);
        if (!rt.ok || !rt.session[0]) {
            static const char bad[] = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            (void)nk_srv_stream_write_all(s, bad, sizeof(bad) - 1);
            free(req.headers);
            break;
        }

        xhttp_sess *sess = hub_get_or_create(inb->xhttp_hub, rt.session);
        if (!sess) {
            static const char busy[] = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            (void)nk_srv_stream_write_all(s, busy, sizeof(busy) - 1);
            free(req.headers);
            break;
        }

        if (rt.has_seq) {
            uint8_t *body = NULL;
            size_t blen = 0;
            int rc = h1_read_body_all(&r, cl, chunked, &body, &blen);
            if (rc == 0 && blen == 0)
                body = extract_nonbody_data(&req, &blen);
            if (rc == 0)
                rc = sess_push_seq(sess, rt.seq, body ? body : (const uint8_t *)"", blen);
            free(body);
            sess_unref(sess);
            free(req.headers);
            char resp[160];
            int rn = snprintf(resp, sizeof(resp),
                              "HTTP/1.1 %s\r\nContent-Length: 0\r\nCache-Control: no-store\r\n"
                              "Connection: %s\r\n\r\n",
                              rc == 0 ? "200 OK" : "400 Bad Request",
                              (cclose || rc != 0) ? "close" : "keep-alive");
            if (nk_srv_stream_write_all(s, resp, (size_t)rn) != 0 || cclose || rc != 0)
                break;
            continue;
        }

        if (!strcasecmp(req.method, "POST") || !strcasecmp(req.method, "PUT")) {
            /* stream-up over HTTP/1.1 chunked or Content-Length */
            if (chunked) {
                for (;;) {
                    char line[64];
                    if (h1_read_line(&r, line, sizeof(line)) != 0)
                        break;
                    size_t sz = (size_t)strtoull(line, NULL, 16);
                    if (sz == 0)
                        break;
                    uint8_t tmp[8192];
                    size_t rem = sz;
                    int ok = 1;
                    while (rem > 0) {
                        size_t step = rem < sizeof(tmp) ? rem : sizeof(tmp);
                        if (h1_read_exact(&r, tmp, step) != 0) {
                            ok = 0;
                            break;
                        }
                        pthread_mutex_lock(&sess->mu);
                        int prc = sess_push_bytes_locked(sess, tmp, step);
                        pthread_mutex_unlock(&sess->mu);
                        if (prc != 0) {
                            ok = 0;
                            break;
                        }
                        rem -= step;
                    }
                    if (!ok)
                        break;
                    uint8_t crlf[2];
                    if (h1_read_exact(&r, crlf, 2) != 0)
                        break;
                }
            } else if (cl > 0) {
                uint8_t tmp[8192];
                long long rem = cl;
                while (rem > 0) {
                    size_t step = (size_t)rem < sizeof(tmp) ? (size_t)rem : sizeof(tmp);
                    if (h1_read_exact(&r, tmp, step) != 0)
                        break;
                    pthread_mutex_lock(&sess->mu);
                    int prc = sess_push_bytes_locked(sess, tmp, step);
                    pthread_mutex_unlock(&sess->mu);
                    if (prc != 0)
                        break;
                    rem -= (long long)step;
                }
            }
            pthread_mutex_lock(&sess->mu);
            sess->upload_eof = 1;
            pthread_cond_broadcast(&sess->cv);
            pthread_mutex_unlock(&sess->mu);
            sess_unref(sess);
            free(req.headers);
            static const char ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            (void)nk_srv_stream_write_all(s, ok, sizeof(ok) - 1);
            break;
        }

        /* Download stream over HTTP/1.1 chunked response */
        char cip[48] = { 0 };
        pick_client_ip(&req, s, cip);
        free(req.headers);
        static const char dl_hdr[] =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Cache-Control: no-store\r\n"
            "X-Accel-Buffering: no\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n\r\n";
        if (nk_srv_stream_write_all(s, dl_hdr, sizeof(dl_hdr) - 1) == 0) {
            xhttp_down_ctx dctx = { sess, NULL, NULL, s };
            nk_srv_vstream vs = { &dctx, xhttp_down_read, xhttp_down_write, raw_vs_close, NULL, NULL, NULL, { 0 } };
            snprintf(vs.client_ip, sizeof(vs.client_ip), "%s", cip);
            nk_srv_vless_serve(cfg, inb, &vs, stop);
            (void)nk_srv_stream_write_all(s, "0\r\n\r\n", 5);
        }
        hub_remove(inb->xhttp_hub, sess);
        sess_unref(sess);
        break;
    }
}

/* ------------------------------------------------------------------ */
/* Top-level inbound stream dispatcher                                 */
/* ------------------------------------------------------------------ */

void nk_srv_handle_stream(nk_srv_cfg *cfg, nk_srv_inbound *inb,
                          nk_srv_stream *s, volatile int *stop)
{
    if (inb->network == NK_NET_TCP) {
        serve_raw_tcp(cfg, inb, s, stop);
    } else if (inb->network == NK_NET_WS) {
        serve_ws_or_httpupgrade(cfg, inb, s, 0, stop);
    } else if (inb->network == NK_NET_HTTPUPGRADE) {
        serve_ws_or_httpupgrade(cfg, inb, s, 1, stop);
    } else if (inb->network == NK_NET_GRPC) {
        h2_dispatch_ctx dc = { cfg, inb, s, stop };
        nk_srv_h2_serve(s, grpc_h2_handler, &dc, stop);
    } else if (inb->network == NK_NET_XHTTP) {
        int is_h2 = strcmp(s->alpn, "h2") == 0;
        if (!is_h2 && s->alpn[0] == '\0') {
            /* Peek first 4 bytes to detect cleartext HTTP/2 (h2c) vs HTTP/1.1 */
            uint8_t p[4];
            size_t got = 0;
            while (got < 4) {
                ssize_t n = nk_srv_stream_read(s, p + got, 4 - got);
                if (n <= 0)
                    return;
                got += (size_t)n;
            }
            s->peek = (uint8_t *)malloc(4);
            if (!s->peek)
                return;
            memcpy(s->peek, p, 4);
            s->peek_pos = 0;
            s->peek_len = 4;
            if (memcmp(p, "PRI ", 4) == 0)
                is_h2 = 1;
        }
        if (is_h2) {
            h2_dispatch_ctx dc = { cfg, inb, s, stop };
            nk_srv_h2_serve(s, xhttp_h2_handler, &dc, stop);
        } else {
            serve_xhttp_h1(cfg, inb, s, stop);
        }
    }
}
