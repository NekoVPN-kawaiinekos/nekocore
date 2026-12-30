/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

typedef struct {
    nk_tls_cfg tls;
    uint8_t pub[32];
    uint8_t sid[8];
    size_t sid_len;
    int h2;
} dl_tls_plan;

#define XHTTP_UP_PIPELINE 8

struct nk_xhttp {
    const nk_outbound *ob;
    const nk_outbound *dl_ob;
    nk_xhttp_opts o;
    nk_xhttp_opts dl_o;
    nk_tls_cfg tls;
    dl_tls_plan dl_tls;
    int has_dl_tls;
    char session[64];
    char host[256];
    char dl_host[256];
    nk_h2mux *mux;
    nk_h2mux_stream *down_mux;
    char *down_mux_head;
    size_t down_mux_head_len;
    nk_h2mux_stream *up_mux[XHTTP_UP_PIPELINE];
    size_t up_mux_count;
    nk_h2mux_stream *up_stream_mux;
    nk_hconn up;
    int up_open;
    int up_streaming;
    nk_hconn down;
    int down_open;
    int seq;
    int h2;
    size_t head_cap;
    uint64_t last_post_ms;
    pthread_mutex_t abort_lock;
    int abort_lock_init;
    int aborted;
};

/* ------------------------------------------------------------------ */
/* option resolution                                                   */
/* ------------------------------------------------------------------ */

static const char *or_default(const char *v, const char *def)
{
    return v && *v ? v : def;
}

static int method_prefers_no_body(const char *method)
{
    return method && (!strcasecmp(method, "GET") || !strcasecmp(method, "HEAD") ||
                      !strcasecmp(method, "DELETE"));
}

void nk_xhttp_resolve(const nk_outbound *ob, nk_xhttp_opts *o)
{
    memset(o, 0, sizeof(*o));

    const char *mode = ob->xp_mode;
    if (!mode || !*mode || !strcmp(mode, "auto")) {
        if (ob->dl_ob || ob->separate_download)
            o->mode = NK_MODE_STREAM_UP;
        else if (ob->security == NK_SEC_REALITY)
            o->mode = NK_MODE_STREAM_ONE;
        else
            o->mode = NK_MODE_PACKET_UP;
    } else if (!strcmp(mode, "stream-one")) {
        o->mode = (ob->dl_ob || ob->separate_download) ? NK_MODE_STREAM_UP : NK_MODE_STREAM_ONE;
    } else if (!strcmp(mode, "stream-up")) {
        o->mode = NK_MODE_STREAM_UP;
    } else {
        o->mode = NK_MODE_PACKET_UP;
    }

    o->path = or_default(ob->xp_path, "/");
    o->host = ob->xp_host && *ob->xp_host ? ob->xp_host
             : ob->sni && *ob->sni   ? ob->sni
                                    : ob->addr;
    o->method = or_default(ob->up_method, "POST");
    o->down_method = or_default(ob->down_method, "GET");

    const char *placement = or_default(ob->up_placement, "auto");
    if (!strcasecmp(placement, "header")) {
        o->data_in_header = 1;
    } else if (!strcasecmp(placement, "cookie")) {
        o->data_in_cookie = 1;
    } else if (!strcasecmp(placement, "query")) {
        o->data_in_query = 1;
    } else if (!strcasecmp(placement, "auto") && o->mode == NK_MODE_PACKET_UP &&
               method_prefers_no_body(o->method)) {
        o->data_in_header = 1;
    }
    if (o->data_in_cookie || o->data_in_query)
        o->data_key = or_default(ob->up_key, "x_data");
    else
        o->data_key = or_default(ob->up_key, "X-Data");

    int max_post = ob->sc_max_post > 0 ? ob->sc_max_post : 1000000;
    if (o->data_in_header || o->data_in_cookie || o->data_in_query) {
        int chunk = ob->up_chunk > 0 ? ob->up_chunk : (o->data_in_query ? 2048 : 4096);
        /* uplinkChunkSize limits each encoded field, scMaxEachPostBytes
         * limits the raw packet. Batch up to eight base64 fields (32 KiB)
         * when the profile supplies a packet limit. Otherwise retain the
         * small default for intermediaries with tight header budgets. */
        int batch = chunk;
        if (o->data_in_header && o->mode == NK_MODE_PACKET_UP && ob->sc_max_post > 0)
            batch = (chunk < 4096 ? chunk : 4096) * 6;
        o->post_size = max_post < batch ? max_post : batch;
        if (o->post_size > 65536)
            o->post_size = 65536;
    } else if (o->mode == NK_MODE_STREAM_ONE || o->mode == NK_MODE_STREAM_UP) {
        o->post_size = max_post < 16384 ? max_post : 16384;
    } else {
        o->post_size = max_post < 131072 ? max_post : 131072;
    }
    if (o->post_size < 512)
        o->post_size = 512;

    o->min_interval_ms = ob->sc_min_ms > 0 ? (ob->sc_min_ms > 5000 ? 5000 : ob->sc_min_ms) : 30;
    o->min_interval_to = ob->sc_min_ms_to >= o->min_interval_ms
                             ? (ob->sc_min_ms_to > 5000 ? 5000 : ob->sc_min_ms_to)
                             : o->min_interval_ms;

    o->pad_obfs = ob->pad_obfs;
    o->pad_placement = or_default(ob->pad_placement, "queryInHeader");
    o->pad_key = or_default(ob->pad_key, "x_padding");
    o->pad_header = or_default(ob->pad_header, "X-Padding");
    o->pad_method = or_default(ob->pad_method, "repeat-x");
    o->pad_from = ob->pad_from > 0 ? ob->pad_from : 100;
    o->pad_to = ob->pad_to > 0 ? ob->pad_to : 1000;

    o->sess_placement = or_default(ob->sess_placement, "path");
    o->seq_placement = or_default(ob->seq_placement, "path");
    if (!ob->sess_key) {
        if (!strcmp(o->sess_placement, "header"))
            o->sess_key = "X-Session";
        else if (!strcmp(o->sess_placement, "cookie") || !strcmp(o->sess_placement, "query"))
            o->sess_key = "x_session";
        else
            o->sess_key = "";
    } else {
        o->sess_key = ob->sess_key;
    }
    if (!ob->seq_key) {
        if (!strcmp(o->seq_placement, "header"))
            o->seq_key = "X-Seq";
        else if (!strcmp(o->seq_placement, "cookie") || !strcmp(o->seq_placement, "query"))
            o->seq_key = "x_seq";
        else
            o->seq_key = "";
    } else {
        o->seq_key = ob->seq_key;
    }
}

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

static void b64url(const uint8_t *in, size_t len, char *out)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t o = 0, i = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = tbl[v & 63];
        i += 3;
    }
    if (len - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
    } else if (len - i == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
    }
    out[o] = '\0';
}

static void format_host_header(const char *host, char *out, size_t cap)
{
    struct in6_addr literal;
    const char *h = host ? host : "";
    if (inet_pton(AF_INET6, h, &literal) == 1)
        snprintf(out, cap, "[%s]", h);
    else
        snprintf(out, cap, "%s", h);
}

static void head_reset(nk_hconn *c)
{
    c->head_len = 0;
    c->head_overflow = 0;
}

static void head_add(nk_hconn *c, const char *fmt, ...)
{
    if (c->head_overflow)
        return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(c->head + c->head_len, c->head_cap - c->head_len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= c->head_cap - c->head_len) {
        c->head_overflow = 1;
        return;
    }
    c->head_len += (size_t)n;
}

/* Accumulates Cookie pairs into one RFC 6265 Cookie header. */
typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    int overflow;
} cookie_jar;

static void cookie_add(cookie_jar *j, const char *fmt, ...)
{
    if (j->overflow)
        return;
    if (j->len > 0) {
        if (j->len + 2 >= j->cap) {
            j->overflow = 1;
            return;
        }
        j->buf[j->len++] = ';';
        j->buf[j->len++] = ' ';
    }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(j->buf + j->len, j->cap - j->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= j->cap - j->len) {
        j->overflow = 1;
        return;
    }
    j->len += (size_t)n;
}

/* Xray measures tokenish padding in HPACK Huffman bytes, even when the
 * HTTP client sends literal strings. Base62 codes occupy 5..8 bits each
 * (RFC 7541 Appendix B). Keep the existing 2047-byte target limit. */
#define XHTTP_PAD_MAX 2047
#define XHTTP_PAD_CAP (XHTTP_PAD_MAX * 8 / 5 + 1)

static void make_padding_opts(const nk_xhttp_opts *o, char out[XHTTP_PAD_CAP])
{
    int n = nk_range_rand(o->pad_from, o->pad_to);
    if (n < 0)
        n = 0;
    if (n > XHTTP_PAD_MAX)
        n = XHTTP_PAD_MAX;
    if (o->pad_method && !strcasecmp(o->pad_method, "tokenish")) {
        static const char alpha[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        static const char widths[] = "5556666666" "67777777777777777777777878"
                                     "56565666577666567655677777";
        unsigned char rnd[256];
        int pos = 0, bits = 0;
        /* Stop as soon as ceil(bits / 8) == n. No symbol can skip a byte. */
        while (bits + 7 < n * 8) {
            size_t chunk = (size_t)(n * 8 - bits + 4) / 5;
            if (chunk > sizeof(rnd))
                chunk = sizeof(rnd);
            if (nk_rand_bytes(rnd, chunk) != 0) {
                memset(out, 'X', (size_t)n);
                out[n] = '\0';
                return;
            }
            for (size_t i = 0; i < chunk && bits + 7 < n * 8; i++) {
                unsigned idx = rnd[i] % (sizeof(alpha) - 1);
                out[pos++] = alpha[idx];
                bits += widths[idx] - '0';
            }
        }
        out[pos] = '\0';
        return;
    }
    if (o->pad_method && !strcasecmp(o->pad_method, "random")) {
        static const char alpha[] = "0123456789abcdefghijklmnopqrstuvwxyz";
        unsigned char rnd[256];
        size_t pos = 0;
        while (pos < (size_t)n) {
            size_t chunk = (size_t)n - pos;
            if (chunk > sizeof(rnd))
                chunk = sizeof(rnd);
            if (nk_rand_bytes(rnd, chunk) != 0) {
                memset(out + pos, 'X', (size_t)n - pos);
                break;
            }
            for (size_t i = 0; i < chunk; i++)
                out[pos++] = alpha[rnd[i] % 36u];
        }
    } else {
        memset(out, 'X', (size_t)n);
    }
    out[n] = '\0';
}

static int xhttp_opts_valid(const nk_xhttp_opts *o, const char *host)
{
    if (nk_has_ctl_or_space(o->path) || nk_has_ctl_or_space(host) ||
        nk_has_ctl_or_space(o->method) || nk_has_ctl_or_space(o->down_method) ||
        nk_has_ctl_or_space(o->data_key) || nk_has_ctl_or_space(o->pad_key) ||
        nk_has_ctl_or_space(o->pad_header) || nk_has_ctl_or_space(o->sess_key) ||
        nk_has_ctl_or_space(o->seq_key))
        return 0;
    if ((o->pad_header && strchr(o->pad_header, ':')) ||
        (o->data_key && strchr(o->data_key, ':')) ||
        (o->sess_key && !strcmp(o->sess_placement, "header") && strchr(o->sess_key, ':')) ||
        (o->seq_key && !strcmp(o->seq_placement, "header") && strchr(o->seq_key, ':')))
        return 0;
    return 1;
}

static int path_append(char *out, size_t cap, size_t *pos, const char *fmt, ...)
{
    if (*pos >= cap)
        return -1;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out + *pos, cap - *pos, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *pos)
        return -1;
    *pos += (size_t)n;
    return 0;
}

static int add_query_padding_opts(const nk_xhttp_opts *o, char *path, size_t pathcap)
{
    if (!o->pad_obfs || strcmp(o->pad_placement, "query"))
        return 0;
    char pad[XHTTP_PAD_CAP];
    make_padding_opts(o, pad);
    size_t n = strlen(path);
    return path_append(path, pathcap, &n, "%s%s=%s", strchr(path, '?') ? "&" : "?", o->pad_key, pad);
}

static void add_header_padding_opts(const nk_xhttp_opts *o, const char *host, nk_hconn *c,
                                    const char *path, const char *scheme, cookie_jar *cookies)
{
    if (o->pad_obfs && !strcmp(o->pad_placement, "query"))
        return;
    char pad[XHTTP_PAD_CAP];
    make_padding_opts(o, pad);
    if (!o->pad_obfs) {
        const char *base = o->path && *o->path ? o->path : "/";
        head_add(c, "Referer: %s://%s%s%sx_padding=%s\r\n", scheme, host, base,
                 strchr(base, '?') ? "&" : "?", pad);
        return;
    }
    const char *place = o->pad_placement;
    if (!strcmp(place, "header")) {
        head_add(c, "%s: %s\r\n", o->pad_header, pad);
    } else if (!strcmp(place, "queryInHeader")) {
        head_add(c, "%s: %s://%s%s%s%s=%s\r\n", o->pad_header, scheme, host, path,
                 strchr(path, '?') ? "&" : "?", o->pad_key, pad);
    } else if (!strcmp(place, "cookie")) {
        if (cookies)
            cookie_add(cookies, "%s=%s", o->pad_key, pad);
        else
            head_add(c, "Cookie: %s=%s\r\n", o->pad_key, pad);
    }
}

/* Builds the request path with session/seq in path or query. */
static int build_path_opts(const nk_xhttp_opts *o, const char *session, int seq, int with_seq,
                           char *out, size_t cap)
{
    const char *base = o->path && *o->path ? o->path : "/";
    const char *q = strchr(base, '?');
    size_t plen = q ? (size_t)(q - base) : strlen(base);
    size_t pos = 0;

    if (cap == 0 || plen > (size_t)INT_MAX)
        return -1;
    out[0] = '\0';
    if (path_append(out, cap, &pos, "%s%.*s", *base == '/' ? "" : "/", (int)plen, base) != 0)
        return -1;
    int need_path = !strcmp(o->sess_placement, "path") ||
                    (with_seq && !strcmp(o->seq_placement, "path"));
    if (need_path && pos && out[pos - 1] != '/') {
        if (path_append(out, cap, &pos, "/") != 0)
            return -1;
    }
    if (!strcmp(o->sess_placement, "path")) {
        if (path_append(out, cap, &pos, "%s", session) != 0)
            return -1;
    }
    if (with_seq && !strcmp(o->seq_placement, "path")) {
        if (pos && out[pos - 1] != '/') {
            if (path_append(out, cap, &pos, "/") != 0)
                return -1;
        }
        if (path_append(out, cap, &pos, "%d", seq) != 0)
            return -1;
    }

    if (q && path_append(out, cap, &pos, "?%s", q + 1) != 0)
        return -1;
    const char *sep = strchr(out, '?') ? "&" : "?";
    if (!strcmp(o->sess_placement, "query")) {
        if (path_append(out, cap, &pos, "%s%s=%s", sep, o->sess_key, session) != 0)
            return -1;
        sep = "&";
    }
    if (with_seq && !strcmp(o->seq_placement, "query")) {
        if (path_append(out, cap, &pos, "%s%s=%d", sep, o->seq_key, seq) != 0)
            return -1;
    }
    return 0;
}

static void add_common_headers_opts(const nk_outbound *ob, const nk_xhttp_opts *o, const char *host,
                                    const char *session, int seq, nk_hconn *c, const char *scheme,
                                    const char *path, int with_seq, cookie_jar *cookies)
{
    head_add(c, "Host: %s\r\n", host);
    for (size_t i = 0; i < ob->nheaders; i++) {
        if (!strcasecmp(ob->headers[i].key, "Host"))
            continue;
        if (cookies && !strcasecmp(ob->headers[i].key, "Cookie"))
            cookie_add(cookies, "%s", ob->headers[i].value);
        else
            head_add(c, "%s: %s\r\n", ob->headers[i].key, ob->headers[i].value);
    }
    add_header_padding_opts(o, host, c, path, scheme, cookies);

    if (!strcmp(o->sess_placement, "header"))
        head_add(c, "%s: %s\r\n", o->sess_key, session);
    else if (!strcmp(o->sess_placement, "cookie"))
        cookie_add(cookies, "%s=%s", o->sess_key, session);
    if (with_seq) {
        if (!strcmp(o->seq_placement, "header"))
            head_add(c, "%s: %d\r\n", o->seq_key, seq);
        else if (!strcmp(o->seq_placement, "cookie"))
            cookie_add(cookies, "%s=%d", o->seq_key, seq);
    }
}

static int build_dl_tls_plan(const nk_outbound *dl, const nk_tls_cfg *base_tls, int base_h2,
                             dl_tls_plan *p)
{
    memset(p, 0, sizeof(*p));
    p->tls.sni = dl->sni && *dl->sni ? dl->sni
                 : dl->xp_host && *dl->xp_host ? dl->xp_host
                                               : dl->addr;
    if (dl->security == NK_SEC_REALITY) {
        size_t plen = 0;
        if (!dl->r_pubkey ||
            strspn(dl->r_pubkey, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != 43 ||
            (dl->r_pubkey[43] && strcmp(dl->r_pubkey + 43, "=")) ||
            nk_base64_url_decode(dl->r_pubkey, strlen(dl->r_pubkey), p->pub, 32, &plen) != 0 ||
            plen != 32)
            return -1;
        if (dl->r_shortid) {
            const char *h = dl->r_shortid;
            size_t n = strlen(h);
            if (n > 16 || (n & 1) || strspn(h, "0123456789abcdefABCDEF") != n)
                return -1;
            while (h[0] && h[1] && p->sid_len < 8) {
                int hi = h[0] <= '9' ? h[0] - '0' : (h[0] | 32) - 'a' + 10;
                int lo = h[1] <= '9' ? h[1] - '0' : (h[1] | 32) - 'a' + 10;
                p->sid[p->sid_len++] = (uint8_t)((hi << 4) | lo);
                h += 2;
            }
        }
        p->tls.reality_pubkey = p->pub;
        p->tls.reality_shortid = p->sid;
        p->tls.reality_shortid_len = p->sid_len;
    }
    p->h2 = dl->security == NK_SEC_REALITY ||
            (dl->security != NK_SEC_NONE && dl->alpn && strstr(dl->alpn, "h2")) ||
            (dl->security != NK_SEC_NONE && !dl->alpn && base_h2);
    p->tls.alpn = p->h2 ? "h2" : "http/1.1";
    p->tls.verify = base_tls->verify && !dl->allow_insecure;
    p->tls.max_tls12 = dl->tls_max12;
    p->tls.ca_file = base_tls->ca_file;
    p->tls.tcp_frag = dl->tcp_frag.enabled ? &dl->tcp_frag : base_tls->tcp_frag;
    return 0;
}

/* ------------------------------------------------------------------ */
/* lifecycle                                                           */
/* ------------------------------------------------------------------ */

nk_xhttp *nk_xhttp_new(const nk_outbound *ob, const nk_tls_cfg *tls, int h2)
{
    nk_xhttp *x = (nk_xhttp *)calloc(1, sizeof(*x));
    if (!x)
        return NULL;
    if (pthread_mutex_init(&x->abort_lock, NULL) != 0) {
        free(x);
        return NULL;
    }
    x->abort_lock_init = 1;
    x->ob = ob;
    x->dl_ob = ob->dl_ob;
    x->tls = *tls;
    x->tls.h2mux = NULL;
    x->h2 = h2;
    x->up.fd = -1;
    x->down.fd = -1;
    nk_xhttp_resolve(ob, &x->o);
    x->mux = (h2 && (x->o.mode == NK_MODE_PACKET_UP || x->o.mode == NK_MODE_STREAM_UP))
                 ? tls->h2mux
                 : NULL;
    format_host_header(x->o.host, x->host, sizeof(x->host));

    if (x->dl_ob) {
        nk_xhttp_resolve(x->dl_ob, &x->dl_o);
        format_host_header(x->dl_o.host, x->dl_host, sizeof(x->dl_host));
        if (x->dl_ob->security != NK_SEC_NONE) {
            if (build_dl_tls_plan(x->dl_ob, tls, h2, &x->dl_tls) != 0) {
                pthread_mutex_destroy(&x->abort_lock);
                free(x);
                return NULL;
            }
            x->has_dl_tls = 1;
        }
    }

    if ((x->o.mode == NK_MODE_PACKET_UP || x->o.mode == NK_MODE_STREAM_UP) &&
        nk_uuid_generate(x->session) != 0) {
        pthread_mutex_destroy(&x->abort_lock);
        free(x);
        return NULL;
    }

    x->head_cap = (x->o.data_in_header || x->o.data_in_cookie || x->o.data_in_query)
                      ? ((size_t)x->o.post_size / 3 + 1) * 4 + 8192
                      : 8192;
    return x;
}

void nk_xhttp_abort(nk_xhttp *x)
{
    if (!x)
        return;
    pthread_mutex_lock(&x->abort_lock);
    nk_set_stopped(&x->aborted);
    if (x->down_mux)
        nk_h2mux_abort(x->down_mux);
    if (x->up_stream_mux)
        nk_h2mux_abort(x->up_stream_mux);
    for (size_t i = 0; i < x->up_mux_count; i++)
        nk_h2mux_abort(x->up_mux[i]);
    if (x->down.fd >= 0)
        shutdown(x->down.fd, SHUT_RDWR);
    if (x->up.fd >= 0)
        shutdown(x->up.fd, SHUT_RDWR);
    pthread_mutex_unlock(&x->abort_lock);
}

void nk_xhttp_free(nk_xhttp *x)
{
    if (!x)
        return;
    if (x->up_open && x->up_streaming && !nk_is_stopped(&x->aborted)) {
        char err[64];
        if (x->h2)
            (void)nk_hconn_end_request(&x->up, err, sizeof(err));
        else
            (void)nk_hconn_write(&x->up, "0\r\n\r\n", 5, err, sizeof(err));
    }
    if (x->up_stream_mux) {
        if (!nk_is_stopped(&x->aborted)) {
            char err[64];
            (void)nk_h2mux_write_end(x->up_stream_mux, NULL, 0, 1, err, sizeof(err));
        }
        nk_h2mux_close(x->up_stream_mux);
        x->up_stream_mux = NULL;
    }
    if (x->down_mux) {
        nk_h2mux_close(x->down_mux);
        x->down_mux = NULL;
    }
    free(x->down_mux_head);
    x->down_mux_head = NULL;
    x->down_mux_head_len = 0;
    for (size_t i = 0; i < x->up_mux_count; i++)
        nk_h2mux_close(x->up_mux[i]);
    x->up_mux_count = 0;
    nk_hconn_close(&x->up);
    nk_hconn_close(&x->down);
    if (x->abort_lock_init)
        pthread_mutex_destroy(&x->abort_lock);
    free(x);
}

int nk_xhttp_packet_size(const nk_xhttp *x)
{
    return x->o.post_size;
}

static const char *scheme_for_ob(const nk_outbound *ob)
{
    return ob->security == NK_SEC_NONE ? "http" : "https";
}

int nk_xhttp_build_stream_one_head(const nk_outbound *ob, const nk_xhttp_opts *o, const char *host,
                                   char *buf, size_t cap, size_t *out_len, char *err,
                                   size_t errlen)
{
    if (!xhttp_opts_valid(o, host)) {
        snprintf(err, errlen, "xhttp: invalid control/space character in config");
        return -1;
    }
    nk_hconn tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.head = buf;
    tmp.head_cap = cap;

    const char *base = o->path;
    size_t plen = strcspn(base, "?");
    int slash = (!strcmp(o->sess_placement, "path") || !strcmp(o->seq_placement, "path")) &&
                plen && base[plen - 1] != '/';
    char path[4096];
    if (strlen(base) + 2 >= sizeof(path)) {
        snprintf(err, errlen, "stream path too long");
        return -1;
    }
    snprintf(path, sizeof(path), "%s%.*s%s%s", *base == '/' ? "" : "/", (int)plen, base,
             slash ? "/" : "", base + plen);

    char cookie_buf[4096];
    cookie_jar cookies = { cookie_buf, 0, sizeof(cookie_buf), 0 };

    head_reset(&tmp);
    if (add_query_padding_opts(o, path, sizeof(path)) != 0) {
        snprintf(err, errlen, "stream path padding too large");
        return -1;
    }
    head_add(&tmp, "%s %s HTTP/1.1\r\n", o->method, path);
    head_add(&tmp, "Host: %s\r\n", host);
    for (size_t i = 0; i < ob->nheaders; i++) {
        if (!strcasecmp(ob->headers[i].key, "Host"))
            continue;
        if (!strcasecmp(ob->headers[i].key, "Cookie"))
            cookie_add(&cookies, "%s", ob->headers[i].value);
        else
            head_add(&tmp, "%s: %s\r\n", ob->headers[i].key, ob->headers[i].value);
    }
    add_header_padding_opts(o, host, &tmp, path, scheme_for_ob(ob), &cookies);
    if (cookies.overflow) {
        snprintf(err, errlen, "stream request cookies too large");
        return -1;
    }
    if (cookies.len > 0)
        head_add(&tmp, "Cookie: %.*s\r\n", (int)cookies.len, cookies.buf);
    if (!ob->no_grpc_header)
        head_add(&tmp, "Content-Type: application/grpc\r\n");
    head_add(&tmp, "\r\n");
    if (tmp.head_overflow) {
        snprintf(err, errlen, "stream request headers too large");
        return -1;
    }
    *out_len = tmp.head_len;
    return 0;
}

/* Each download connection sends exactly one set of request headers. */
static int send_download_head(nk_hconn *c, int has_body, char *err, size_t errlen)
{
    int rc = nk_hconn_send_head(c, c->head, c->head_len, has_body, err, errlen);
    free(c->head);
    c->head = NULL;
    c->head_cap = c->head_len = 0;
    free(c->h2_hpack);
    c->h2_hpack = NULL;
    c->h2_hpack_cap = 0;
    return rc;
}

/* Xray's stream-one carries both directions in the same HTTP/2 request.
 * The stream has neither a session ID nor a per-packet sequence number. */
static int open_stream_one(nk_xhttp *x, char *err, size_t errlen)
{
    nk_hconn *c = &x->down;
    if (!x->h2 || x->ob->security == NK_SEC_NONE || nk_h2_enable_duplex(c)) {
        snprintf(err, errlen, "cannot start duplex HTTP/2 stream");
        return -1;
    }
    if (nk_xhttp_build_stream_one_head(x->ob, &x->o, x->host, c->head, c->head_cap, &c->head_len,
                                       err, errlen) != 0)
        return -1;
    return send_download_head(c, 1, err, errlen);
}

int nk_xhttp_open_down(nk_xhttp *x, char *err, size_t errlen)
{
    const nk_outbound *dob = x->dl_ob ? x->dl_ob : x->ob;
    const nk_xhttp_opts *do_ = x->dl_ob ? &x->dl_o : &x->o;
    const char *dhost = x->dl_ob ? x->dl_host : x->host;
    const nk_tls_cfg *dtls = x->dl_ob ? (x->has_dl_tls ? &x->dl_tls.tls : NULL)
                                      : (x->ob->security == NK_SEC_NONE ? NULL : &x->tls);
    int dh2 = x->dl_ob ? (x->has_dl_tls ? x->dl_tls.h2 : 0) : x->h2;

    if (!xhttp_opts_valid(do_, dhost)) {
        snprintf(err, errlen, "xhttp: invalid control/space character in download config");
        return -1;
    }
    if (nk_is_stopped(&x->aborted)) {
        snprintf(err, errlen, "xhttp: aborted");
        return -1;
    }

    int use_mux = (!x->dl_ob && x->mux != NULL);
    nk_hconn tmp;
    nk_hconn *hdst = &x->down;
    if (use_mux) {
        memset(&tmp, 0, sizeof(tmp));
        tmp.head = (char *)malloc(8192);
        if (!tmp.head) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        tmp.head_cap = 8192;
        hdst = &tmp;
    } else {
        if (nk_hconn_open(&x->down, dob->addr, dob->port, dtls, dh2, err, errlen) < 0)
            return -1;
        x->down_open = 1;
        x->down.label = "down";
        if (!x->down.head) {
            x->down.head = (char *)malloc(x->head_cap);
            if (!x->down.head) {
                snprintf(err, errlen, "out of memory");
                return -1;
            }
            x->down.head_cap = x->head_cap;
        }

        if (x->o.mode == NK_MODE_STREAM_ONE)
            return open_stream_one(x, err, errlen);
    }

    char path[4096];
    if (build_path_opts(do_, x->session, 0, 0, path, sizeof(path)) != 0 ||
        add_query_padding_opts(do_, path, sizeof(path)) != 0) {
        if (use_mux)
            free(tmp.head);
        snprintf(err, errlen, "download path too long");
        return -1;
    }

    char cookie_buf[4096];
    cookie_jar cookies = { cookie_buf, 0, sizeof(cookie_buf), 0 };

    head_reset(hdst);
    NK_LOGD("down> %s %s", do_->down_method, path);
    head_add(hdst, "%s %s HTTP/1.1\r\n", do_->down_method, path);
    add_common_headers_opts(dob, do_, dhost, x->session, 0, hdst, scheme_for_ob(dob), path, 0,
                            &cookies);
    if (cookies.overflow) {
        if (use_mux)
            free(tmp.head);
        snprintf(err, errlen, "download request cookies too large");
        return -1;
    }
    if (cookies.len > 0)
        head_add(hdst, "Cookie: %.*s\r\n", (int)cookies.len, cookies.buf);
    head_add(hdst, "Connection: keep-alive\r\n\r\n");
    if (hdst->head_overflow) {
        if (use_mux)
            free(tmp.head);
        snprintf(err, errlen, "download request headers too large");
        return -1;
    }
    if (use_mux) {
        nk_h2mux_stream *ds =
            nk_h2mux_open_head(x->mux, tmp.head, tmp.head_len, 0, 0, err, errlen);
        if (!ds) {
            free(tmp.head);
            return -1;
        }
        pthread_mutex_lock(&x->abort_lock);
        if (nk_is_stopped(&x->aborted)) {
            pthread_mutex_unlock(&x->abort_lock);
            free(tmp.head);
            nk_h2mux_close(ds);
            snprintf(err, errlen, "xhttp: aborted");
            return -1;
        }
        x->down_mux = ds;
        free(x->down_mux_head);
        x->down_mux_head = tmp.head;
        x->down_mux_head_len = tmp.head_len;
        x->down_open = 1;
        pthread_mutex_unlock(&x->abort_lock);
        return 0;
    }
    /* A CDN can buffer the response headers until the first uplink packet.
     * The TUN and UDP loops need to be free to send that packet. */
    return send_download_head(&x->down, 0, err, errlen);
}

int nk_xhttp_wait_headers(nk_xhttp *x, char *err, size_t errlen)
{
    if (x->down_mux) {
        int rc = nk_h2mux_wait_headers(x->down_mux, err, errlen);
        if (rc < 0 && x->down_mux_head && !nk_is_stopped(&x->aborted) &&
            nk_h2mux_stream_retryable(x->down_mux)) {
            char *saved = x->down_mux_head;
            size_t saved_len = x->down_mux_head_len;
            x->down_mux_head = NULL;
            x->down_mux_head_len = 0;
            nk_h2mux_stream *old = x->down_mux;
            nk_h2mux_stream *fresh =
                nk_h2mux_open_head(x->mux, saved, saved_len, 0, 0, err, errlen);
            free(saved);
            if (fresh) {
                pthread_mutex_lock(&x->abort_lock);
                if (nk_is_stopped(&x->aborted)) {
                    pthread_mutex_unlock(&x->abort_lock);
                    nk_h2mux_close(fresh);
                    return -1;
                }
                x->down_mux = fresh;
                pthread_mutex_unlock(&x->abort_lock);
                nk_h2mux_close(old);
                return nk_h2mux_wait_headers(fresh, err, errlen);
            }
            return -1;
        }
        free(x->down_mux_head);
        x->down_mux_head = NULL;
        x->down_mux_head_len = 0;
        return rc;
    }
    int status = nk_hconn_read_response(&x->down, err, errlen);
    if (status < 0)
        return -1;
    if (status < 200 || status >= 300) {
        snprintf(err, errlen, "download request: HTTP %d", status);
        return -1;
    }
    return 0;
}

int nk_xhttp_begin_down(nk_xhttp *x, char *err, size_t errlen)
{
    if (x->down_mux) {
        int rc = nk_h2mux_begin_down(x->down_mux, err, errlen);
        if (rc < 0 && x->down_mux_head && !nk_is_stopped(&x->aborted) &&
            nk_h2mux_stream_retryable(x->down_mux)) {
            /* Retry only the download request, once. Never replay upload bytes. */
            char *saved = x->down_mux_head;
            size_t saved_len = x->down_mux_head_len;
            x->down_mux_head = NULL;
            x->down_mux_head_len = 0;
            nk_h2mux_stream *old = x->down_mux;
            nk_h2mux_stream *fresh =
                nk_h2mux_open_head(x->mux, saved, saved_len, 0, 0, err, errlen);
            free(saved);
            if (fresh) {
                pthread_mutex_lock(&x->abort_lock);
                if (nk_is_stopped(&x->aborted)) {
                    pthread_mutex_unlock(&x->abort_lock);
                    nk_h2mux_close(fresh);
                    return -1;
                }
                x->down_mux = fresh;
                pthread_mutex_unlock(&x->abort_lock);
                nk_h2mux_close(old);
                return nk_h2mux_begin_down(fresh, err, errlen);
            }
            return -1;
        }
        free(x->down_mux_head);
        x->down_mux_head = NULL;
        x->down_mux_head_len = 0;
        return rc;
    }
    if (nk_xhttp_wait_headers(x, err, errlen) < 0)
        return -1;
    return nk_vless_read_response(&x->down, err, errlen);
}

int nk_xhttp_down_fd(const nk_xhttp *x)
{
    return x && x->down.fd >= 0 ? x->down.fd : -1;
}

ssize_t nk_xhttp_read(nk_xhttp *x, void *buf, size_t len)
{
    if (!x->down_open)
        return -1;
    if (x->down_mux)
        return nk_h2mux_read(x->down_mux, buf, len);
    return nk_hconn_read_body(&x->down, buf, len);
}

static void close_upload(nk_xhttp *x)
{
    pthread_mutex_lock(&x->abort_lock);
    nk_hconn_close(&x->up);
    x->up_open = 0;
    x->up_streaming = 0;
    pthread_mutex_unlock(&x->abort_lock);
}

static int post_stream_up(nk_xhttp *x, const void *data, size_t len, char *err, size_t errlen)
{
    if (nk_is_stopped(&x->aborted)) {
        snprintf(err, errlen, "xhttp: aborted");
        return -1;
    }
    if (!xhttp_opts_valid(&x->o, x->host)) {
        snprintf(err, errlen, "xhttp: invalid control/space character in upload config");
        return -1;
    }
    if (x->mux) {
        if (!x->up_stream_mux) {
            nk_hconn tmp;
            memset(&tmp, 0, sizeof(tmp));
            tmp.head = (char *)malloc(8192);
            if (!tmp.head) {
                snprintf(err, errlen, "out of memory");
                return -1;
            }
            tmp.head_cap = 8192;

            char path[4096];
            if (build_path_opts(&x->o, x->session, 0, 0, path, sizeof(path)) != 0 ||
                add_query_padding_opts(&x->o, path, sizeof(path)) != 0) {
                free(tmp.head);
                snprintf(err, errlen, "upload stream path too long");
                return -1;
            }

            char cookie_buf[4096];
            cookie_jar cookies = { cookie_buf, 0, sizeof(cookie_buf), 0 };

            head_reset(&tmp);
            NK_LOGD("up(stream/mux)> %s %s", x->o.method, path);
            head_add(&tmp, "%s %s HTTP/1.1\r\n", x->o.method, path);
            add_common_headers_opts(x->ob, &x->o, x->host, x->session, 0, &tmp,
                                    scheme_for_ob(x->ob), path, 0, &cookies);
            if (cookies.overflow) {
                free(tmp.head);
                snprintf(err, errlen, "upload stream cookies too large");
                return -1;
            }
            if (cookies.len > 0)
                head_add(&tmp, "Cookie: %.*s\r\n", (int)cookies.len, cookies.buf);
            if (!x->ob->no_grpc_header)
                head_add(&tmp, "Content-Type: application/grpc\r\n");
            head_add(&tmp, "\r\n");
            if (tmp.head_overflow) {
                free(tmp.head);
                snprintf(err, errlen, "upload stream headers too large");
                return -1;
            }
            nk_h2mux_stream *us =
                nk_h2mux_open_head(x->mux, tmp.head, tmp.head_len, 1, 1, err, errlen);
            free(tmp.head);
            if (!us)
                return -1;
            pthread_mutex_lock(&x->abort_lock);
            if (nk_is_stopped(&x->aborted)) {
                pthread_mutex_unlock(&x->abort_lock);
                nk_h2mux_close(us);
                snprintf(err, errlen, "xhttp: aborted");
                return -1;
            }
            x->up_stream_mux = us;
            pthread_mutex_unlock(&x->abort_lock);
        }
        if (!len)
            return 0;
        return nk_h2mux_write(x->up_stream_mux, data, len, err, errlen);
    }
    if (!x->up_streaming) {
        if (!x->up_open) {
            if (nk_hconn_open(&x->up, x->ob->addr, x->ob->port,
                              x->ob->security == NK_SEC_NONE ? NULL : &x->tls, x->h2, err,
                              errlen) < 0)
                return -1;
            x->up_open = 1;
            x->up.label = "up";
        }
        if (!x->up.head) {
            x->up.head = (char *)malloc(x->head_cap);
            if (!x->up.head) {
                snprintf(err, errlen, "out of memory");
                return -1;
            }
            x->up.head_cap = x->head_cap;
        }
        char path[4096];
        if (build_path_opts(&x->o, x->session, 0, 0, path, sizeof(path)) != 0 ||
            add_query_padding_opts(&x->o, path, sizeof(path)) != 0) {
            snprintf(err, errlen, "upload stream path too long");
            goto fail;
        }

        char cookie_buf[4096];
        cookie_jar cookies = { cookie_buf, 0, sizeof(cookie_buf), 0 };

        head_reset(&x->up);
        NK_LOGD("up(stream)> %s %s", x->o.method, path);
        head_add(&x->up, "%s %s HTTP/1.1\r\n", x->o.method, path);
        add_common_headers_opts(x->ob, &x->o, x->host, x->session, 0, &x->up, scheme_for_ob(x->ob),
                                path, 0, &cookies);
        if (cookies.overflow) {
            snprintf(err, errlen, "upload stream cookies too large");
            goto fail;
        }
        if (cookies.len > 0)
            head_add(&x->up, "Cookie: %.*s\r\n", (int)cookies.len, cookies.buf);
        if (!x->ob->no_grpc_header)
            head_add(&x->up, "Content-Type: application/grpc\r\n");
        if (!x->h2)
            head_add(&x->up, "Transfer-Encoding: chunked\r\n");
        head_add(&x->up, "Connection: keep-alive\r\n\r\n");
        if (x->up.head_overflow) {
            snprintf(err, errlen, "upload stream headers too large");
            goto fail;
        }
        if (nk_hconn_send_head(&x->up, x->up.head, x->up.head_len, 1, err, errlen) < 0)
            goto fail;
        x->up_streaming = 1;
    }

    if (!len)
        return 0;
    if (x->h2) {
        if (nk_hconn_write(&x->up, data, len, err, errlen) < 0)
            goto fail;
    } else {
        char prefix[32];
        int plen = snprintf(prefix, sizeof(prefix), "%zx\r\n", len);
        if (nk_hconn_write(&x->up, prefix, (size_t)plen, err, errlen) < 0 ||
            nk_hconn_write(&x->up, data, len, err, errlen) < 0 ||
            nk_hconn_write(&x->up, "\r\n", 2, err, errlen) < 0)
            goto fail;
    }
    return 0;

fail:
    close_upload(x);
    return -1;
}

static int reap_up_mux(nk_xhttp *x, int wait_oldest, char *err, size_t errlen)
{
    size_t i = 0;
    while (i < x->up_mux_count) {
        nk_h2mux_stream *s = x->up_mux[i];
        int rc = nk_h2mux_poll_done(s, (wait_oldest && i == 0) ? 1 : 0, err, errlen);
        if (rc == 0) {
            i++;
            continue;
        }
        pthread_mutex_lock(&x->abort_lock);
        if (i < x->up_mux_count && x->up_mux[i] == s) {
            memmove(&x->up_mux[i], &x->up_mux[i + 1],
                    (x->up_mux_count - i - 1) * sizeof(x->up_mux[0]));
            x->up_mux_count--;
        }
        pthread_mutex_unlock(&x->abort_lock);
        nk_h2mux_close(s);
        if (rc < 0)
            return -1;
        if (wait_oldest)
            wait_oldest = 0;
    }
    return 0;
}

int nk_xhttp_post(nk_xhttp *x, const void *data, size_t len, char *err, size_t errlen)
{
    if (nk_is_stopped(&x->aborted)) {
        snprintf(err, errlen, "xhttp: aborted");
        return -1;
    }
    if (x->o.mode == NK_MODE_STREAM_ONE)
        return nk_hconn_write(&x->down, data, len, err, errlen);
    if (x->o.mode == NK_MODE_STREAM_UP)
        return post_stream_up(x, data, len, err, errlen);
    if (!xhttp_opts_valid(&x->o, x->host)) {
        snprintf(err, errlen, "xhttp: invalid control/space character in upload config");
        return -1;
    }
    const uint8_t *p = (const uint8_t *)data;

    if (x->mux) {
        if (reap_up_mux(x, 0, err, errlen) < 0)
            return -1;
        if (x->up_mux_count >= XHTTP_UP_PIPELINE) {
            if (reap_up_mux(x, 1, err, errlen) < 0)
                return -1;
            if (x->up_mux_count >= XHTTP_UP_PIPELINE) {
                snprintf(err, errlen, "upload request: no free pipeline slot");
                return -1;
            }
        }
    }

    if (x->seq > 0 && x->o.min_interval_ms > 0) {
        int wait_ms = nk_range_rand(x->o.min_interval_ms, x->o.min_interval_to);
        if (wait_ms > 5000)
            wait_ms = 5000;
        uint64_t now = monotonic_ms();
        uint64_t elapsed = now >= x->last_post_ms ? now - x->last_post_ms : 0;
        while (wait_ms > 0 && elapsed < (uint64_t)wait_ms) {
            if (nk_is_stopped(&x->aborted)) {
                snprintf(err, errlen, "xhttp: aborted");
                goto fail;
            }
            uint64_t rem = (uint64_t)wait_ms - elapsed;
            uint64_t step = rem > 50 ? 50 : rem;
            struct timespec ts = { 0, (long)(step * 1000000u) };
            nanosleep(&ts, NULL);
            now = monotonic_ms();
            elapsed = now >= x->last_post_ms ? now - x->last_post_ms : 0;
        }
    }

    int up_reused = 0;
    if (!x->mux) {
        /* Packet-up requests share a session and sequence across connections.
         * Check after pacing and before sending to avoid replaying any bytes. */
        if (x->up_open && !nk_hconn_reusable(&x->up))
            close_upload(x);
        if (nk_is_stopped(&x->aborted)) {
            snprintf(err, errlen, "xhttp: aborted");
            return -1;
        }
        up_reused = x->up_open;
        if (!x->up_open) {
            if (nk_hconn_open(&x->up, x->ob->addr, x->ob->port,
                              x->ob->security == NK_SEC_NONE ? NULL : &x->tls, x->h2, err, errlen) < 0)
                return -1;
            x->up_open = 1;
            x->up.label = "up";
        }
    } else if (nk_is_stopped(&x->aborted)) {
        snprintf(err, errlen, "xhttp: aborted");
        return -1;
    }
    /* Only bulk uploads need the full header buffer. */
    size_t cap = x->head_cap;
    if (x->o.data_in_header && len < (size_t)x->o.post_size) {
        size_t payload = len < 4096 ? 4096 : len;
        size_t need = (payload / 3 + 1) * 4 + 8192;
        if (need < cap)
            cap = need;
    }
    if (x->up.head_cap < cap) {
        char *head = realloc(x->up.head, cap);
        if (!head) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        x->up.head = head;
        x->up.head_cap = cap;
    }

    int non_body = x->o.data_in_header || x->o.data_in_cookie || x->o.data_in_query;
    if (non_body && len > 1024u * 1024u) {
        snprintf(err, errlen, "upload chunk too large");
        return -1;
    }
    size_t enc_cap = (len / 3 + 1) * 4 + 8;
    size_t path_cap = x->o.data_in_query ? enc_cap + 4096 : 4096;
    char *path = (char *)malloc(path_cap);
    if (!path) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    if (build_path_opts(&x->o, x->session, x->seq, 1, path, path_cap) != 0 ||
        add_query_padding_opts(&x->o, path, path_cap) != 0) {
        free(path);
        snprintf(err, errlen, "upload path too long");
        return -1;
    }

    char *enc = NULL;
    if (non_body) {
        enc = (char *)malloc(enc_cap);
        if (!enc) {
            free(path);
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        b64url(p, len, enc);
        if (x->o.data_in_query) {
            size_t n = strlen(path);
            if (path_append(path, path_cap, &n, "%s%s=%s",
                            strchr(path, '?') ? "&" : "?", x->o.data_key, enc) != 0) {
                free(enc);
                free(path);
                snprintf(err, errlen, "upload query too large");
                return -1;
            }
        }
    }

    size_t cookie_cap = x->o.data_in_cookie ? enc_cap + 4096 : 4096;
    char *cookie_buf = (char *)malloc(cookie_cap);
    if (!cookie_buf) {
        free(enc);
        free(path);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    cookie_jar cookies = { cookie_buf, 0, cookie_cap, 0 };

    head_reset(&x->up);
    int body_len = !non_body ? (int)len : -1;
    NK_LOGD("up> %s %s (%zu bytes)", x->o.method, path, len);
    head_add(&x->up, "%s %s HTTP/1.1\r\n", x->o.method, path);
    add_common_headers_opts(x->ob, &x->o, x->host, x->session, x->seq, &x->up, scheme_for_ob(x->ob),
                            path, 1, &cookies);

    if (enc && (x->o.data_in_header || x->o.data_in_cookie)) {
        size_t elen = strlen(enc);
        size_t chunk = (size_t)(x->ob->up_chunk > 0 ? x->ob->up_chunk : 4096);
        for (size_t i = 0, idx = 0; i < elen; i += chunk, idx++) {
            size_t n = elen - i < chunk ? elen - i : chunk;
            if (x->o.data_in_header)
                head_add(&x->up, "%s-%zu: %.*s\r\n", x->o.data_key, idx, (int)n, enc + i);
            else
                cookie_add(&cookies, "%s_%zu=%.*s", x->o.data_key, idx, (int)n, enc + i);
        }
    }
    free(enc);
    free(path);

    if (cookies.overflow) {
        free(cookie_buf);
        snprintf(err, errlen, "upload request cookies too large");
        return -1;
    }
    if (cookies.len > 0)
        head_add(&x->up, "Cookie: %.*s\r\n", (int)cookies.len, cookies.buf);
    free(cookie_buf);

    if (body_len >= 0)
        head_add(&x->up, "Content-Length: %d\r\n", body_len);
    head_add(&x->up, "Connection: keep-alive\r\n\r\n");

    if (x->up.head_overflow) {
        snprintf(err, errlen, "upload request headers too large");
        return -1;
    }
    x->last_post_ms = monotonic_ms();

    if (x->mux) {
        nk_h2mux_stream *us = nk_h2mux_open_head(x->mux, x->up.head, x->up.head_len,
                                                 body_len > 0, 1, err, errlen);
        if (!us)
            return -1;
        pthread_mutex_lock(&x->abort_lock);
        if (nk_is_stopped(&x->aborted)) {
            pthread_mutex_unlock(&x->abort_lock);
            nk_h2mux_close(us);
            snprintf(err, errlen, "xhttp: aborted");
            return -1;
        }
        x->up_mux[x->up_mux_count++] = us;
        pthread_mutex_unlock(&x->abort_lock);
        if (body_len > 0 && nk_h2mux_write_end(us, p, len, 1, err, errlen) < 0) {
            pthread_mutex_lock(&x->abort_lock);
            for (size_t j = 0; j < x->up_mux_count; j++) {
                if (x->up_mux[j] == us) {
                    memmove(&x->up_mux[j], &x->up_mux[j + 1],
                            (x->up_mux_count - j - 1) * sizeof(x->up_mux[0]));
                    x->up_mux_count--;
                    break;
                }
            }
            pthread_mutex_unlock(&x->abort_lock);
            nk_h2mux_close(us);
            return -1;
        }
        x->seq++;
        return 0;
    }

    for (int attempt = 0; attempt < 2; attempt++) {
        if (attempt == 1) {
            /* Preserve the built request head across reconnect. */
            char *saved_head = x->up.head;
            size_t saved_cap = x->up.head_cap;
            size_t saved_len = x->up.head_len;
            x->up.head = NULL;
            x->up.head_cap = x->up.head_len = 0;
            close_upload(x);
            if (nk_is_stopped(&x->aborted)) {
                free(saved_head);
                snprintf(err, errlen, "xhttp: aborted");
                return -1;
            }
            if (nk_hconn_open(&x->up, x->ob->addr, x->ob->port,
                              x->ob->security == NK_SEC_NONE ? NULL : &x->tls, x->h2, err,
                              errlen) < 0) {
                free(saved_head);
                return -1;
            }
            x->up.head = saved_head;
            x->up.head_cap = saved_cap;
            x->up.head_len = saved_len;
            x->up_open = 1;
            x->up.label = "up";
        }
        if (nk_hconn_send_head(&x->up, (char *)x->up.head, x->up.head_len, body_len > 0, err,
                               errlen) < 0) {
            if (attempt == 0 && up_reused)
                continue;
            goto fail;
        }
        if (body_len > 0) {
            if (nk_hconn_write(&x->up, p, len, err, errlen) < 0 ||
                nk_hconn_end_request(&x->up, err, errlen) < 0) {
                if (attempt == 0 && up_reused)
                    continue;
                goto fail;
            }
        }
        int status = nk_hconn_read_response(&x->up, err, errlen);
        if (status < 0) {
            if (attempt == 0 && up_reused)
                continue;
            goto fail;
        }
        if (status < 200 || status >= 300) {
            snprintf(err, errlen, "upload request: HTTP %d", status);
            goto fail;
        }
        break;
    }
    int drain_rc = nk_hconn_drain(&x->up);
    if (drain_rc != 0 || x->up.conn_close)
        close_upload(x);
    x->seq++;
    return 0;

fail:
    close_upload(x);
    return -1;
}
