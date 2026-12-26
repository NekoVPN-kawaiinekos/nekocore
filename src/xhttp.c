#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

struct nk_xhttp {
    const nk_outbound *ob;
    nk_xhttp_opts o;
    nk_tls_cfg tls;
    char session[64];
    char host[256];
    nk_hconn up;
    int up_open;
    nk_hconn down;
    int down_open;
    int seq;
    int h2;
    size_t head_cap;
    uint64_t last_post_ms;
};

/* ------------------------------------------------------------------ */
/* option resolution                                                   */
/* ------------------------------------------------------------------ */

static const char *or_default(const char *v, const char *def)
{
    return v && *v ? v : def;
}

void nk_xhttp_resolve(const nk_outbound *ob, nk_xhttp_opts *o)
{
    memset(o, 0, sizeof(*o));

    const char *mode = ob->xp_mode;
    if (!mode || !*mode || !strcmp(mode, "auto")) {
        if (ob->security == NK_SEC_REALITY)
            o->mode = NK_MODE_STREAM_ONE;
        else
            o->mode = NK_MODE_PACKET_UP;
    } else if (!strcmp(mode, "stream-one")) {
        o->mode = NK_MODE_STREAM_ONE;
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

    const char *placement = or_default(ob->up_placement, "auto");
    if (!strcasecmp(placement, "header"))
        o->data_in_header = 1;
    else if (!strcasecmp(placement, "cookie"))
        o->data_in_cookie = 1;
    o->data_key = or_default(ob->up_key, o->data_in_cookie ? "x_data" : "X-Data");

    int max_post = ob->sc_max_post > 0 ? ob->sc_max_post : 1000000;
    if (o->data_in_header || o->data_in_cookie) {
        int chunk = ob->up_chunk > 0 ? ob->up_chunk : 4096;
        o->post_size = max_post < chunk ? max_post : chunk;
    } else if (o->mode == NK_MODE_STREAM_ONE) {
        o->post_size = max_post < 16384 ? max_post : 16384;
    } else {
        o->post_size = max_post < 131072 ? max_post : 131072;
    }
    if (o->post_size < 512)
        o->post_size = 512;

    o->min_interval_ms = ob->sc_min_ms > 0 ? ob->sc_min_ms : 30;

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

static void make_padding_opts(const nk_xhttp_opts *o, char *out, size_t cap)
{
    int n = nk_range_rand(o->pad_from, o->pad_to);
    if (n < 0)
        n = 0;
    if ((size_t)n + 1 > cap)
        n = (int)cap - 1;
    memset(out, 'X', (size_t)n);
    out[n] = '\0';
}

static void add_padding_opts(const nk_xhttp_opts *o, const char *host, nk_hconn *c, char *path,
                             size_t pathcap, const char *scheme)
{
    char pad[2048];
    make_padding_opts(o, pad, sizeof(pad));
    if (!o->pad_obfs) {
        /* default: x_padding in the Referer query */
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
    } else if (!strcmp(place, "query")) {
        size_t n = strlen(path);
        snprintf(path + n, pathcap - n, "%s%s=%s", strchr(path, '?') ? "&" : "?", o->pad_key,
                 pad);
    } else if (!strcmp(place, "cookie")) {
        head_add(c, "Cookie: %s=%s\r\n", o->pad_key, pad);
    }
}

/* Builds the request path with session/seq in path or query. */
static void build_path(nk_xhttp *x, int with_seq, char *out, size_t cap)
{
    const char *base = x->o.path && *x->o.path ? x->o.path : "/";
    const char *q = strchr(base, '?');
    size_t plen = q ? (size_t)(q - base) : strlen(base);
    size_t o = 0;

    o += (size_t)snprintf(out + o, cap - o, "%.*s", (int)plen, base);
    int need_path = !strcmp(x->o.sess_placement, "path") ||
                    (with_seq && !strcmp(x->o.seq_placement, "path"));
    if (need_path && o && out[o - 1] != '/')
        o += (size_t)snprintf(out + o, cap - o, "/");
    if (!strcmp(x->o.sess_placement, "path"))
        o += (size_t)snprintf(out + o, cap - o, "%s", x->session);
    if (with_seq && !strcmp(x->o.seq_placement, "path")) {
        if (o && out[o - 1] != '/')
            o += (size_t)snprintf(out + o, cap - o, "/");
        o += (size_t)snprintf(out + o, cap - o, "%d", x->seq);
    }

    if (q)
        o += (size_t)snprintf(out + o, cap - o, "?%s", q + 1);
    const char *sep = strchr(out, '?') ? "&" : "?";
    if (!strcmp(x->o.sess_placement, "query")) {
        o += (size_t)snprintf(out + o, cap - o, "%s%s=%s", sep, x->o.sess_key, x->session);
        sep = "&";
    }
    if (with_seq && !strcmp(x->o.seq_placement, "query"))
        o += (size_t)snprintf(out + o, cap - o, "%s%s=%d", sep, x->o.seq_key, x->seq);
}

static void add_padding(nk_xhttp *x, nk_hconn *c, char *path, size_t pathcap, const char *scheme)
{
    add_padding_opts(&x->o, x->host, c, path, pathcap, scheme);
}

static void add_common_headers(nk_xhttp *x, nk_hconn *c, const char *scheme, char *path,
                               size_t pathcap, int with_seq)
{
    head_add(c, "Host: %s\r\n", x->host);
    if (x->ob->nheaders) {
        for (size_t i = 0; i < x->ob->nheaders; i++)
            head_add(c, "%s: %s\r\n", x->ob->headers[i].key, x->ob->headers[i].value);
    }
    add_padding(x, c, path, pathcap, scheme);

    if (!strcmp(x->o.sess_placement, "header"))
        head_add(c, "%s: %s\r\n", x->o.sess_key, x->session);
    else if (!strcmp(x->o.sess_placement, "cookie"))
        head_add(c, "Cookie: %s=%s\r\n", x->o.sess_key, x->session);
    if (with_seq) {
        if (!strcmp(x->o.seq_placement, "header"))
            head_add(c, "%s: %d\r\n", x->o.seq_key, x->seq);
        else if (!strcmp(x->o.seq_placement, "cookie"))
            head_add(c, "Cookie: %s=%d\r\n", x->o.seq_key, x->seq);
    }
}

/* ------------------------------------------------------------------ */
/* lifecycle                                                           */
/* ------------------------------------------------------------------ */

nk_xhttp *nk_xhttp_new(const nk_outbound *ob, const nk_tls_cfg *tls, int h2)
{
    nk_xhttp *x = (nk_xhttp *)calloc(1, sizeof(*x));
    if (!x)
        return NULL;
    x->ob = ob;
    x->tls = *tls;
    x->h2 = h2;
    x->up.fd = -1;
    x->down.fd = -1;
    nk_xhttp_resolve(ob, &x->o);
    struct in6_addr literal;
    const char *host = x->o.host ? x->o.host : "";
    if (inet_pton(AF_INET6, host, &literal) == 1)
        snprintf(x->host, sizeof(x->host), "[%s]", host);
    else
        snprintf(x->host, sizeof(x->host), "%s", host);
    if (x->o.mode == NK_MODE_PACKET_UP)
        nk_uuid_generate(x->session);

    x->head_cap = (x->o.data_in_header || x->o.data_in_cookie)
                      ? (size_t)x->o.post_size * 4 / 3 + 8192
                      : 8192;
    return x;
}

void nk_xhttp_free(nk_xhttp *x)
{
    if (!x)
        return;
    nk_hconn_close(&x->up);
    nk_hconn_close(&x->down);
    free(x);
}

int nk_xhttp_packet_size(const nk_xhttp *x)
{
    return x->o.post_size;
}

static const char *scheme_for(const nk_xhttp *x)
{
    return x->ob->security == NK_SEC_NONE ? "http" : "https";
}

int nk_xhttp_build_stream_one_head(const nk_outbound *ob, const nk_xhttp_opts *o, const char *host,
                                   char *buf, size_t cap, size_t *out_len, char *err,
                                   size_t errlen)
{
    nk_hconn tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.head = buf;
    tmp.head_cap = cap;

    const char *base = o->path;
    size_t plen = strcspn(base, "?");
    int slash = (!strcmp(o->sess_placement, "path") || !strcmp(o->seq_placement, "path")) &&
                plen && base[plen - 1] != '/';
    char path[2048];
    if (strlen(base) + 2 >= sizeof(path)) {
        snprintf(err, errlen, "stream path too long");
        return -1;
    }
    snprintf(path, sizeof(path), "%s%.*s%s%s", *base == '/' ? "" : "/", (int)plen, base,
             slash ? "/" : "", base + plen);
    head_reset(&tmp);
    int query_padding = o->pad_obfs && !strcmp(o->pad_placement, "query");
    if (query_padding)
        add_padding_opts(o, host, &tmp, path, sizeof(path), "https");
    head_add(&tmp, "%s %s HTTP/1.1\r\n", o->method, path);
    head_add(&tmp, "Host: %s\r\n", host);
    for (size_t i = 0; i < ob->nheaders; i++)
        head_add(&tmp, "%s: %s\r\n", ob->headers[i].key, ob->headers[i].value);
    if (!query_padding)
        add_padding_opts(o, host, &tmp, path, sizeof(path), "https");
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

/* Xray's stream-one carries both directions in the same HTTP/2 request.
 * The stream has neither a session ID nor a per-packet sequence number. */
static int open_stream_one(nk_xhttp *x, char *err, size_t errlen)
{
    nk_hconn *c = &x->down;
    if (!x->h2 || x->ob->security != NK_SEC_REALITY || nk_h2_enable_duplex(c)) {
        snprintf(err, errlen, "cannot start duplex REALITY stream");
        return -1;
    }
    if (nk_xhttp_build_stream_one_head(x->ob, &x->o, x->host, c->head, c->head_cap, &c->head_len,
                                       err, errlen) != 0)
        return -1;
    int rc = nk_hconn_send_head(c, c->head, c->head_len, 1, err, errlen);
    /* There will be no further request headers for this connection. */
    free(c->head);
    c->head = NULL;
    free(c->h2_hpack);
    c->h2_hpack = NULL;
    c->h2_hpack_cap = 0;
    return rc;
}

int nk_xhttp_open_down(nk_xhttp *x, char *err, size_t errlen)
{
    if (nk_hconn_open(&x->down, x->ob->addr, x->ob->port,
                      x->ob->security == NK_SEC_NONE ? NULL : &x->tls, x->h2, err, errlen) < 0)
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
    char path[2048];
    build_path(x, 0, path, sizeof(path));
    head_reset(&x->down);
    NK_LOGD("down> GET %s", path);
    head_add(&x->down, "GET %s HTTP/1.1\r\n", path);
    add_common_headers(x, &x->down, scheme_for(x), path, sizeof(path), 0);
    head_add(&x->down, "Connection: keep-alive\r\n\r\n");
    if (x->down.head_overflow) {
        snprintf(err, errlen, "download request headers too large");
        return -1;
    }
    /* A CDN can buffer the response headers until the first uplink packet.
     * The TUN and UDP loops need to be free to send that packet. */
    return nk_hconn_send_head(&x->down, x->down.head, x->down.head_len, 0, err, errlen);
}

int nk_xhttp_begin_down(nk_xhttp *x, char *err, size_t errlen)
{
    int status = nk_hconn_read_response(&x->down, err, errlen);
    if (status < 0)
        return -1;
    if (status != 200) {
        snprintf(err, errlen, "download request: HTTP %d", status);
        return -1;
    }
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
    return nk_hconn_read_body(&x->down, buf, len);
}

int nk_xhttp_post(nk_xhttp *x, const void *data, size_t len, char *err, size_t errlen)
{
    if (x->o.mode == NK_MODE_STREAM_ONE)
        return nk_hconn_write(&x->down, data, len, err, errlen);
    const uint8_t *p = (const uint8_t *)data;

    if (!x->up_open) {
        if (nk_hconn_open(&x->up, x->ob->addr, x->ob->port,
                          x->ob->security == NK_SEC_NONE ? NULL : &x->tls, x->h2, err, errlen) < 0)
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

    char path[2048];
    build_path(x, 1, path, sizeof(path));

    head_reset(&x->up);
    int body_len = (!x->o.data_in_header && !x->o.data_in_cookie) ? (int)len : -1;
    NK_LOGD("up> %s %s (%zu bytes)", x->o.method, path, len);
    head_add(&x->up, "%s %s HTTP/1.1\r\n", x->o.method, path);
    add_common_headers(x, &x->up, scheme_for(x), path, sizeof(path), 1);

    if (x->o.data_in_header || x->o.data_in_cookie) {
        char *enc = (char *)malloc(len * 4 / 3 + 8);
        if (!enc) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        b64url(p, len, enc);
        size_t elen = strlen(enc);
        size_t chunk = (size_t)(x->ob->up_chunk > 0 ? x->ob->up_chunk : 4096);
        for (size_t i = 0, idx = 0; i < elen; i += chunk, idx++) {
            size_t n = elen - i < chunk ? elen - i : chunk;
            if (x->o.data_in_header)
                head_add(&x->up, "%s-%zu: %.*s\r\n", x->o.data_key, idx, (int)n, enc + i);
            else
                head_add(&x->up, "Cookie: %s_%zu=%.*s\r\n", x->o.data_key, idx, (int)n, enc + i);
        }
        free(enc);
    }
    if (body_len >= 0)
        head_add(&x->up, "Content-Length: %d\r\n", body_len);
    head_add(&x->up, "Connection: keep-alive\r\n\r\n");

    if (x->up.head_overflow) {
        snprintf(err, errlen, "upload request headers too large");
        return -1;
    }
    if (x->seq > 0 && x->o.min_interval_ms > 0) {
        uint64_t now = monotonic_ms();
        uint64_t elapsed = now >= x->last_post_ms ? now - x->last_post_ms : 0;
        if (elapsed < (uint64_t)x->o.min_interval_ms)
            usleep((useconds_t)((uint64_t)x->o.min_interval_ms - elapsed) * 1000u);
    }
    x->last_post_ms = monotonic_ms();

    if (nk_hconn_send_head(&x->up, (char *)x->up.head, x->up.head_len, body_len > 0, err,
                           errlen) < 0)
        goto fail;
    if (body_len > 0) {
        if (nk_hconn_write(&x->up, p, len, err, errlen) < 0)
            goto fail;
        if (nk_hconn_end_request(&x->up, err, errlen) < 0)
            goto fail;
    }

    int status = nk_hconn_read_response(&x->up, err, errlen);
    if (status < 0)
        goto fail;
    nk_hconn_drain(&x->up);
    if (status != 200) {
        snprintf(err, errlen, "upload request: HTTP %d", status);
        goto fail;
    }
    if (x->up.conn_close) {
        nk_hconn_close(&x->up);
        x->up_open = 0;
    }
    x->seq++;
    return 0;

fail:
    nk_hconn_close(&x->up);
    x->up_open = 0;
    return -1;
}
