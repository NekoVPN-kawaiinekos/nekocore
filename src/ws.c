/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <strings.h>
#include <sys/socket.h>

/* VLESS over WebSocket (RFC 6455) and HTTPUpgrade (raw stream after HTTP 101). */

struct nk_ws {
    const nk_outbound *ob;
    nk_tls_cfg tls;
    nk_hconn c;
    int open;
    int is_httpupgrade;
    pthread_mutex_t wlock;
    int wlock_init;
    /* WS frame reader state */
    uint64_t frame_left;
    int frame_masked;
    uint8_t frame_mask[4];
    size_t frame_pos;
    int ws_eof;
    /* scratch write buffer */
    uint8_t *wbuf;
    size_t wcap;
};

static int read_exact(nk_hconn *c, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = nk_hconn_read_body(c, buf + got, len - got);
        if (n <= 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

static void format_host(const char *host, char *out, size_t cap)
{
    struct in6_addr v6;
    const char *h = host && *host ? host : "";
    if (inet_pton(AF_INET6, h, &v6) == 1)
        snprintf(out, cap, "[%s]", h);
    else
        snprintf(out, cap, "%s", h);
}

static void clean_ws_path(const char *raw, char *out, size_t cap)
{
    const char *p = raw && *raw ? raw : "/";
    snprintf(out, cap, "%s%s", *p == '/' ? "" : "/", p);
    /* Strip Xray/sing-box ?ed=N or &ed=N early-data hint from HTTP path. */
    char *q = strchr(out, '?');
    if (!q)
        return;
    char *ed = strstr(q, "ed=");
    if (ed && (ed == q + 1 || ed[-1] == '&')) {
        char *end = strchr(ed, '&');
        if (end) {
            memmove(ed, end + 1, strlen(end + 1) + 1);
        } else if (ed == q + 1) {
            *q = '\0';
        } else {
            ed[-1] = '\0';
        }
    }
}

nk_ws *nk_ws_new(const nk_outbound *ob, const nk_tls_cfg *tls)
{
    nk_ws *w = (nk_ws *)calloc(1, sizeof(*w));
    if (!w)
        return NULL;
    w->ob = ob;
    w->tls = *tls;
    w->tls.alpn = "http/1.1";
    w->c.fd = -1;
    w->is_httpupgrade = ob->network == NK_NET_HTTPUPGRADE;
    if (pthread_mutex_init(&w->wlock, NULL) != 0) {
        free(w);
        return NULL;
    }
    w->wlock_init = 1;
    return w;
}

void nk_ws_free(nk_ws *w)
{
    if (!w)
        return;
    nk_hconn_close(&w->c);
    free(w->wbuf);
    if (w->wlock_init)
        pthread_mutex_destroy(&w->wlock);
    free(w);
}

int nk_ws_fd(const nk_ws *w)
{
    return w && w->open ? w->c.fd : -1;
}

int nk_ws_open(nk_ws *w, char *err, size_t errlen)
{
    const nk_tls_cfg *tcfg = w->ob->security == NK_SEC_NONE ? NULL : &w->tls;
    if (nk_hconn_open(&w->c, w->ob->addr, w->ob->port, tcfg, 0, err, errlen) < 0)
        return -1;
    w->open = 1;
    w->c.label = w->is_httpupgrade ? "httpupgrade" : "ws";

    char host[272], path[2048];
    const char *raw_host = w->ob->xp_host && *w->ob->xp_host ? w->ob->xp_host
                           : w->ob->sni && *w->ob->sni       ? w->ob->sni
                                                             : w->ob->addr;
    format_host(raw_host, host, sizeof(host));
    clean_ws_path(w->ob->xp_path, path, sizeof(path));

    char head[4096];
    int o = snprintf(head, sizeof(head),
                     "GET %s HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "Connection: Upgrade\r\n"
                     "Upgrade: websocket\r\n",
                     path, host);
    if (o < 0 || (size_t)o >= sizeof(head)) {
        snprintf(err, errlen, "upgrade request too large");
        return -1;
    }
    if (!w->is_httpupgrade) {
        uint8_t nonce[16];
        char key[32];
        nk_rand_bytes(nonce, sizeof(nonce));
        if (nk_base64_encode_std(nonce, sizeof(nonce), key, sizeof(key)) < 0) {
            snprintf(err, errlen, "ws key encode failed");
            return -1;
        }
        int n = snprintf(head + o, sizeof(head) - (size_t)o,
                         "Sec-WebSocket-Key: %s\r\n"
                         "Sec-WebSocket-Version: 13\r\n",
                         key);
        if (n < 0 || (size_t)(o + n) >= sizeof(head)) {
            snprintf(err, errlen, "upgrade request too large");
            return -1;
        }
        o += n;
    }
    for (size_t i = 0; i < w->ob->nheaders; i++) {
        const char *k = w->ob->headers[i].key;
        if (!strcasecmp(k, "Host") || !strcasecmp(k, "Connection") || !strcasecmp(k, "Upgrade") ||
            !strcasecmp(k, "Sec-WebSocket-Key") || !strcasecmp(k, "Sec-WebSocket-Version"))
            continue;
        int n = snprintf(head + o, sizeof(head) - (size_t)o, "%s: %s\r\n", k,
                         w->ob->headers[i].value);
        if (n < 0 || (size_t)(o + n) >= sizeof(head)) {
            snprintf(err, errlen, "upgrade request headers too large");
            return -1;
        }
        o += n;
    }
    if ((size_t)o + 2 >= sizeof(head)) {
        snprintf(err, errlen, "upgrade request too large");
        return -1;
    }
    head[o++] = '\r';
    head[o++] = '\n';

    if (nk_hconn_write(&w->c, head, (size_t)o, err, errlen) < 0)
        return -1;
    int status = nk_hconn_read_response(&w->c, err, errlen);
    if (status < 0)
        return -1;
    if (status != 101) {
        snprintf(err, errlen, "%s upgrade: HTTP %d", w->is_httpupgrade ? "httpupgrade" : "ws",
                 status);
        return -1;
    }
    /* Upgraded raw stream: never treat as chunked or length-bounded HTTP body. */
    w->c.chunked = 0;
    w->c.body_left = -1;
    return 0;
}

static int ws_send_frame(nk_ws *w, uint8_t opcode, const void *data, size_t len, char *err,
                         size_t errlen)
{
    pthread_mutex_lock(&w->wlock);
    size_t hlen = 2 + (len <= 125 ? 0 : (len <= 65535 ? 2 : 8)) + 4;
    size_t need = hlen + len;
    if (need > w->wcap) {
        size_t ncap = need < 4096 ? 4096 : need;
        uint8_t *nb = (uint8_t *)realloc(w->wbuf, ncap);
        if (!nb) {
            pthread_mutex_unlock(&w->wlock);
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        w->wbuf = nb;
        w->wcap = ncap;
    }
    uint8_t *p = w->wbuf;
    size_t o = 0;
    p[o++] = (uint8_t)(0x80u | (opcode & 0x0fu));
    if (len <= 125) {
        p[o++] = (uint8_t)(0x80u | len);
    } else if (len <= 65535) {
        p[o++] = 0x80u | 126u;
        p[o++] = (uint8_t)(len >> 8);
        p[o++] = (uint8_t)(len & 0xffu);
    } else {
        p[o++] = 0x80u | 127u;
        for (int i = 7; i >= 0; i--)
            p[o++] = (uint8_t)((uint64_t)len >> (i * 8));
    }
    uint8_t mask[4];
    nk_rand_bytes(mask, 4);
    memcpy(p + o, mask, 4);
    o += 4;
    const uint8_t *src = (const uint8_t *)data;
    for (size_t i = 0; i < len; i++)
        p[o + i] = src[i] ^ mask[i & 3u];
    int rc = nk_hconn_write(&w->c, p, o + len, err, errlen);
    pthread_mutex_unlock(&w->wlock);
    return rc;
}

int nk_ws_write(nk_ws *w, const void *data, size_t len, char *err, size_t errlen)
{
    if (!w || !w->open) {
        snprintf(err, errlen, "ws not open");
        return -1;
    }
    if (!len)
        return 0;
    if (w->is_httpupgrade) {
        pthread_mutex_lock(&w->wlock);
        int rc = nk_hconn_write(&w->c, data, len, err, errlen);
        pthread_mutex_unlock(&w->wlock);
        return rc;
    }
    return ws_send_frame(w, 0x02, data, len, err, errlen);
}

static ssize_t ws_read_payload(nk_ws *w, void *buf, size_t len)
{
    if (w->is_httpupgrade)
        return nk_hconn_read_body(&w->c, buf, len);

    for (;;) {
        if (w->frame_left > 0) {
            size_t want = (uint64_t)len < w->frame_left ? len : (size_t)w->frame_left;
            ssize_t n = nk_hconn_read_body(&w->c, buf, want);
            if (n <= 0)
                return n;
            if (w->frame_masked) {
                uint8_t *b = (uint8_t *)buf;
                for (ssize_t i = 0; i < n; i++)
                    b[i] ^= w->frame_mask[(w->frame_pos + (size_t)i) & 3u];
                w->frame_pos += (size_t)n;
            }
            w->frame_left -= (uint64_t)n;
            return n;
        }
        if (w->ws_eof)
            return 0;

        uint8_t hdr[2];
        if (read_exact(&w->c, hdr, 2) != 0) {
            w->ws_eof = 1;
            return 0;
        }
        uint8_t opcode = hdr[0] & 0x0fu;
        int masked = (hdr[1] & 0x80u) != 0;
        uint64_t plen = hdr[1] & 0x7fu;
        if (plen == 126) {
            uint8_t ext[2];
            if (read_exact(&w->c, ext, 2) != 0)
                return -1;
            plen = ((uint64_t)ext[0] << 8) | ext[1];
        } else if (plen == 127) {
            uint8_t ext[8];
            if (read_exact(&w->c, ext, 8) != 0)
                return -1;
            plen = 0;
            for (int i = 0; i < 8; i++)
                plen = (plen << 8) | ext[i];
        }
        uint8_t mask[4] = { 0 };
        if (masked && read_exact(&w->c, mask, 4) != 0)
            return -1;

        if (opcode == 0x08) { /* CLOSE */
            w->ws_eof = 1;
            return 0;
        }
        if (opcode == 0x09 || opcode == 0x0a) { /* PING / PONG */
            if (plen > 125)
                return -1;
            uint8_t ctrl[128];
            if (plen && read_exact(&w->c, ctrl, (size_t)plen) != 0)
                return -1;
            if (masked) {
                for (size_t i = 0; i < (size_t)plen; i++)
                    ctrl[i] ^= mask[i & 3u];
            }
            if (opcode == 0x09) {
                char err[64];
                (void)ws_send_frame(w, 0x0a, ctrl, (size_t)plen, err, sizeof(err));
            }
            continue;
        }
        /* Data frame (binary, text, continuation) */
        w->frame_left = plen;
        w->frame_masked = masked;
        memcpy(w->frame_mask, mask, 4);
        w->frame_pos = 0;
    }
}

int nk_ws_begin_down(nk_ws *w, char *err, size_t errlen)
{
    /* Read VLESS response header: [version(1)][addon_len(1)][addon(addon_len)] */
    uint8_t hdr[2];
    size_t got = 0;
    while (got < 2) {
        ssize_t n = ws_read_payload(w, hdr + got, 2 - got);
        if (n <= 0) {
            snprintf(err, errlen, "vless: empty response");
            return -1;
        }
        got += (size_t)n;
    }
    if (hdr[0] != 0) {
        snprintf(err, errlen, "vless: unexpected response version %u", hdr[0]);
        return -1;
    }
    size_t skip = hdr[1];
    uint8_t tmp[256];
    while (skip > 0) {
        ssize_t n = ws_read_payload(w, tmp, skip < sizeof(tmp) ? skip : sizeof(tmp));
        if (n <= 0) {
            snprintf(err, errlen, "vless: truncated response");
            return -1;
        }
        skip -= (size_t)n;
    }
    return 0;
}

ssize_t nk_ws_read(nk_ws *w, void *buf, size_t len)
{
    if (!w || !w->open)
        return -1;
    return ws_read_payload(w, buf, len);
}
