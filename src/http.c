/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define NK_HCONN_RBUF 8192
#define NK_HCONN_DRAIN_MAX (1024u * 1024u)

static char *find_ci(const char *hay, const char *needle)
{
    size_t n = strlen(needle);
    for (const char *p = hay; *p; p++)
        if (!strncasecmp(p, needle, n))
            return (char *)p;
    return NULL;
}

static int open_stream(nk_hconn *c, const char *host, int port, const nk_tls_cfg *tls, int h2,
                       char *err, size_t errlen)
{
    memset(c, 0, sizeof(*c));
    c->fd = -1;
    c->body_left = -1;
    snprintf(c->host, sizeof(c->host), "%s", host);

    for (int attempt = 0; attempt < 2; attempt++) {
        int fd = nk_tcp_connect_http(host, port, 10000, err, errlen);
        if (fd < 0)
            return -1;
        if (tls && tls->tcp_window_clamp > 0)
            nk_set_tcp_window_clamp(fd, tls->tcp_window_clamp);
        c->fd = fd;
        /* Bound TLS / HTTP2 handshake against stalled middleboxes, then clear. */
        struct timeval hs_tv = { 10, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &hs_tv, sizeof(hs_tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &hs_tv, sizeof(hs_tv));
        if (tls) {
            int ech_retry = 0;
            c->tls = nk_tls_connect_ex(fd, tls, &ech_retry, err, errlen);
            if (!c->tls) {
                close(fd);
                c->fd = -1;
                if (ech_retry && attempt == 0)
                    continue;
                return -1;
            }
        }
        break;
    }
    int fd = c->fd;
    if (h2 && nk_h2_init(c, err, errlen) < 0) {
        nk_hconn_close(c);
        return -1;
    }
    struct timeval no_tv = { 0, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &no_tv, sizeof(no_tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &no_tv, sizeof(no_tv));
    return 0;
}

int nk_hconn_open_raw(nk_hconn *c, const char *host, int port, const nk_tls_cfg *tls,
                      char *err, size_t errlen)
{
    return open_stream(c, host, port, tls, 0, err, errlen);
}

int nk_hconn_open(nk_hconn *c, const char *host, int port, const nk_tls_cfg *tls, int h2,
                  char *err, size_t errlen)
{
    int rc = open_stream(c, host, port, tls, h2, err, errlen);
    if (rc < 0 || h2)
        return rc;
    c->rbuf = (unsigned char *)malloc(NK_HCONN_RBUF);
    if (!c->rbuf) {
        snprintf(err, errlen, "out of memory");
        nk_hconn_close(c);
        return -1;
    }
    c->rcap = NK_HCONN_RBUF;
    return 0;
}

void nk_hconn_close(nk_hconn *c)
{
    if (!c)
        return;
    nk_h2_free_duplex(c);
    if (c->tls) {
        nk_tls_close(c->tls);
        c->tls = NULL;
    }
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    free(c->rbuf);
    c->rbuf = NULL;
    free(c->head);
    c->head = NULL;
    c->head_cap = c->head_len = 0;
    free(c->h2_frame);
    c->h2_frame = NULL;
    c->h2_frame_cap = c->h2_frame_len = c->h2_frame_off = 0;
    free(c->h2_hpack);
    c->h2_hpack = NULL;
    c->h2_hpack_cap = 0;
    free(c->h2_wbuf);
    c->h2_wbuf = NULL;
    c->h2_wbuf_cap = 0;
    c->rpos = c->rlen = c->rcap = 0;
}

/* Only check between requests, after draining the previous response. */
int nk_hconn_reusable(const nk_hconn *c)
{
    if (c->fd < 0 || c->eof || c->conn_close)
        return 0;
    struct pollfd pfd = { .fd = c->fd };
#ifdef POLLRDHUP
    /* A FIN can sit behind unread GOAWAY or TLS close records. Ordinary
     * HTTP/2 control frames alone are no reason to reconnect. */
    pfd.events = POLLRDHUP;
#else
    /* Without a half-close event, conservatively retire readable sockets. */
    pfd.events = POLLIN;
#endif
    int rc;
    do {
        rc = poll(&pfd, 1, 0);
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
}

static ssize_t sock_read_once(nk_hconn *c, void *buf, size_t len)
{
    if (c->tls)
        return nk_tls_read(c->tls, buf, len);
    ssize_t n;
    do {
        n = recv(c->fd, buf, len, 0);
    } while (n < 0 && errno == EINTR);
    return n;
}

static ssize_t raw_read(nk_hconn *c, void *buf, size_t len)
{
    if (c->rpos < c->rlen) {
        size_t n = c->rlen - c->rpos;
        if (n > len)
            n = len;
        memcpy(buf, c->rbuf + c->rpos, n);
        c->rpos += n;
        return (ssize_t)n;
    }
    if (c->eof)
        return 0;
    if (c->rbuf && len < c->rcap) {
        ssize_t n = sock_read_once(c, c->rbuf, c->rcap);
        if (n == 0)
            c->eof = 1;
        if (n <= 0)
            return n;
        c->rpos = 0;
        c->rlen = (size_t)n;
        size_t take = (size_t)n < len ? (size_t)n : len;
        memcpy(buf, c->rbuf, take);
        c->rpos = take;
        return (ssize_t)take;
    }
    ssize_t n = sock_read_once(c, buf, len);
    if (n == 0)
        c->eof = 1;
    return n;
}

int nk_hconn_write(nk_hconn *c, const void *buf, size_t len, char *err, size_t errlen)
{
    if (c->h2)
        return nk_h2_send_data(c, buf, len, err, errlen);
    const unsigned char *p = (const unsigned char *)buf;
    while (len) {
        ssize_t n = c->tls ? nk_tls_write(c->tls, p, len) : send(c->fd, p, len, NK_MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            snprintf(err, errlen, "write: %s", strerror(errno));
            return -1;
        }
        if (n == 0) {
            snprintf(err, errlen, "write: connection closed");
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int nk_hconn_printf(nk_hconn *c, char *err, size_t errlen, const char *fmt, ...)
{
    char stack[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(stack, sizeof(stack), fmt, ap);
    va_end(ap);
    if (n < 0)
        return -1;
    if ((size_t)n < sizeof(stack))
        return nk_hconn_write(c, stack, (size_t)n, err, errlen);
    char *heap = (char *)malloc((size_t)n + 1);
    if (!heap) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    va_start(ap, fmt);
    vsnprintf(heap, (size_t)n + 1, fmt, ap);
    va_end(ap);
    int rc = nk_hconn_write(c, heap, (size_t)n, err, errlen);
    free(heap);
    return rc;
}

int nk_hconn_send_head(nk_hconn *c, const char *head, size_t len, int has_body, char *err,
                       size_t errlen)
{
    if (c->h2)
        return nk_h2_send_head(c, head, len, has_body, err, errlen);
    return nk_hconn_write(c, head, len, err, errlen);
}

int nk_hconn_end_request(nk_hconn *c, char *err, size_t errlen)
{
    if (c->h2)
        return nk_h2_end_stream(c, err, errlen);
    return 0;
}

static int get_byte(nk_hconn *c)
{
    unsigned char b;
    if (raw_read(c, &b, 1) != 1)
        return -1;
    return b;
}

static int get_line(nk_hconn *c, char *line, size_t cap)
{
    size_t o = 0;
    for (;;) {
        int b = get_byte(c);
        if (b < 0)
            return -1;
        if (b == '\n') {
            while (o && line[o - 1] == '\r')
                o--;
            line[o] = '\0';
            return (int)o;
        }
        if (o + 1 < cap)
            line[o++] = (char)b;
        else
            return -1;
    }
}

static int parse_nonneg_ll(const char *s, int base, long long *out)
{
    while (*s == ' ' || *s == '\t')
        s++;
    if (!*s || *s == '+' || *s == '-')
        return -1;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(s, &end, base);
    if (errno == ERANGE || !end || end == s || v < 0)
        return -1;
    while (*end == ' ' || *end == '\t')
        end++;
    if (*end != '\0')
        return -1;
    *out = v;
    return 0;
}

int nk_hconn_read_response(nk_hconn *c, char *err, size_t errlen)
{
    if (c->h2)
        return nk_h2_read_response(c, err, errlen);
    return nk_http1_response(c, NULL, err, errlen);
}

int nk_http1_response(nk_hconn *c, FILE *headers, char *err, size_t errlen)
{
    char line[4096];
    int status = 0;
    for (unsigned interim = 0;; interim++) {
        if (get_line(c, line, sizeof(line)) < 0) {
            snprintf(err, errlen, "read status line failed");
            return -1;
        }
        if (sscanf(line, "HTTP/%*d.%*d %d", &status) != 1 || status < 100 || status > 999) {
            snprintf(err, errlen, "bad status line: %.64s", line);
            return -1;
        }
        /* 101 hands the socket to WS/HTTPUpgrade. Keep other 1xx blocks
         * out of the body parser and Lite's subscription header pipe. */
        if (status == 101 || status >= 200)
            break;
        if (interim >= 8) {
            snprintf(err, errlen, "too many informational responses");
            return -1;
        }
        for (unsigned lines = 0;; lines++) {
            int n = get_line(c, line, sizeof(line));
            if (n < 0 || lines > 128) {
                snprintf(err, errlen, "invalid informational headers");
                return -1;
            }
            if (!n)
                break;
        }
    }
    c->status = status;
    c->ws_accept[0] = '\0';
    c->hdr_upgrade_ws = 0;
    c->hdr_conn_upgrade = 0;
    if (headers) {
        /* Private pipe to Lite: big-endian status, length-prefixed header
         * lines, then a zero length and the decoded HTTP body. */
        fputc(status >> 8, headers);
        fputc(status & 255, headers);
    }
    c->chunked = 0;
    c->body_left = -1;
    c->chunk_done = 0;
    c->chunk_left = 0;
    c->chunk_need_crlf = 0;
    int seen_cl = 0;
    /* HTTP/1.0 proxies close by default. Don't reuse their upload socket
     * for the next chunk of the same VLESS frame. */
    int http10 = !strncmp(line, "HTTP/1.0 ", 9);
    int keep_alive = 0;
    c->conn_close = 0;

    for (;;) {
        int len = get_line(c, line, sizeof(line));
        if (len < 0) {
            snprintf(err, errlen, "read headers failed");
            return -1;
        }
        if (headers) {
            fputc(len >> 8, headers);
            fputc(len & 255, headers);
            if (fwrite(line, 1, (size_t)len, headers) != (size_t)len)
                return -1;
        }
        if (!line[0])
            break;
        if (!strncasecmp(line, "Transfer-Encoding:", 18)) {
            if (find_ci(line + 18, "chunked"))
                c->chunked = 1;
        } else if (!strncasecmp(line, "Content-Length:", 15)) {
            long long cl = 0;
            if (parse_nonneg_ll(line + 15, 10, &cl) != 0) {
                snprintf(err, errlen, "invalid Content-Length");
                return -1;
            }
            if (seen_cl && c->body_left != cl) {
                snprintf(err, errlen, "conflicting Content-Length");
                return -1;
            }
            c->body_left = cl;
            seen_cl = 1;
        } else if (!strncasecmp(line, "Connection:", 11)) {
            if (find_ci(line + 11, "keep-alive"))
                keep_alive = 1;
            if (find_ci(line + 11, "close"))
                c->conn_close = 1;
            if (find_ci(line + 11, "upgrade"))
                c->hdr_conn_upgrade = 1;
        } else if (!strncasecmp(line, "Upgrade:", 8)) {
            if (find_ci(line + 8, "websocket"))
                c->hdr_upgrade_ws = 1;
        } else if (!strncasecmp(line, "Sec-WebSocket-Accept:", 21)) {
            const char *v = line + 21;
            while (*v == ' ' || *v == '\t')
                v++;
            size_t vl = strlen(v);
            while (vl && (v[vl - 1] == ' ' || v[vl - 1] == '\t'))
                vl--;
            if (vl < sizeof(c->ws_accept)) {
                memcpy(c->ws_accept, v, vl);
                c->ws_accept[vl] = '\0';
            }
        } else if (!strncasecmp(line, "Location:", 9)) {
            const char *v = line + 9;
            while (*v == ' ')
                v++;
            snprintf(c->location, sizeof(c->location), "%.*s", (int)(sizeof(c->location) - 1), v);
        }
    }
    if (status == 204 || status == 304) {
        c->body_left = 0;
        c->chunked = 0;
    }
    if ((http10 && !keep_alive) || (!c->chunked && c->body_left < 0))
        c->conn_close = 1;
    NK_LOGD("%s: http %d chunked=%d body_left=%lld close=%d", c->label ? c->label : "http",
            status, c->chunked, c->body_left, c->conn_close);
    return status;
}

ssize_t nk_hconn_read_body(nk_hconn *c, void *buf, size_t len)
{
    if (c->h2)
        return nk_h2_read_body(c, buf, len);
    if (c->chunked) {
        for (;;) {
            if (c->chunk_done)
                return 0;
            if (c->chunk_left == 0) {
                if (c->chunk_need_crlf) {
                    int b1 = get_byte(c);
                    int b2 = get_byte(c);
                    if (b1 != '\r' || b2 != '\n')
                        return -1;
                    c->chunk_need_crlf = 0;
                }
                char line[128];
                if (get_line(c, line, sizeof(line)) < 0)
                    return -1;
                char *semi = strchr(line, ';');
                if (semi)
                    *semi = '\0';
                long long n = 0;
                if (parse_nonneg_ll(line, 16, &n) != 0)
                    return -1;
                if (n == 0) {
                    /* trailers: read until empty line; error on truncation/overflow */
                    for (;;) {
                        int tl = get_line(c, line, sizeof(line));
                        if (tl < 0)
                            return -1;
                        if (tl == 0)
                            break;
                    }
                    c->chunk_done = 1;
                    return 0;
                }
                c->chunk_left = n;
            }
            size_t want = len;
            if ((long long)want > c->chunk_left)
                want = (size_t)c->chunk_left;
            ssize_t n = raw_read(c, buf, want);
            if (n <= 0)
                return -1;
            c->chunk_left -= n;
            if (c->chunk_left == 0)
                c->chunk_need_crlf = 1;
            return n;
        }
    }

    if (c->body_left > 0) {
        size_t want = len;
        if ((long long)want > c->body_left)
            want = (size_t)c->body_left;
        ssize_t n = raw_read(c, buf, want);
        if (n <= 0)
            return -1;
        c->body_left -= n;
        return n;
    }
    if (c->body_left == 0)
        return 0;
    /* read until EOF */
    return raw_read(c, buf, len);
}

int nk_hconn_drain(nk_hconn *c)
{
    if (c->h2)
        return nk_h2_drain(c);
    if (!c->chunked && c->body_left > (long long)NK_HCONN_DRAIN_MAX) {
        c->conn_close = 1;
        return -1;
    }
    unsigned char tmp[1024];
    size_t drained = 0;
    for (;;) {
        ssize_t n = nk_hconn_read_body(c, tmp, sizeof(tmp));
        if (n == 0)
            return 0;
        if (n < 0) {
            c->conn_close = 1;
            return -1;
        }
        drained += (size_t)n;
        if (drained > NK_HCONN_DRAIN_MAX) {
            c->conn_close = 1;
            return -1;
        }
    }
}
