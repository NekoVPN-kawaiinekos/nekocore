/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

#define UDP_MAX_SESS 16
#define UDP_ASSEMBLY 8192
#if defined(__linux__) && (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
#include <sys/uio.h>
/* An association can receive full-size 8 KiB messages. Bound its memory
 * separately from the shared, MTU-sized Hy2 receive batch. */
#define UDP_BATCH 4
#endif

typedef struct udp_ctx udp_ctx;

typedef struct {
    udp_ctx *ctx;
    char host[256];
    int port;
    struct sockaddr_storage client;
    socklen_t clientlen;
    nk_link *xh;
    int direct_fd;
    pthread_t down;
    int down_started;
    int stop;
    unsigned long used;
    uint8_t hdr[320];
    size_t hlen;
    int sent_header;
} udp_sess;

struct udp_ctx {
    nk_udp_kind kind;
    nk_traffic *traffic;
    int tcp_fd;
    int udp_fd;
    char fixed_host[256];
    int fixed_port;
    const nk_outbound *ob;
    nk_tls_cfg tls;
    int h2;
    const nk_router *router;
    const char *in_tag;
    volatile int *stop;
    udp_sess sess[UDP_MAX_SESS];
    unsigned long tick;
    uint8_t *ubuf;
};

static void send_reply(udp_sess *s, const uint8_t *data, size_t len)
{
    udp_ctx *c = s->ctx;
    if (len > UDP_ASSEMBLY)
        return;
    if (c->kind == NK_UDP_DNS) {
        if (sendto(c->udp_fd, data, len, 0, (struct sockaddr *)&s->client, s->clientlen) >= 0)
            nk_count(c->traffic, 1, len);
        return;
    }
    uint8_t out[UDP_ASSEMBLY + 300];
    size_t o = 0;
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 0;
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, s->host, &v4) == 1) {
        out[o++] = 1;
        memcpy(out + o, &v4, 4);
        o += 4;
    } else if (inet_pton(AF_INET6, s->host, &v6) == 1) {
        out[o++] = 4;
        memcpy(out + o, &v6, 16);
        o += 16;
    } else {
        size_t h = strlen(s->host);
        if (h > 255)
            return;
        out[o++] = 3;
        out[o++] = (uint8_t)h;
        memcpy(out + o, s->host, h);
        o += h;
    }
    out[o++] = (uint8_t)(s->port >> 8);
    out[o++] = (uint8_t)s->port;
    memcpy(out + o, data, len);
    o += len;
    if (sendto(c->udp_fd, out, o, 0, (struct sockaddr *)&s->client, s->clientlen) >= 0)
        nk_count(c->traffic, 1, len);
}

static void *udp_down_main(void *arg)
{
    udp_sess *s = (udp_sess *)arg;
    char err[256];
    uint8_t tmp[4096];
    uint8_t pkt[UDP_ASSEMBLY];
    uint8_t lenbuf[2];
    size_t lenhave = 0, need = 0, phave = 0;

    if (nk_link_begin_down(s->xh, err, sizeof(err)) != 0) {
        if (!nk_is_stopped(&s->stop))
            NK_LOGW("udp down: %s", err);
        goto out;
    }
    while (!nk_is_stopped(&s->stop)) {
        ssize_t n = nk_link_read(s->xh, tmp, sizeof(tmp));
        if (n <= 0)
            break;
        for (ssize_t i = 0; i < n; i++) {
            uint8_t b = tmp[i];
            if (need == 0) {
                lenbuf[lenhave++] = b;
                if (lenhave == 2) {
                    need = ((size_t)lenbuf[0] << 8) | lenbuf[1];
                    lenhave = 0;
                }
            } else {
                if (need <= sizeof(pkt))
                    pkt[phave] = b;
                phave++;
                if (phave == need) {
                    send_reply(s, pkt, phave);
                    phave = 0;
                    need = 0;
                }
            }
        }
    }
out:
    nk_set_stopped(&s->stop);
    return NULL;
}

static void *udp_direct_down_main(void *arg)
{
    udp_sess *s = (udp_sess *)arg;
    uint8_t pkt[UDP_ASSEMBLY];
    while (!nk_is_stopped(&s->stop)) {
        struct pollfd pf = { s->direct_fd, POLLIN, 0 };
        int pr = poll(&pf, 1, 500);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pr == 0)
            continue;
        ssize_t n = recv(s->direct_fd, pkt, sizeof(pkt), 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            break;
        }
        if (n == 0)
            break;
        send_reply(s, pkt, (size_t)n);
    }
    nk_set_stopped(&s->stop);
    return NULL;
}

static void sess_stop(udp_sess *s)
{
    if (!s || (!s->xh && s->direct_fd < 0))
        return;
    nk_set_stopped(&s->stop);
    if (s->xh)
        nk_link_abort(s->xh);
    if (s->direct_fd >= 0)
        shutdown(s->direct_fd, SHUT_RDWR);
    if (s->down_started)
        pthread_join(s->down, NULL);
    if (s->xh)
        nk_link_free(s->xh);
    if (s->direct_fd >= 0)
        close(s->direct_fd);
    memset(s, 0, sizeof(*s));
    s->direct_fd = -1;
}

static int sess_start(udp_ctx *c, udp_sess *s, const char *host, int port, int direct,
                      const struct sockaddr_storage *src, socklen_t srclen)
{
    memset(s, 0, sizeof(*s));
    s->direct_fd = -1;
    s->ctx = c;
    s->client = *src;
    s->clientlen = srclen;
    snprintf(s->host, sizeof(s->host), "%s", host);
    s->port = port;
    if (direct) {
        s->direct_fd = nk_udp_connect(host, port);
        if (s->direct_fd < 0)
            return -1;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 96 * 1024);
        int rc = pthread_create(&s->down, &attr, udp_direct_down_main, s);
        pthread_attr_destroy(&attr);
        if (rc != 0)
            goto fail;
        s->down_started = 1;
        s->used = ++c->tick;
        return 0;
    }
    s->xh = nk_link_new(c->ob, &c->tls, c->h2);
    if (!s->xh)
        return -1;
    char err[256];
    if (nk_link_open(s->xh, host, port, 1, s->hdr, &s->hlen, err, sizeof(err))) {
        NK_LOGW("udp: %s", err);
        goto fail;
    }
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 96 * 1024);
    int rc = pthread_create(&s->down, &attr, udp_down_main, s);
    pthread_attr_destroy(&attr);
    if (rc != 0)
        goto fail;
    s->down_started = 1;
    s->used = ++c->tick;
    return 0;

fail:
    if (s->xh)
        nk_link_free(s->xh);
    if (s->direct_fd >= 0)
        close(s->direct_fd);
    memset(s, 0, sizeof(*s));
    s->direct_fd = -1;
    return -1;
}

static int same_addr(const struct sockaddr_storage *a, const struct sockaddr_storage *b)
{
    if (a->ss_family != b->ss_family)
        return 0;
    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)a;
        const struct sockaddr_in *y = (const struct sockaddr_in *)b;
        return x->sin_addr.s_addr == y->sin_addr.s_addr && x->sin_port == y->sin_port;
    }
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;
        return !memcmp(&x->sin6_addr, &y->sin6_addr, 16) && x->sin6_port == y->sin6_port;
    }
    return 0;
}

static int same_ip(const struct sockaddr_storage *a, const struct sockaddr_storage *b)
{
    if (a->ss_family != b->ss_family)
        return 0;
    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)a;
        const struct sockaddr_in *y = (const struct sockaddr_in *)b;
        return x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;
        return !memcmp(&x->sin6_addr, &y->sin6_addr, 16);
    }
    return 0;
}

static udp_sess *sess_get(udp_ctx *c, const char *host, int port, int direct,
                          const struct sockaddr_storage *src, socklen_t srclen)
{
    udp_sess *s = NULL;
    for (int i = 0; i < UDP_MAX_SESS; i++) {
        udp_sess *cur = &c->sess[i];
        int active = (cur->xh != NULL || cur->direct_fd >= 0);
        if (!active || nk_is_stopped(&cur->stop)) {
            s = cur;
            s->used = 0;
        } else if (same_addr(&cur->client, src) && cur->port == port &&
                   ((cur->direct_fd >= 0) == (direct != 0)) && !strcmp(cur->host, host)) {
            cur->used = ++c->tick;
            return cur;
        } else if (!s || cur->used < s->used) {
            s = cur;
        }
    }
    sess_stop(s);
    return sess_start(c, s, host, port, direct, src, srclen) == 0 ? s : NULL;
}

static void sess_reap_dead(udp_ctx *c)
{
    for (int i = 0; i < UDP_MAX_SESS; i++) {
        udp_sess *cur = &c->sess[i];
        if ((cur->xh || cur->direct_fd >= 0) && nk_is_stopped(&cur->stop))
            sess_stop(cur);
    }
}

static int parse_udp_packet(const uint8_t *p, size_t n, char host[256], int *port,
                            const uint8_t **data, size_t *dlen)
{
    if (n < 4)
        return -1;
    if (p[2] != 0)
        return -1; /* fragmentation unsupported */
    size_t o = 3;
    int atyp = p[o++];
    if (atyp == 1) {
        if (o + 4 > n)
            return -1;
        snprintf(host, 256, "%u.%u.%u.%u", p[o], p[o + 1], p[o + 2], p[o + 3]);
        o += 4;
    } else if (atyp == 3) {
        if (o + 1 > n)
            return -1;
        size_t l = p[o++];
        if (l == 0 || o + l > n)
            return -1;
        for (size_t i = 0; i < l; i++) {
            uint8_t ch = p[o + i];
            if (ch <= 0x20 || ch >= 0x7f || ch == '/' || ch == '\\')
                return -1;
        }
        memcpy(host, p + o, l);
        host[l] = '\0';
        o += l;
    } else if (atyp == 4) {
        if (o + 16 > n)
            return -1;
        inet_ntop(AF_INET6, p + o, host, 256);
        o += 16;
    } else {
        return -1;
    }
    if (o + 2 > n)
        return -1;
    *port = (p[o] << 8) | p[o + 1];
    if (*port <= 0)
        return -1;
    o += 2;
    *data = p + o;
    *dlen = n - o;
    return 0;
}

static int loop(udp_ctx *c, char *err, size_t errlen)
{
    uint8_t pkt[UDP_ASSEMBLY];
    struct sockaddr_storage peer;
    socklen_t pl = sizeof(peer);
    int have_peer = c->tcp_fd >= 0 && getpeername(c->tcp_fd, (struct sockaddr *)&peer, &pl) == 0;
    if (c->kind == NK_UDP_SOCKS && !have_peer) {
        snprintf(err, errlen, "udp: cannot determine control peer");
        return -1;
    }
    struct sockaddr_storage locked_client;
    int has_locked_client = 0;
#ifdef UDP_BATCH
    struct mmsghdr msgs[UDP_BATCH] = {0};
    struct sockaddr_storage sources[UDP_BATCH] = {0};
    struct iovec vec[UDP_BATCH];
    const char *single = getenv("NEKOCORE_UDP_SINGLE");
    uint8_t *batch = single && !strcmp(single, "1") ? NULL : malloc(UDP_BATCH * UDP_ASSEMBLY);
    int queued = 0, pos = 0;
#endif

    for (;;) {
        if (c->stop && __atomic_load_n(c->stop, __ATOMIC_ACQUIRE))
            break;
        struct pollfd pf[2];
        int nf = 0;
        int tcp_idx = -1, udp_idx = -1;
        if (c->tcp_fd >= 0) {
            tcp_idx = nf;
            pf[nf].fd = c->tcp_fd;
            pf[nf].events = POLLIN;
            pf[nf].revents = 0;
            nf++;
        }
        udp_idx = nf;
        pf[nf].fd = c->udp_fd;
        pf[nf].events = POLLIN;
        pf[nf].revents = 0;
        nf++;
        int r;
#ifdef UDP_BATCH
        if (pos < queued) {
            pf[udp_idx].revents = POLLIN;
            r = 1;
        } else
#endif
            r = poll(pf, (nfds_t)nf, 500);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r == 0) {
            sess_reap_dead(c);
            continue;
        }
        if (tcp_idx >= 0 && pf[tcp_idx].revents) {
            uint8_t tmp[64];
            ssize_t n = recv(c->tcp_fd, tmp, sizeof(tmp), 0);
            if (n <= 0)
                break;
        }
        if (pf[udp_idx].revents) {
            struct sockaddr_storage src = {0};
            socklen_t sl = sizeof(src);
            ssize_t n;
            const uint8_t *packet = pkt;
#ifdef UDP_BATCH
            if (batch && pos == queued) {
                for (int i = 0; i < UDP_BATCH; ++i) {
                    vec[i] = (struct iovec){batch + i * UDP_ASSEMBLY, UDP_ASSEMBLY};
                    msgs[i].msg_hdr.msg_iov = &vec[i];
                    msgs[i].msg_hdr.msg_iovlen = 1;
                    msgs[i].msg_hdr.msg_name = &sources[i];
                    msgs[i].msg_hdr.msg_namelen = sizeof(sources[i]);
                }
                int got = recvmmsg(c->udp_fd, msgs, UDP_BATCH, MSG_DONTWAIT, NULL);
                if (got < 0 && (errno == ENOSYS || errno == EPERM)) {
                    free(batch);
                    batch = NULL;
                } else if (got <= 0) {
                    continue;
                } else {
                    queued = got;
                    pos = 0;
                }
            }
            if (batch) {
                int i = pos++;
                if (msgs[i].msg_hdr.msg_flags & MSG_TRUNC)
                    continue;
                packet = vec[i].iov_base;
                n = msgs[i].msg_len;
                sl = msgs[i].msg_hdr.msg_namelen;
                src = sources[i];
            } else
#endif
                n = recvfrom(c->udp_fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&src, &sl);
            if (n <= 0)
                continue;
            char host[256];
            int port = 0;
            const uint8_t *data = NULL;
            size_t dlen = 0;
            if (c->kind == NK_UDP_DNS) {
                snprintf(host, sizeof(host), "%s", c->fixed_host);
                port = c->fixed_port;
                data = packet;
                dlen = (size_t)n;
            } else {
                if (!same_ip(&peer, &src)) {
                    NK_LOGW("udp: datagram from unexpected source");
                    continue;
                }
                if (has_locked_client && !same_addr(&locked_client, &src)) {
                    NK_LOGW("udp: datagram from unexpected client port");
                    continue;
                }
                if (parse_udp_packet(packet, (size_t)n, host, &port, &data, &dlen) != 0)
                    continue;
                if (!has_locked_client) {
                    locked_client = src;
                    has_locked_client = 1;
                }
            }
            int direct = 0;
            if (nk_router_has_rules(c->router)) {
                const char *match_ip = nk_ip_is_literal(host) ? host : NULL;
                int action = nk_router_match(c->router, c->in_tag, 1, host, match_ip, port);
                if (action == NK_ROUTE_BLOCK)
                    continue;
                if (action == NK_ROUTE_DIRECT)
                    direct = 1;
            }
            udp_sess *s = sess_get(c, host, port, direct, &src, sl);
            if (!s)
                continue;
            if (direct) {
                ssize_t wn = send(s->direct_fd, data, dlen, NK_MSG_NOSIGNAL);
                if (wn >= 0)
                    nk_count(c->traffic, 0, (size_t)wn);
                else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                    sess_stop(s);
            } else {
                if (nk_link_post_udp(s->xh, c->ubuf, s->hdr, s->sent_header ? 0 : s->hlen, data, dlen))
                    sess_stop(s);
                else {
                    nk_count(c->traffic, 0, dlen);
                    s->sent_header = 1;
                }
            }
        }
    }
#ifdef UDP_BATCH
    free(batch);
#endif
    for (int i = 0; i < UDP_MAX_SESS; i++)
        sess_stop(&c->sess[i]);
    (void)err;
    (void)errlen;
    return 0;
}

int nk_udp_relay(nk_udp_kind kind, int tcp_fd, int udp_fd, const char *fixed_host,
                 int fixed_port, const nk_outbound *ob, const nk_tls_cfg *tls, int h2,
                 const nk_router *router, const char *in_tag, volatile int *stop, nk_traffic *traffic,
                 char *err, size_t errlen)
{
    udp_ctx c;
    memset(&c, 0, sizeof(c));
    for (int i = 0; i < UDP_MAX_SESS; i++)
        c.sess[i].direct_fd = -1;
    c.kind = kind;
    c.traffic = traffic;
    c.tcp_fd = tcp_fd;
    c.udp_fd = udp_fd;
    c.ob = ob;
    c.tls = *tls;
    c.h2 = h2;
    c.router = router;
    c.in_tag = in_tag;
    c.stop = stop;
    if (fixed_host)
        snprintf(c.fixed_host, sizeof(c.fixed_host), "%s", fixed_host);
    c.fixed_port = fixed_port;

    if (kind == NK_UDP_SOCKS) {
        struct sockaddr_storage local;
        socklen_t ll = sizeof(local);
        if (getsockname(tcp_fd, (struct sockaddr *)&local, &ll) != 0) {
            snprintf(err, errlen, "udp: getsockname failed");
            return -1;
        }
        if (local.ss_family == AF_INET)
            ((struct sockaddr_in *)&local)->sin_port = 0;
        else
            ((struct sockaddr_in6 *)&local)->sin6_port = 0;
        c.udp_fd = socket(local.ss_family, SOCK_DGRAM, 0);
        if (c.udp_fd < 0 || bind(c.udp_fd, (struct sockaddr *)&local, ll) != 0) {
            snprintf(err, errlen, "udp: bind failed: %s", strerror(errno));
            if (c.udp_fd >= 0)
                close(c.udp_fd);
            return -1;
        }
        ll = sizeof(local);
        getsockname(c.udp_fd, (struct sockaddr *)&local, &ll);
        char bhost[64] = "0.0.0.0";
        int bport = 0;
        if (local.ss_family == AF_INET) {
            struct sockaddr_in *in = (struct sockaddr_in *)&local;
            inet_ntop(AF_INET, &in->sin_addr, bhost, sizeof(bhost));
            bport = ntohs(in->sin_port);
        } else {
            struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&local;
            inet_ntop(AF_INET6, &in6->sin6_addr, bhost, sizeof(bhost));
            bport = ntohs(in6->sin6_port);
        }
        if (nk_socks5_reply(tcp_fd, 0, bhost, bport, err, errlen) != 0) {
            close(c.udp_fd);
            return -1;
        }
    }

    nk_xhttp_opts xo;
    nk_xhttp_resolve(ob, &xo);
    c.ubuf = (uint8_t *)malloc((size_t)xo.post_size);
    if (!c.ubuf) {
        snprintf(err, errlen, "udp: out of memory");
        if (kind == NK_UDP_SOCKS)
            close(c.udp_fd);
        return -1;
    }
    int rc = loop(&c, err, errlen);
    free(c.ubuf);
    if (kind == NK_UDP_SOCKS)
        close(c.udp_fd);
    return rc;
}
