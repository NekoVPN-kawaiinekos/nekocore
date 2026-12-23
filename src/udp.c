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

typedef struct udp_ctx udp_ctx;

typedef struct {
    udp_ctx *ctx;
    char host[256];
    int port;
    struct sockaddr_storage client;
    socklen_t clientlen;
    int have_client;
    nk_xhttp *xh;
    pthread_t down;
    int down_started;
    volatile int stop;
    unsigned long used;
    uint8_t hdr[320];
    size_t hlen;
    int sent_header;
} udp_sess;

struct udp_ctx {
    nk_udp_kind kind;
    int tcp_fd;
    int udp_fd;
    struct sockaddr_storage client;
    socklen_t clientlen;
    int have_client;
    char fixed_host[256];
    int fixed_port;
    const nk_outbound *ob;
    nk_tls_cfg tls;
    int h2;
    volatile int *stop;
    udp_sess sess[UDP_MAX_SESS];
    int nsess;
    unsigned long tick;
    uint8_t *ubuf;
    int post_size;
};

static void send_reply(udp_sess *s, const uint8_t *data, size_t len)
{
    udp_ctx *c = s->ctx;
    if (len > UDP_ASSEMBLY)
        return;
    if (c->kind == NK_UDP_DNS) {
        if (s->have_client)
            sendto(c->udp_fd, data, len, 0, (struct sockaddr *)&s->client, s->clientlen);
        return;
    }
    if (!c->have_client)
        return;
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
    sendto(c->udp_fd, out, o, 0, (struct sockaddr *)&c->client, c->clientlen);
}

static void *udp_down_main(void *arg)
{
    udp_sess *s = (udp_sess *)arg;
    char err[256];
    uint8_t tmp[4096];
    uint8_t pkt[UDP_ASSEMBLY];
    uint8_t lenbuf[2];
    size_t lenhave = 0, need = 0, phave = 0;

    if (nk_xhttp_begin_down(s->xh, err, sizeof(err)) != 0) {
        if (!s->stop)
            NK_LOGW("udp down: %s", err);
        goto out;
    }
    while (!s->stop) {
        ssize_t n = nk_xhttp_read(s->xh, tmp, sizeof(tmp));
        if (n <= 0)
            break;
        for (ssize_t i = 0; i < n; i++) {
            uint8_t b = tmp[i];
            if (need == 0) {
                lenbuf[lenhave++] = b;
                if (lenhave == 2) {
                    need = ((size_t)lenbuf[0] << 8) | lenbuf[1];
                    lenhave = 0;
                    if (need == 0 || need > UDP_ASSEMBLY)
                        need = 0;
                }
            } else {
                pkt[phave++] = b;
                if (phave == need) {
                    send_reply(s, pkt, phave);
                    phave = 0;
                    need = 0;
                }
            }
        }
    }
out:
    s->stop = 1;
    return NULL;
}

static void sess_stop(udp_sess *s)
{
    if (!s || !s->xh)
        return;
    s->stop = 1;
    int fd = nk_xhttp_down_fd(s->xh);
    if (fd >= 0)
        shutdown(fd, SHUT_RDWR);
    if (s->down_started)
        pthread_join(s->down, NULL);
    nk_xhttp_free(s->xh);
    memset(s, 0, sizeof(*s));
}

static int sess_start(udp_ctx *c, udp_sess *s, const char *host, int port)
{
    memset(s, 0, sizeof(*s));
    s->ctx = c;
    snprintf(s->host, sizeof(s->host), "%s", host);
    s->port = port;
    s->xh = nk_xhttp_new(c->ob, &c->tls, c->h2);
    if (!s->xh)
        return -1;
    uint8_t uuid[16];
    if (nk_uuid_parse(c->ob->uuid, uuid) != 0)
        goto fail;
    s->hlen = nk_vless_build_request(s->hdr, sizeof(s->hdr), uuid, 2, host, port);
    if (!s->hlen)
        goto fail;
    char err[256];
    if (nk_xhttp_open_down(s->xh, err, sizeof(err)) != 0) {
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
    c->nsess++;
    return 0;

fail:
    nk_xhttp_free(s->xh);
    memset(s, 0, sizeof(*s));
    return -1;
}

static int sess_send(udp_ctx *c, udp_sess *s, const uint8_t *data, size_t len)
{
    size_t overhead = 2 + (s->sent_header ? 0 : s->hlen);
    if (len + overhead > (size_t)c->post_size)
        return -1;
    size_t o = 0;
    uint8_t *p = c->ubuf;
    if (!s->sent_header) {
        memcpy(p, s->hdr, s->hlen);
        o += s->hlen;
    }
    p[o++] = (uint8_t)(len >> 8);
    p[o++] = (uint8_t)len;
    memcpy(p + o, data, len);
    o += len;
    char err[256];
    if (nk_xhttp_post(s->xh, p, o, err, sizeof(err)) != 0) {
        NK_LOGW("udp up: %s", err);
        return -1;
    }
    s->sent_header = 1;
    return 0;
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

static udp_sess *sess_get(udp_ctx *c, const char *host, int port,
                          const struct sockaddr_storage *src)
{
    for (int i = 0; i < c->nsess; i++) {
        udp_sess *s = &c->sess[i];
        if (!s->xh || s->stop)
            continue;
        if (c->kind == NK_UDP_DNS) {
            if (s->have_client && same_addr(&s->client, src)) {
                s->used = ++c->tick;
                return s;
            }
        } else if (s->port == port && !strcmp(s->host, host)) {
            s->used = ++c->tick;
            return s;
        }
    }
    if (c->nsess >= UDP_MAX_SESS) {
        NK_LOGW("udp: too many sessions");
        return NULL;
    }
    udp_sess *s = &c->sess[c->nsess];
    if (sess_start(c, s, host, port) != 0)
        return NULL;
    if (c->kind == NK_UDP_DNS) {
        s->client = *src;
        s->clientlen = sizeof(*src);
        s->have_client = 1;
    }
    return s;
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

    for (;;) {
        if (c->stop && *c->stop)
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
        int r = poll(pf, (nfds_t)nf, 500);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r == 0)
            continue;
        if (tcp_idx >= 0 && pf[tcp_idx].revents) {
            uint8_t tmp[64];
            ssize_t n = recv(c->tcp_fd, tmp, sizeof(tmp), 0);
            if (n <= 0)
                break;
        }
        if (pf[udp_idx].revents) {
            struct sockaddr_storage src;
            socklen_t sl = sizeof(src);
            ssize_t n = recvfrom(c->udp_fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&src, &sl);
            if (n <= 0)
                continue;
            char host[256];
            int port = 0;
            const uint8_t *data = NULL;
            size_t dlen = 0;
            if (c->kind == NK_UDP_DNS) {
                snprintf(host, sizeof(host), "%s", c->fixed_host);
                port = c->fixed_port;
                data = pkt;
                dlen = (size_t)n;
            } else {
                if (have_peer && !same_ip(&peer, &src)) {
                    NK_LOGW("udp: datagram from unexpected source");
                    continue;
                }
                if (parse_udp_packet(pkt, (size_t)n, host, &port, &data, &dlen) != 0)
                    continue;
                c->client = src;
                c->clientlen = sl;
                c->have_client = 1;
            }
            udp_sess *s = sess_get(c, host, port, &src);
            if (s)
                sess_send(c, s, data, dlen);
        }
    }
    for (int i = 0; i < c->nsess; i++)
        sess_stop(&c->sess[i]);
    (void)err;
    (void)errlen;
    return 0;
}

int nk_udp_relay(nk_udp_kind kind, int tcp_fd, int udp_fd, const char *fixed_host,
                 int fixed_port, const nk_outbound *ob, const nk_tls_cfg *tls, int h2,
                 volatile int *stop, char *err, size_t errlen)
{
    udp_ctx c;
    memset(&c, 0, sizeof(c));
    c.kind = kind;
    c.tcp_fd = tcp_fd;
    c.udp_fd = udp_fd;
    c.ob = ob;
    c.tls = *tls;
    c.h2 = h2;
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
    c.post_size = xo.post_size;
    c.ubuf = (uint8_t *)malloc((size_t)c.post_size + 320);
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
