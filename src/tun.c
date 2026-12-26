/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/ip4.h"
#include "lwip/ip6.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"

/* TUN inbound: lwIP terminates TCP from the TUN fd and bridges each
 * connection to a VLESS/XHTTP or Hysteria 2 session; UDP is forwarded
 * directly through outbound sessions and replies are written back as IP
 * packets. All blocking network I/O (connect, TLS/REALITY handshake,
 * uploads, downloads) runs off the main TUN/lwIP loop on per-flow workers
 * so one slow handshake or upload never stalls other flows. */

#define TUN_MAX_TCP 64
#define TUN_MAX_UDP 32
#define TCP_RING_LOW (32 * 1024)
#define TCP_RING_NORM (128 * 1024)
#define TUN_MTU 1500
#define TUN_READ_BATCH 64
#define UDP_Q_SLOTS 8

unsigned int nk_lwip_rand(void)
{
    return nk_rand32();
}

u32_t sys_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u32_t)((uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u);
}

typedef struct tun_ctx tun_ctx;

typedef struct tcp_sess {
    tun_ctx *ctx;
    struct tcp_pcb *pcb;
    char host[IPADDR_STRLEN_MAX];
    uint16_t port;

    nk_link *xh;
    int direct_fd;
    pthread_t up;
    pthread_t down;
    int up_started;
    int down_started;
    int stop;
    int worker_done;

    uint8_t *rx_ring;
    size_t rx_cap, rx_read, rx_write;
    uint8_t *tx_ring;
    size_t tx_cap, tx_read, tx_write;
    size_t tx_ack_pending;
    int tx_eof;

    pthread_mutex_t lock;
    pthread_cond_t rx_cond;
    pthread_cond_t tx_cond;
    int mono_clock;
    int dead;
    struct tcp_sess *next;
} tcp_sess;

typedef struct {
    uint8_t data[UDP_Q_SLOTS][TUN_MTU];
    uint16_t len[UDP_Q_SLOTS];
    unsigned head, tail, count;
} udp_queue;

typedef struct {
    tun_ctx *ctx;
    ip_addr_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    char host[IPADDR_STRLEN_MAX];

    nk_link *xh;
    int direct_fd;
    pthread_t up;
    pthread_t down;
    int up_started;
    int down_started;
    int active;
    int stop;
    int worker_done;

    udp_queue *txq;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    unsigned long used;
    uint32_t last_activity;
} udp_flow;

struct tun_ctx {
    int tun_fd;
    int wake_pipe[2];
    int wake_pending;
    volatile int *stop;
    const nk_outbound *ob;
    nk_tls_cfg tls;
    int h2;
    const nk_router *router;
    const char *tun_tag;
    int post_size;
    size_t tcp_ring_size;
    struct netif netif;

    struct tcp_pcb *listener;
    tcp_sess *sessions;
    int nsessions, max_tcp, max_udp;

    udp_flow flows[TUN_MAX_UDP];
    unsigned long tick;
};

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

static void wake(tun_ctx *c)
{
    if (c->wake_pipe[1] >= 0 && __atomic_exchange_n(&c->wake_pending, 1, __ATOMIC_ACQ_REL) == 0) {
        char b = 1;
        ssize_t ignored = write(c->wake_pipe[1], &b, 1);
        (void)ignored;
    }
}

static void drain_wake(tun_ctx *c)
{
    char tmp[64];
    while (read(c->wake_pipe[0], tmp, sizeof(tmp)) > 0)
        ;
}

static int tun_write_packet(int fd, const void *buf, size_t len)
{
    for (int tries = 0; tries < 4; tries++) {
        ssize_t w = write(fd, buf, len);
        if (w == (ssize_t)len)
            return 0;
        if (w < 0 && errno == EINTR)
            continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = { fd, POLLOUT, 0 };
            if (poll(&pfd, 1, 20) > 0)
                continue;
        }
        return -1;
    }
    return -1;
}

static uint32_t csum_add(uint32_t sum, const void *data, size_t n)
{
    const uint8_t *p = (const uint8_t *)data;
    while (n > 1) {
        sum += (uint32_t)((p[0] << 8) | p[1]);
        p += 2;
        n -= 2;
    }
    if (n)
        sum += (uint32_t)p[0] << 8;
    return sum;
}

static uint16_t csum_fold(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

/* The reader places the datagram directly after the reserved headers.
 * Swap endpoints for the return path. Both pseudo-headers reduce to the
 * address pair, the protocol number and the (non-jumbo) UDP length. */
static void udp_reply(udp_flow *f, uint8_t *pkt, size_t iplen, size_t len)
{
    const uint16_t ulen = (uint16_t)(8 + len);
    uint8_t *udp = pkt + iplen;
    uint32_t sum = IP_PROTO_UDP + ulen;
    memset(pkt, 0, iplen);
    if (iplen == IP6_HLEN) {
        pkt[0] = 0x60;
        put16(pkt + 4, ulen);
        pkt[6] = IP_PROTO_UDP;
        pkt[7] = 64;
        memcpy(pkt + 8, ip_2_ip6(&f->dst_ip)->addr, 16);
        memcpy(pkt + 24, ip_2_ip6(&f->src_ip)->addr, 16);
        sum = csum_add(sum, pkt + 8, 32);
    } else {
        pkt[0] = 0x45;
        put16(pkt + 2, (uint16_t)(iplen + ulen));
        put16(pkt + 4, (uint16_t)nk_rand32());
        pkt[8] = 64;
        pkt[9] = IP_PROTO_UDP;
        memcpy(pkt + 12, &ip_2_ip4(&f->dst_ip)->addr, 4);
        memcpy(pkt + 16, &ip_2_ip4(&f->src_ip)->addr, 4);
        put16(pkt + 10, csum_fold(csum_add(0, pkt, iplen)));
        sum = csum_add(sum, pkt + 12, 8);
    }
    put16(udp, f->dst_port);
    put16(udp + 2, f->src_port);
    put16(udp + 4, ulen);
    put16(udp + 6, 0);
    uint16_t check = csum_fold(csum_add(sum, udp, ulen));
    put16(udp + 6, check ? check : 0xffff);
    __atomic_store_n(&f->last_activity, sys_now(), __ATOMIC_RELAXED);
    tun_write_packet(f->ctx->tun_fd, pkt, iplen + ulen);
}

/* ------------------------------------------------------------------ */
/* UDP flows (async open + upload + download off TUN thread)           */
/* ------------------------------------------------------------------ */

static void *udp_down_main(void *arg)
{
    udp_flow *f = (udp_flow *)arg;
    tun_ctx *c = f->ctx;
    char err[256];
    uint8_t tmp[4096];
    uint8_t pkt[TUN_MTU];
    const size_t iplen = IP_IS_V6(&f->src_ip) ? IP6_HLEN : IP_HLEN;
    const size_t max_payload = c->netif.mtu - iplen - 8;
    uint8_t lenbuf[2];
    size_t lenhave = 0, need = 0, phave = 0;

    NK_LOGD("tun udp down begin");
    if (nk_link_begin_down(f->xh, err, sizeof(err)) != 0) {
        if (!nk_is_stopped(&f->stop))
            NK_LOGW("tun udp down: %s", err);
        goto out;
    }
    NK_LOGD("tun udp down ready");
    while (!nk_is_stopped(&f->stop)) {
        ssize_t n = nk_link_read(f->xh, tmp, sizeof(tmp));
        NK_LOGD("tun udp down read %zd", n);
        if (n <= 0)
            break;
        size_t pos = 0;
        while (pos < (size_t)n) {
            if (lenhave < 2) {
                lenbuf[lenhave++] = tmp[pos++];
                if (lenhave < 2)
                    continue;
                need = get16(lenbuf);
            }
            /* Consume even oversized frames in full to stay aligned. */
            size_t take = (size_t)n - pos;
            if (take > need - phave)
                take = need - phave;
            if (need <= max_payload)
                memcpy(pkt + iplen + 8 + phave, tmp + pos, take);
            phave += take;
            pos += take;
            if (phave == need) {
                if (need <= max_payload)
                    udp_reply(f, pkt, iplen, need);
                lenhave = phave = 0;
            }
        }
    }
out:
    nk_set_stopped(&f->stop);
    pthread_mutex_lock(&f->lock);
    pthread_cond_broadcast(&f->cond);
    pthread_mutex_unlock(&f->lock);
    wake(c);
    return NULL;
}

static void *udp_direct_down_main(void *arg)
{
    udp_flow *f = (udp_flow *)arg;
    tun_ctx *c = f->ctx;
    uint8_t pkt[TUN_MTU];
    const size_t iplen = IP_IS_V6(&f->src_ip) ? IP6_HLEN : IP_HLEN;
    const size_t max_payload = c->netif.mtu - iplen - 8;

    while (!nk_is_stopped(&f->stop)) {
        struct pollfd pf = { f->direct_fd, POLLIN, 0 };
        int pr = poll(&pf, 1, 500);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pr == 0)
            continue;
        ssize_t n = recv(f->direct_fd, pkt + iplen + 8, max_payload, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            break;
        }
        if (n == 0)
            break;
        udp_reply(f, pkt, iplen, (size_t)n);
    }
    nk_set_stopped(&f->stop);
    pthread_mutex_lock(&f->lock);
    pthread_cond_broadcast(&f->cond);
    pthread_mutex_unlock(&f->lock);
    wake(c);
    return NULL;
}

static void *udp_up_main(void *arg)
{
    udp_flow *f = (udp_flow *)arg;
    tun_ctx *c = f->ctx;
    char err[256];
    uint8_t hdr[320];
    size_t hlen = 0;
    int sent_header = 0;
    uint8_t ubuf[TUN_MTU + 320 + 4];
    uint8_t dgram[TUN_MTU];

    if (nk_router_has_rules(c->router)) {
        const char *tag = (c->tun_tag && *c->tun_tag) ? c->tun_tag : "tun-in";
        int action = nk_router_match(c->router, tag, 1, NULL, f->host, f->dst_port);
        if (action == NK_ROUTE_BLOCK)
            goto done;
        if (action == NK_ROUTE_DIRECT) {
            int dfd = nk_udp_connect(f->host, f->dst_port);
            if (dfd < 0)
                goto done;
            pthread_mutex_lock(&f->lock);
            f->direct_fd = dfd;
            pthread_mutex_unlock(&f->lock);
            pthread_attr_t dattr;
            pthread_attr_init(&dattr);
            pthread_attr_setstacksize(&dattr, 96 * 1024);
            int drc = pthread_create(&f->down, &dattr, udp_direct_down_main, f);
            pthread_attr_destroy(&dattr);
            if (drc == 0) {
                f->down_started = 1;
                while (!nk_is_stopped(&f->stop)) {
                    pthread_mutex_lock(&f->lock);
                    while (!nk_is_stopped(&f->stop) && f->txq->count == 0)
                        pthread_cond_wait(&f->cond, &f->lock);
                    if (nk_is_stopped(&f->stop)) {
                        pthread_mutex_unlock(&f->lock);
                        break;
                    }
                    size_t len = f->txq->len[f->txq->head];
                    memcpy(dgram, f->txq->data[f->txq->head], len);
                    f->txq->head = (f->txq->head + 1) % UDP_Q_SLOTS;
                    f->txq->count--;
                    pthread_mutex_unlock(&f->lock);
                    ssize_t wn = send(dfd, dgram, len, NK_MSG_NOSIGNAL);
                    if (wn < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                        break;
                    __atomic_store_n(&f->last_activity, sys_now(), __ATOMIC_RELAXED);
                }
                nk_set_stopped(&f->stop);
                shutdown(dfd, SHUT_RDWR);
                pthread_join(f->down, NULL);
                f->down_started = 0;
            }
            pthread_mutex_lock(&f->lock);
            f->direct_fd = -1;
            pthread_mutex_unlock(&f->lock);
            close(dfd);
            goto done;
        }
    }

    nk_link *xh = nk_link_new(c->ob, &c->tls, c->h2);
    if (!xh)
        goto done;
    if (nk_link_open(xh, f->host, f->dst_port, 1, hdr, &hlen, err, sizeof(err))) {
        if (!nk_is_stopped(&f->stop))
            NK_LOGW("tun udp: %s", err);
        nk_link_free(xh);
        goto done;
    }

    pthread_mutex_lock(&f->lock);
    if (nk_is_stopped(&f->stop)) {
        pthread_mutex_unlock(&f->lock);
        nk_link_free(xh);
        goto done;
    }
    f->xh = xh;
    pthread_mutex_unlock(&f->lock);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 96 * 1024);
    int rc = pthread_create(&f->down, &attr, udp_down_main, f);
    pthread_attr_destroy(&attr);
    if (rc != 0)
        goto close_xh;
    f->down_started = 1;

    while (!nk_is_stopped(&f->stop)) {
        pthread_mutex_lock(&f->lock);
        while (!nk_is_stopped(&f->stop) && f->txq->count == 0)
            pthread_cond_wait(&f->cond, &f->lock);
        if (nk_is_stopped(&f->stop)) {
            pthread_mutex_unlock(&f->lock);
            break;
        }
        size_t len = f->txq->len[f->txq->head];
        memcpy(dgram, f->txq->data[f->txq->head], len);
        f->txq->head = (f->txq->head + 1) % UDP_Q_SLOTS;
        f->txq->count--;
        pthread_mutex_unlock(&f->lock);

        if (nk_link_post_udp(xh, ubuf, hdr, sent_header ? 0 : hlen, dgram, len)) {
            nk_set_stopped(&f->stop);
            break;
        }
        sent_header = 1;
        __atomic_store_n(&f->last_activity, sys_now(), __ATOMIC_RELAXED);
    }

close_xh:
    nk_set_stopped(&f->stop);
    nk_link_abort(xh);
    if (f->down_started) {
        pthread_join(f->down, NULL);
        f->down_started = 0;
    }
    pthread_mutex_lock(&f->lock);
    f->xh = NULL;
    pthread_mutex_unlock(&f->lock);
    nk_link_free(xh);
done:
    nk_set_stopped(&f->stop);
    __atomic_store_n(&f->worker_done, 1, __ATOMIC_RELEASE);
    wake(c);
    return NULL;
}

static void flow_signal_stop(udp_flow *f)
{
    if (!f || !f->active)
        return;
    nk_set_stopped(&f->stop);
    pthread_mutex_lock(&f->lock);
    if (f->xh)
        nk_link_abort(f->xh);
    if (f->direct_fd >= 0)
        shutdown(f->direct_fd, SHUT_RDWR);
    pthread_cond_broadcast(&f->cond);
    pthread_mutex_unlock(&f->lock);
}

static void flow_stop(udp_flow *f)
{
    if (!f || !f->active)
        return;
    flow_signal_stop(f);
    if (f->up_started)
        pthread_join(f->up, NULL);
    pthread_mutex_destroy(&f->lock);
    pthread_cond_destroy(&f->cond);
    free(f->txq);
    memset(f, 0, sizeof(*f));
    f->direct_fd = -1;
}

static void flow_reap(tun_ctx *c)
{
    uint32_t now = sys_now();
    for (int i = 0; i < c->max_udp; i++) {
        udp_flow *f = &c->flows[i];
        if (!f->active)
            continue;
        if (__atomic_load_n(&f->worker_done, __ATOMIC_ACQUIRE)) {
            flow_stop(f);
            continue;
        }
        uint32_t last = __atomic_load_n(&f->last_activity, __ATOMIC_RELAXED);
        uint32_t timeout = f->dst_port == 53 ? 30000u : 120000u;
        if (nk_is_stopped(&f->stop) || now - last >= timeout)
            flow_signal_stop(f);
    }
}

static udp_flow *flow_get(tun_ctx *c, const ip_addr_t *src, const ip_addr_t *dst,
                          uint16_t sport, uint16_t dport)
{
    /* The workers own a pointer into this fixed array. Prefer an idle or
     * already-finished slot so we never stall the TUN loop on pthread_join. */
    udp_flow *free_slot = NULL;
    udp_flow *done_slot = NULL;
    udp_flow *lru_slot = NULL;
    for (int i = 0; i < c->max_udp; i++) {
        udp_flow *cur = &c->flows[i];
        if (!cur->active) {
            if (!free_slot)
                free_slot = cur;
            continue;
        }
        if (__atomic_load_n(&cur->worker_done, __ATOMIC_ACQUIRE)) {
            if (!done_slot)
                done_slot = cur;
            continue;
        }
        if (!nk_is_stopped(&cur->stop) &&
            ip_addr_eq(&cur->src_ip, src) && ip_addr_eq(&cur->dst_ip, dst) &&
            cur->src_port == sport && cur->dst_port == dport) {
            cur->used = ++c->tick;
            return cur;
        }
        if (!lru_slot || cur->used < lru_slot->used)
            lru_slot = cur;
    }
    udp_flow *f = free_slot ? free_slot : done_slot;
    if (!f) {
        if (lru_slot)
            flow_signal_stop(lru_slot);
        return NULL;
    }
    if (f->active)
        flow_stop(f);
    f->direct_fd = -1;
    f->ctx = c;
    f->src_ip = *src;
    f->dst_ip = *dst;
    f->src_port = sport;
    f->dst_port = dport;
    if (!ipaddr_ntoa_r(dst, f->host, sizeof(f->host))) {
        memset(f, 0, sizeof(*f));
        return NULL;
    }
    f->txq = (udp_queue *)calloc(1, sizeof(*f->txq));
    if (!f->txq) {
        memset(f, 0, sizeof(*f));
        return NULL;
    }
    pthread_mutex_init(&f->lock, NULL);
    pthread_cond_init(&f->cond, NULL);
    f->active = 1;
    __atomic_store_n(&f->last_activity, sys_now(), __ATOMIC_RELAXED);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 96 * 1024);
    int rc = pthread_create(&f->up, &attr, udp_up_main, f);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        pthread_mutex_destroy(&f->lock);
        pthread_cond_destroy(&f->cond);
        free(f->txq);
        memset(f, 0, sizeof(*f));
        return NULL;
    }
    f->up_started = 1;
    f->used = ++c->tick;
    NK_LOGD("tun udp flow created");
    return f;
}

static void flow_send(tun_ctx *c, udp_flow *f, const uint8_t *data, size_t len)
{
    (void)c;
    if (!f || !f->active || len > TUN_MTU)
        return;
    pthread_mutex_lock(&f->lock);
    if (f->txq && f->txq->count < UDP_Q_SLOTS) {
        memcpy(f->txq->data[f->txq->tail], data, len);
        f->txq->len[f->txq->tail] = (uint16_t)len;
        f->txq->tail = (f->txq->tail + 1) % UDP_Q_SLOTS;
        f->txq->count++;
        pthread_cond_signal(&f->cond);
    }
    pthread_mutex_unlock(&f->lock);
    __atomic_store_n(&f->last_activity, sys_now(), __ATOMIC_RELAXED);
}

/* ------------------------------------------------------------------ */
/* TCP sessions (async open + upload + download off TUN thread)        */
/* ------------------------------------------------------------------ */

static void sess_signal_stop(tcp_sess *s)
{
    if (!s)
        return;
    nk_set_stopped(&s->stop);
    pthread_mutex_lock(&s->lock);
    if (s->xh)
        nk_link_abort(s->xh);
    if (s->direct_fd >= 0)
        shutdown(s->direct_fd, SHUT_RDWR);
    pthread_cond_broadcast(&s->rx_cond);
    pthread_cond_broadcast(&s->tx_cond);
    pthread_mutex_unlock(&s->lock);
}

static void sess_destroy(tcp_sess *s)
{
    if (!s)
        return;
    sess_signal_stop(s);
    if (s->up_started)
        pthread_join(s->up, NULL);
    pthread_mutex_destroy(&s->lock);
    pthread_cond_destroy(&s->rx_cond);
    pthread_cond_destroy(&s->tx_cond);
    free(s->rx_ring);
    free(s->tx_ring);
    free(s);
}

static int ring_put(tcp_sess *s, const uint8_t *data, size_t len)
{
    pthread_mutex_lock(&s->lock);
    size_t off = 0;
    while (off < len && !nk_is_stopped(&s->stop)) {
        size_t used = s->rx_write - s->rx_read;
        size_t space = s->rx_cap - used;
        if (space == 0) {
            struct timespec ts;
#if defined(CLOCK_MONOTONIC)
            clock_gettime(s->mono_clock ? CLOCK_MONOTONIC : CLOCK_REALTIME, &ts);
#else
            clock_gettime(CLOCK_REALTIME, &ts);
#endif
            ts.tv_nsec += 100 * 1000 * 1000;
            if (ts.tv_nsec >= 1000000000) {
                ts.tv_sec++;
                ts.tv_nsec -= 1000000000;
            }
            pthread_cond_timedwait(&s->rx_cond, &s->lock, &ts);
            continue;
        }
        size_t take = len - off;
        if (take > space)
            take = space;
        size_t tail = s->rx_write % s->rx_cap;
        if (take > s->rx_cap - tail)
            take = s->rx_cap - tail;
        memcpy(s->rx_ring + tail, data + off, take);
        s->rx_write += take;
        off += take;
    }
    pthread_mutex_unlock(&s->lock);
    wake(s->ctx);
    return off == len ? 0 : -1;
}

static void *tcp_down_main(void *arg)
{
    tcp_sess *s = (tcp_sess *)arg;
    char err[256];
    uint8_t *tmp = (uint8_t *)malloc(16384);
    if (!tmp)
        goto out;
    if (nk_link_begin_down(s->xh, err, sizeof(err)) != 0) {
        if (!nk_is_stopped(&s->stop))
            NK_LOGW("tun down: %s", err);
        goto out;
    }
    while (!nk_is_stopped(&s->stop)) {
        ssize_t n = nk_link_read(s->xh, tmp, 16384);
        if (n <= 0)
            break;
        if (ring_put(s, tmp, (size_t)n) != 0)
            break;
    }
out:
    free(tmp);
    nk_set_stopped(&s->stop);
    pthread_mutex_lock(&s->lock);
    pthread_cond_broadcast(&s->tx_cond);
    pthread_mutex_unlock(&s->lock);
    wake(s->ctx);
    return NULL;
}

static void *tcp_direct_down_main(void *arg)
{
    tcp_sess *s = (tcp_sess *)arg;
    uint8_t *tmp = (uint8_t *)malloc(16384);
    if (!tmp)
        goto out;
    while (!nk_is_stopped(&s->stop)) {
        ssize_t n;
        do {
            n = recv(s->direct_fd, tmp, 16384, 0);
        } while (n < 0 && errno == EINTR);
        if (n <= 0)
            break;
        if (ring_put(s, tmp, (size_t)n) != 0)
            break;
    }
out:
    free(tmp);
    nk_set_stopped(&s->stop);
    pthread_mutex_lock(&s->lock);
    pthread_cond_broadcast(&s->tx_cond);
    pthread_mutex_unlock(&s->lock);
    wake(s->ctx);
    return NULL;
}

static void *tcp_up_main(void *arg)
{
    tcp_sess *s = (tcp_sess *)arg;
    tun_ctx *c = s->ctx;
    char err[256];
    uint8_t hdr[320];
    size_t hlen = 0;
    int sent_header = 0;
    uint8_t *ubuf = NULL;

    if (nk_router_has_rules(c->router)) {
        /* Wait briefly (<=100 ms) for first payload bytes so TLS SNI / HTTP Host
         * can be sniffed for geosite / .srs domain rules on TUN connections. */
        char sniffed[256] = { 0 };
        pthread_mutex_lock(&s->lock);
        if (!nk_is_stopped(&s->stop) && s->tx_read == s->tx_write && !s->tx_eof) {
            struct timespec ts;
#if defined(CLOCK_MONOTONIC)
            clock_gettime(s->mono_clock ? CLOCK_MONOTONIC : CLOCK_REALTIME, &ts);
#else
            clock_gettime(CLOCK_REALTIME, &ts);
#endif
            ts.tv_nsec += 100 * 1000 * 1000;
            if (ts.tv_nsec >= 1000000000) {
                ts.tv_sec++;
                ts.tv_nsec -= 1000000000;
            }
            pthread_cond_timedwait(&s->tx_cond, &s->lock, &ts);
        }
        size_t avail = s->tx_write - s->tx_read;
        if (avail > 0) {
            uint8_t peek[2048];
            size_t pn = avail < sizeof(peek) ? avail : sizeof(peek);
            size_t head = s->tx_read % s->tx_cap;
            size_t first = s->tx_cap - head;
            if (first > pn)
                first = pn;
            memcpy(peek, s->tx_ring + head, first);
            if (pn > first)
                memcpy(peek + first, s->tx_ring, pn - first);
            nk_sniff_host(peek, pn, sniffed);
        }
        pthread_mutex_unlock(&s->lock);

        const char *tag = (c->tun_tag && *c->tun_tag) ? c->tun_tag : "tun-in";
        int action = nk_router_match(c->router, tag, 0,
                                     sniffed[0] ? sniffed : s->host, s->host, s->port);
        if (action == NK_ROUTE_BLOCK)
            goto done;
        if (action == NK_ROUTE_DIRECT) {
            int dfd = nk_tcp_connect(s->host, s->port, 10000, err, sizeof(err));
            if (dfd < 0)
                goto done;
            nk_set_nodelay(dfd);
            pthread_mutex_lock(&s->lock);
            s->direct_fd = dfd;
            pthread_mutex_unlock(&s->lock);
            ubuf = (uint8_t *)malloc(16384);
            if (!ubuf) {
                pthread_mutex_lock(&s->lock);
                s->direct_fd = -1;
                pthread_mutex_unlock(&s->lock);
                close(dfd);
                goto done;
            }
            pthread_attr_t dattr;
            pthread_attr_init(&dattr);
            pthread_attr_setstacksize(&dattr, 96 * 1024);
            int drc = pthread_create(&s->down, &dattr, tcp_direct_down_main, s);
            pthread_attr_destroy(&dattr);
            if (drc == 0) {
                s->down_started = 1;
                while (!nk_is_stopped(&s->stop)) {
                    pthread_mutex_lock(&s->lock);
                    while (!nk_is_stopped(&s->stop) && s->tx_read == s->tx_write && !s->tx_eof)
                        pthread_cond_wait(&s->tx_cond, &s->lock);
                    if (nk_is_stopped(&s->stop)) {
                        pthread_mutex_unlock(&s->lock);
                        break;
                    }
                    size_t av = s->tx_write - s->tx_read;
                    if (av == 0 && s->tx_eof) {
                        pthread_mutex_unlock(&s->lock);
                        shutdown(dfd, SHUT_WR);
                        break;
                    }
                    size_t n = av < 16384 ? av : 16384;
                    size_t head = s->tx_read % s->tx_cap;
                    size_t first = s->tx_cap - head;
                    if (first > n)
                        first = n;
                    memcpy(ubuf, s->tx_ring + head, first);
                    if (n > first)
                        memcpy(ubuf + first, s->tx_ring, n - first);
                    s->tx_read += n;
                    s->tx_ack_pending += n;
                    pthread_mutex_unlock(&s->lock);
                    wake(c);
                    if (nk_write_all(dfd, ubuf, n) != 0) {
                        nk_set_stopped(&s->stop);
                        break;
                    }
                }
                if (nk_is_stopped(&s->stop))
                    shutdown(dfd, SHUT_RDWR);
                pthread_join(s->down, NULL);
                s->down_started = 0;
            }
            pthread_mutex_lock(&s->lock);
            s->direct_fd = -1;
            pthread_mutex_unlock(&s->lock);
            close(dfd);
            goto done;
        }
    }

    nk_link *xh = nk_link_new(c->ob, &c->tls, c->h2);
    if (!xh)
        goto done;
    int post_size = nk_link_packet_size(xh);
    ubuf = (uint8_t *)malloc((size_t)post_size);
    if (!ubuf) {
        nk_link_free(xh);
        goto done;
    }
    if (nk_link_open(xh, s->host, s->port, 0, hdr, &hlen, err, sizeof(err))) {
        if (!nk_is_stopped(&s->stop))
            NK_LOGW("tun: %s", err);
        nk_link_free(xh);
        goto done;
    }

    pthread_mutex_lock(&s->lock);
    if (nk_is_stopped(&s->stop)) {
        pthread_mutex_unlock(&s->lock);
        nk_link_free(xh);
        goto done;
    }
    s->xh = xh;
    pthread_mutex_unlock(&s->lock);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 96 * 1024);
    int rc = pthread_create(&s->down, &attr, tcp_down_main, s);
    pthread_attr_destroy(&attr);
    if (rc != 0)
        goto close_xh;
    s->down_started = 1;

    while (!nk_is_stopped(&s->stop)) {
        pthread_mutex_lock(&s->lock);
        while (!nk_is_stopped(&s->stop) && s->tx_read == s->tx_write && !s->tx_eof)
            pthread_cond_wait(&s->tx_cond, &s->lock);
        if (nk_is_stopped(&s->stop)) {
            pthread_mutex_unlock(&s->lock);
            break;
        }
        size_t avail = s->tx_write - s->tx_read;
        if (avail == 0 && s->tx_eof) {
            /* Peer half-closed: stop uploading, let download finish. */
            pthread_mutex_unlock(&s->lock);
            break;
        }
        size_t hoff = sent_header ? 0 : hlen;
        size_t room = (size_t)post_size - hoff;
        size_t n = avail < room ? avail : room;
        if (!sent_header)
            memcpy(ubuf, hdr, hlen);
        size_t head = s->tx_read % s->tx_cap;
        size_t first = s->tx_cap - head;
        if (first > n)
            first = n;
        memcpy(ubuf + hoff, s->tx_ring + head, first);
        if (n > first)
            memcpy(ubuf + hoff + first, s->tx_ring, n - first);
        s->tx_read += n;
        s->tx_ack_pending += n;
        pthread_mutex_unlock(&s->lock);
        wake(c);

        if (nk_link_post(xh, ubuf, n + hoff, err, sizeof(err)) != 0) {
            if (!nk_is_stopped(&s->stop))
                NK_LOGW("tun up: %s", err);
            nk_set_stopped(&s->stop);
            break;
        }
        sent_header = 1;
    }

close_xh:
    if (nk_is_stopped(&s->stop))
        nk_link_abort(xh);
    if (s->down_started) {
        pthread_join(s->down, NULL);
        s->down_started = 0;
    }
    pthread_mutex_lock(&s->lock);
    s->xh = NULL;
    pthread_mutex_unlock(&s->lock);
    nk_link_free(xh);
done:
    free(ubuf);
    nk_set_stopped(&s->stop);
    __atomic_store_n(&s->worker_done, 1, __ATOMIC_RELEASE);
    wake(c);
    return NULL;
}

static void sess_drain(tcp_sess *s)
{
    if (!s->pcb || s->dead)
        return;
    size_t rx_drained = 0;
    size_t tx_acked = 0;
    pthread_mutex_lock(&s->lock);
    if (s->tx_ack_pending) {
        tx_acked = s->tx_ack_pending;
        s->tx_ack_pending = 0;
    }
    while (s->rx_read != s->rx_write) {
        size_t avail = s->rx_write - s->rx_read;
        size_t space = tcp_sndbuf(s->pcb);
        if (space == 0)
            break;
        size_t n = avail < space ? avail : space;
        if (n > 32768)
            n = 32768;
        size_t head = s->rx_read % s->rx_cap;
        if (n > s->rx_cap - head)
            n = s->rx_cap - head;
        err_t e = tcp_write(s->pcb, s->rx_ring + head, (u16_t)n, TCP_WRITE_FLAG_COPY);
        while (e == ERR_MEM && n > 536) {
            n /= 2;
            e = tcp_write(s->pcb, s->rx_ring + head, (u16_t)n, TCP_WRITE_FLAG_COPY);
        }
        if (e != ERR_OK) {
            if (e != ERR_MEM)
                NK_LOGW("tun: tcp_write error %d", (int)e);
            break;
        }
        NK_LOGD("tun: drain %zu bytes", n);
        s->rx_read += n;
        rx_drained += n;
    }
    int close_now = nk_is_stopped(&s->stop) && s->rx_read == s->rx_write;
    if (rx_drained)
        pthread_cond_broadcast(&s->rx_cond);
    pthread_mutex_unlock(&s->lock);

    if (s->pcb) {
        while (tx_acked > 0) {
            u16_t step = tx_acked > 65535 ? 65535 : (u16_t)tx_acked;
            tcp_recved(s->pcb, step);
            tx_acked -= step;
        }
        if (rx_drained)
            tcp_output(s->pcb);
        if (close_now) {
            tcp_sent(s->pcb, NULL);
            tcp_recv(s->pcb, NULL);
            tcp_err(s->pcb, NULL);
            tcp_arg(s->pcb, NULL);
            if (tcp_close(s->pcb) != ERR_OK)
                tcp_abort(s->pcb);
            s->pcb = NULL;
            s->dead = 1;
        }
    }
}

static void sess_err(void *arg, err_t err)
{
    tcp_sess *s = (tcp_sess *)arg;
    (void)err;
    if (!s)
        return;
    s->pcb = NULL;
    s->dead = 1;
    sess_signal_stop(s);
}

static err_t sess_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    tcp_sess *s = (tcp_sess *)arg;
    (void)pcb;
    if (!s)
        return ERR_ABRT;
    if (!p) {
        pthread_mutex_lock(&s->lock);
        s->tx_eof = 1;
        pthread_cond_signal(&s->tx_cond);
        pthread_mutex_unlock(&s->lock);
        return ERR_OK;
    }
    if (err != ERR_OK) {
        pbuf_free(p);
        return err;
    }
    pthread_mutex_lock(&s->lock);
    size_t used = s->tx_write - s->tx_read;
    size_t space = s->tx_cap - used;
    if (p->tot_len > space) {
        pthread_mutex_unlock(&s->lock);
        return ERR_MEM;
    }
    size_t total = p->tot_len;
    size_t tail = s->tx_write % s->tx_cap;
    size_t first = s->tx_cap - tail;
    if (first > total)
        first = total;
    pbuf_copy_partial(p, s->tx_ring + tail, (u16_t)first, 0);
    if (total > first)
        pbuf_copy_partial(p, s->tx_ring, (u16_t)(total - first), (u16_t)first);
    s->tx_write += total;
    pthread_cond_signal(&s->tx_cond);
    pthread_mutex_unlock(&s->lock);
    pbuf_free(p);
    return ERR_OK;
}

static err_t sess_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    (void)arg;
    (void)pcb;
    (void)len;
    /* Called synchronously inside netif.input() right before sess_drain() runs. */
    return ERR_OK;
}

static err_t tcp_accept_cb(void *arg, struct tcp_pcb *pcb, err_t err)
{
    tun_ctx *c = (tun_ctx *)arg;
    if (err != ERR_OK || !pcb)
        return ERR_VAL;
    if (c->nsessions >= c->max_tcp) {
        tcp_abort(pcb);
        return ERR_ABRT;
    }

    tcp_sess *s = (tcp_sess *)calloc(1, sizeof(*s));
    if (!s) {
        tcp_abort(pcb);
        return ERR_ABRT;
    }
    s->ctx = c;
    s->pcb = pcb;
    s->direct_fd = -1;
    s->port = pcb->local_port;
    s->rx_cap = c->tcp_ring_size;
    s->tx_cap = TCP_RING_NORM;
    s->rx_ring = (uint8_t *)malloc(s->rx_cap);
    s->tx_ring = (uint8_t *)malloc(s->tx_cap);
    pthread_mutex_init(&s->lock, NULL);
    {
        pthread_condattr_t cattr;
        int has_cattr = (pthread_condattr_init(&cattr) == 0);
        if (has_cattr) {
#if defined(CLOCK_MONOTONIC)
            if (pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC) == 0)
                s->mono_clock = 1;
#endif
        }
        pthread_cond_init(&s->rx_cond, has_cattr ? &cattr : NULL);
        pthread_cond_init(&s->tx_cond, has_cattr ? &cattr : NULL);
        if (has_cattr)
            pthread_condattr_destroy(&cattr);
    }
    if (!s->rx_ring || !s->tx_ring || !ipaddr_ntoa_r(&pcb->local_ip, s->host, sizeof(s->host)))
        goto fail;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 96 * 1024);
    int rc = pthread_create(&s->up, &attr, tcp_up_main, s);
    pthread_attr_destroy(&attr);
    if (rc != 0)
        goto fail;
    s->up_started = 1;

    tcp_arg(pcb, s);
    tcp_recv(pcb, sess_recv);
    tcp_sent(pcb, sess_sent);
    tcp_err(pcb, sess_err);
    tcp_nagle_disable(pcb);

    s->next = c->sessions;
    c->sessions = s;
    c->nsessions++;
    NK_LOGI(IP_IS_V6(&pcb->local_ip) ? "tun tcp [%s]:%u" : "tun tcp %s:%u",
            s->host, pcb->local_port);
    return ERR_OK;

fail:
    tcp_arg(pcb, NULL);
    tcp_abort(pcb);
    sess_destroy(s);
    return ERR_ABRT;
}

/* Called from the vendored lwIP input path: the VPN netif accepts every
 * destination address. */
int nk_tun_lwip_accept(struct netif *netif)
{
    return netif != NULL && netif->state != NULL;
}

/* ------------------------------------------------------------------ */
/* netif                                                               */
/* ------------------------------------------------------------------ */

static err_t tun_output(struct netif *nif, struct pbuf *p)
{
    tun_ctx *c = (tun_ctx *)nif->state;
    uint8_t buf[TUN_MTU];
    if (p->tot_len > nif->mtu)
        return ERR_BUF;
    const void *packet = p->payload;
    if (p->next) {
        pbuf_copy_partial(p, buf, p->tot_len, 0);
        packet = buf;
    }
    return tun_write_packet(c->tun_fd, packet, p->tot_len) < 0 ? ERR_IF : ERR_OK;
}

static err_t tun_output4(struct netif *nif, struct pbuf *p, const ip4_addr_t *dst)
{
    (void)dst;
    return tun_output(nif, p);
}

static err_t tun_output6(struct netif *nif, struct pbuf *p, const ip6_addr_t *dst)
{
    (void)dst;
    return tun_output(nif, p);
}

static err_t tun_netif_init(struct netif *nif)
{
    nif->output = tun_output4;
    nif->output_ip6 = tun_output6;
    nif->name[0] = 'n';
    nif->name[1] = 'k';
    nif->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

static int listen_all(tun_ctx *c)
{
    /* tcp_bind(..., 0) would allocate an ephemeral port. Leave the PCB
     * unbound so the TUN hook in tcp_in.c matches every destination. */
    struct tcp_pcb *pcb = tcp_new_ip_type(IPADDR_TYPE_ANY);
    if (!pcb)
        return -1;
    c->listener = tcp_listen_with_backlog(pcb, 32);
    if (!c->listener) {
        tcp_close(pcb);
        return -1;
    }
    tcp_arg(c->listener, c);
    tcp_accept(c->listener, tcp_accept_cb);
    return 0;
}

/* ------------------------------------------------------------------ */
/* packet input                                                        */
/* ------------------------------------------------------------------ */

/* Only unicast addresses that can be passed to a remote proxy without
 * an interface scope. In particular, never forward neighbor discovery. */
static int tun_unicast4(const ip4_addr_t *ip)
{
    uint32_t v = ntohl(ip->addr);
    uint8_t o0 = (uint8_t)(v >> 24);
    if (o0 == 0 || o0 == 127 || o0 >= 224)
        return 0;
    return 1;
}

static int tun_unicast6(const ip6_addr_t *ip)
{
    return !ip6_addr_isany(ip) && !ip6_addr_isloopback(ip) &&
           !ip6_addr_islinklocal(ip) && !ip6_addr_ismulticast(ip) &&
           !ip6_addr_isipv4mappedipv6(ip);
}

/* Find the transport header for UDP bypass and TCP validation. Only
 * complete packets are accepted. Each extension consumes at least 8 bytes. */
static size_t ipv6_transport(const uint8_t *pkt, size_t total, uint8_t *proto)
{
    size_t off = IP6_HLEN;
    *proto = pkt[6];
    while (*proto != IP_PROTO_TCP && *proto != IP_PROTO_UDP) {
        if (total - off < 8)
            return 0;
        const uint8_t *ext = pkt + off;
        size_t size = 8;
        if (*proto == IP6_NEXTH_FRAGMENT) {
            if (get16(ext + 2) != 0)
                return 0; /* non-atomic fragment */
        } else if (*proto == IP6_NEXTH_DESTOPTS ||
                   (*proto == IP6_NEXTH_HOPBYHOP && off == IP6_HLEN) ||
                   (*proto == IP6_NEXTH_ROUTING && ext[3] == 0)) {
            size = ((size_t)ext[1] + 1) * 8;
            if (size > total - off)
                return 0;
            if (*proto != IP6_NEXTH_ROUTING) {
                for (size_t i = 2; i < size;) {
                    uint8_t type = ext[i++];
                    if (!type)
                        continue; /* Pad1 */
                    if ((type & 0xc0) || i == size || ext[i] > size - i - 1)
                        return 0; /* discard-required option or invalid length */
                    i += 1 + ext[i];
                }
            }
        } else {
            return 0;
        }
        *proto = ext[0];
        off += size;
    }
    return off;
}

static void handle_packet(tun_ctx *c, const uint8_t *pkt, size_t len)
{
    if (len < IP_HLEN || len > c->netif.mtu)
        return;
    size_t off;
    uint8_t proto;
    ip_addr_t src = {0}, dst = {0};
    if ((pkt[0] >> 4) == 4) {
        off = (size_t)(pkt[0] & 15) * 4;
        if (off < IP_HLEN || off > len || get16(pkt + 2) != len || (get16(pkt + 6) & 0x3fff))
            return;
        proto = pkt[9];
        memcpy(&ip_2_ip4(&src)->addr, pkt + 12, 4);
        memcpy(&ip_2_ip4(&dst)->addr, pkt + 16, 4);
        if (!tun_unicast4(ip_2_ip4(&src)) || !tun_unicast4(ip_2_ip4(&dst)))
            return;
    } else if ((pkt[0] >> 4) == 6) {
        if (len < IP6_HLEN || get16(pkt + 4) != len - IP6_HLEN)
            return;
        IP_SET_TYPE_VAL(src, IPADDR_TYPE_V6);
        IP_SET_TYPE_VAL(dst, IPADDR_TYPE_V6);
        memcpy(ip_2_ip6(&src)->addr, pkt + 8, 16);
        memcpy(ip_2_ip6(&dst)->addr, pkt + 24, 16);
        if (!tun_unicast6(ip_2_ip6(&src)) || !tun_unicast6(ip_2_ip6(&dst)))
            return;
        off = ipv6_transport(pkt, len, &proto);
        if (!off)
            return;
    } else {
        return;
    }

    const uint8_t *transport = pkt + off;
    size_t avail = len - off;
    if (avail < 8 || !get16(transport + 2))
        return;
    if (proto == IP_PROTO_TCP) {
        if (avail < 20 || (transport[12] >> 4) < 5 || (transport[12] >> 4) * 4u > avail)
            return;
        struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_POOL);
        if (!p)
            return;
        if (pbuf_take(p, pkt, (u16_t)len) != ERR_OK || c->netif.input(p, &c->netif) != ERR_OK)
            pbuf_free(p);
    } else if (proto == IP_PROTO_UDP && get16(transport + 4) == avail) {
        udp_flow *f = flow_get(c, &src, &dst, get16(transport), get16(transport + 2));
        if (f)
            flow_send(c, f, transport + 8, avail - 8);
    }
}

/* ------------------------------------------------------------------ */
/* main loop                                                           */
/* ------------------------------------------------------------------ */

int nk_tun_run(int tun_fd, int mtu, int control, int max_conns, const nk_outbound *ob, const nk_tls_cfg *tls, int h2,
               const nk_router *router, const char *tun_tag, volatile int *stop, char *err, size_t errlen)
{
    if (mtu < 1280 || mtu > TUN_MTU) {
        snprintf(err, errlen, "tun: invalid MTU %d (must be 1280..%d)", mtu, TUN_MTU);
        return -1;
    }
    static int lwip_ready;
    if (!lwip_ready) {
        lwip_init();
        lwip_ready = 1;
    }

    tun_ctx c;
    memset(&c, 0, sizeof(c));
    for (int i = 0; i < TUN_MAX_UDP; i++)
        c.flows[i].direct_fd = -1;
    c.tun_fd = tun_fd;
    c.router = router;
    c.tun_tag = tun_tag;
    c.max_tcp = max_conns < TUN_MAX_TCP ? max_conns : TUN_MAX_TCP;
    c.max_udp = max_conns < TUN_MAX_UDP ? max_conns : TUN_MAX_UDP;
    c.tcp_ring_size = (max_conns > 0 && max_conns <= 16) ? TCP_RING_LOW : TCP_RING_NORM;
    c.stop = stop;
    c.ob = ob;
    c.tls = *tls;
    c.h2 = h2;
    c.wake_pipe[0] = c.wake_pipe[1] = -1;
    nk_xhttp_opts xo;
    nk_xhttp_resolve(ob, &xo);
    c.post_size = xo.post_size;
    if (pipe(c.wake_pipe) != 0) {
        snprintf(err, errlen, "tun: pipe: %s", strerror(errno));
        return -1;
    }
    nk_set_nonblock(c.wake_pipe[0], 1);
    nk_set_nonblock(c.wake_pipe[1], 1);
    nk_set_nonblock(tun_fd, 1);

    ip4_addr_t ip, mask, gw;
    IP4_ADDR(&ip, 10, 0, 0, 2);
    IP4_ADDR(&mask, 255, 255, 255, 0);
    IP4_ADDR(&gw, 10, 0, 0, 1);
    int rc = -1;
    if (!netif_add(&c.netif, &ip, &mask, &gw, &c, tun_netif_init, ip_input)) {
        snprintf(err, errlen, "tun: cannot initialize lwIP");
        goto cleanup;
    }
    c.netif.mtu = (u16_t)mtu;
    netif_set_default(&c.netif);
    netif_set_up(&c.netif);

    if (listen_all(&c) != 0) {
        snprintf(err, errlen, "tun: cannot initialize TCP listener");
        goto cleanup_netif;
    }
    if (control >= 0 && nk_control_notify_ready(control) != 0) {
        snprintf(err, errlen, "tun: supervisor disconnected before startup");
        goto cleanup_netif;
    }
    NK_LOGI("tun inbound ready (mtu %d)", mtu);

    rc = 0;
    uint8_t pkt[TUN_MTU + 128];
    uint32_t last_timer = sys_now();
    while (!__atomic_load_n(stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pf[] = {
            { tun_fd, POLLIN, 0 }, { c.wake_pipe[0], POLLIN, 0 }, { control, 0, 0 }
        };
        int r = poll(pf, 3, 250);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0 || (pf[0].revents & (POLLERR | POLLHUP | POLLNVAL))) {
            snprintf(err, errlen, "tun: poll failed (%s)", r < 0 ? strerror(errno) : "invalid or closed fd");
            rc = -1;
            break;
        }
        /* Only monitor hangup/errors. Socket protection owns control reads. */
        if (pf[2].revents)
            break; /* The supervising VPN service went away. */
        if (pf[0].revents & POLLIN) {
            for (int i = 0; i < TUN_READ_BATCH; i++) {
                ssize_t n = read(tun_fd, pkt, sizeof(pkt));
                if (n > 0) {
                    handle_packet(&c, pkt, (size_t)n);
                } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    break;
                } else if (n < 0 && errno == EINTR) {
                    continue;
                } else {
                    snprintf(err, errlen, "tun: read: %s", n ? strerror(errno) : "EOF");
                    rc = -1;
                    break;
                }
            }
            if (rc < 0)
                break;
        }
        if (r > 0 && (pf[1].revents & POLLIN))
            drain_wake(&c);
        __atomic_store_n(&c.wake_pending, 0, __ATOMIC_RELEASE);

        for (tcp_sess *s = c.sessions; s; s = s->next)
            sess_drain(s);

        uint32_t now = sys_now();
        if (r == 0 || now - last_timer >= 25u) {
            sys_check_timeouts();
            flow_reap(&c);
            last_timer = now;
        }

        tcp_sess **pp = &c.sessions;
        while (*pp) {
            tcp_sess *s = *pp;
            if (s->dead && __atomic_load_n(&s->worker_done, __ATOMIC_ACQUIRE)) {
                *pp = s->next;
                c.nsessions--;
                sess_destroy(s);
            } else {
                if (s->dead)
                    sess_signal_stop(s);
                pp = &s->next;
            }
        }
    }

    while (c.sessions) {
        tcp_sess *s = c.sessions;
        c.sessions = s->next;
        if (s->pcb) {
            tcp_arg(s->pcb, NULL);
            tcp_abort(s->pcb);
            s->pcb = NULL;
        }
        sess_destroy(s);
    }
    for (int i = 0; i < TUN_MAX_UDP; i++)
        flow_stop(&c.flows[i]);
cleanup_netif:
    if (c.listener)
        tcp_close(c.listener);
    netif_remove(&c.netif);
cleanup:
    close(c.wake_pipe[0]);
    close(c.wake_pipe[1]);
    return rc;
}
