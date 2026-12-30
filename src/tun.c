/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>
#include <sys/uio.h>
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
 * packets. Dial and TLS setup run on workers. Established DIRECT, Hysteria and
 * optional H2Mux stream sockets are owned by the TUN thread. */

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

static u32_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u32_t)((uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u);
}

/* Only lwIP on the TUN owner uses the batch clock. UDP workers keep
 * independent timestamps, including while the owner is blocked in poll. */
static u32_t batch_now;
static int in_batch;

u32_t sys_now(void)
{
    return in_batch ? batch_now : monotonic_ms();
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
    int tx_eof, write_closed;
    struct pbuf *pending;
    size_t pending_offset;

    pthread_mutex_t lock;
    pthread_cond_t rx_cond;
    pthread_cond_t tx_cond;
    int mono_clock;
    int dead;
    struct tcp_sess *next;
} tcp_sess;

typedef struct {
    ip_addr_t src, dst;
    uint16_t sport, dport;
} udp_tuple;

typedef struct {
    uint8_t data[UDP_Q_SLOTS][TUN_MTU];
    uint16_t len[UDP_Q_SLOTS];
    unsigned head, tail, count;
    /* TUN thread only. Nonzero dport reserves this queue for a successor. */
    udp_tuple next;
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

static pthread_once_t g_lwip_once = PTHREAD_ONCE_INIT;

static void lwip_init_cb(void)
{
    lwip_init();
}

void nk_lwip_init_once(void)
{
    pthread_once(&g_lwip_once, lwip_init_cb);
}

#define TUN_WG_NAT_CAP 256

typedef struct {
    int used;
    int is_v6;
    uint8_t proto;
    uint16_t sport;
    uint16_t dport;
    uint8_t dst_ip[16];
    uint8_t orig_src[16];
    uint32_t last_ms;
} tun_wg_nat;

struct tun_ctx {
    int tun_fd, vnet;
    pthread_mutex_t write_lock;
    pthread_mutex_t wg_nat_lock;
    tun_wg_nat wg_nat[TUN_WG_NAT_CAP];
    uint8_t wg_local_v4[4];
    uint8_t wg_local_v6[16];
    int wg_has_v4, wg_has_v6;
    uint8_t *aggregate;
    size_t agg_len, agg_ip, agg_mss;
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
    unsigned pending_udp;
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

static int tun_write(tun_ctx *c, const void *buf, size_t len, uint8_t *header)
{
    int fd = c->tun_fd;
    struct iovec vec[] = {{header, NK_VNET_HEADER}, {(void *)buf, len}};
    for (int tries = 0; tries < 4; tries++) {
        ssize_t w = c->vnet ? writev(fd, vec, 2) : write(fd, buf, len);
        if (w == (ssize_t)(len + (c->vnet ? NK_VNET_HEADER : 0)))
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

static int tun_write_packet(tun_ctx *c, const void *buf, size_t len)
{
    uint8_t header[NK_VNET_HEADER] = {0};
    return tun_write(c, buf, len, header);
}

static uint32_t csum_add(uint32_t sum, const void *data, size_t n)
{
    const uint8_t *p = (const uint8_t *)data;
    while (n >= 4) {
        uint32_t word;
        memcpy(&word, p, sizeof(word)); /* unaligned on MIPS and ARM */
        word = ntohl(word);
        sum += (word >> 16) + (word & 0xffffu);
        p += 4;
        n -= 4;
    }
    if (n > 1) {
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
    __atomic_store_n(&f->last_activity, monotonic_ms(), __ATOMIC_RELAXED);
    tun_write_packet(f->ctx, pkt, iplen + ulen);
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
    uint32_t started = monotonic_ms();
    if (nk_link_begin_down(f->xh, err, sizeof(err)) != 0) {
        if (!nk_is_stopped(&f->stop))
            NK_LOGW("tun udp down: %s (%s, waited %u ms)", err,
                    f->dst_port == 53 ? "DNS" : f->dst_port == 443 ? "UDP/443" : "other",
                    (unsigned)(monotonic_ms() - started));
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
                    __atomic_store_n(&f->last_activity, monotonic_ms(), __ATOMIC_RELAXED);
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
        __atomic_store_n(&f->last_activity, monotonic_ms(), __ATOMIC_RELAXED);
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

static udp_flow *flow_start(tun_ctx *c, udp_flow *f, const udp_tuple *key, udp_queue *queue)
{
    f->direct_fd = -1;
    f->ctx = c;
    f->src_ip = key->src;
    f->dst_ip = key->dst;
    f->src_port = key->sport;
    f->dst_port = key->dport;
    if (!ipaddr_ntoa_r(&f->dst_ip, f->host, sizeof(f->host))) {
        free(queue);
        memset(f, 0, sizeof(*f));
        return NULL;
    }
    f->txq = queue ? queue : calloc(1, sizeof(*f->txq));
    if (!f->txq) {
        memset(f, 0, sizeof(*f));
        return NULL;
    }
    pthread_mutex_init(&f->lock, NULL);
    pthread_cond_init(&f->cond, NULL);
    f->active = 1;
    __atomic_store_n(&f->last_activity, monotonic_ms(), __ATOMIC_RELAXED);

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

static void flow_reap(tun_ctx *c)
{
    uint32_t now = monotonic_ms();
    for (int i = 0; i < c->max_udp; i++) {
        udp_flow *f = &c->flows[i];
        if (!f->active)
            continue;
        if (__atomic_load_n(&f->worker_done, __ATOMIC_ACQUIRE)) {
            udp_queue *queue = f->txq;
            if (queue->next.dport) {
                /* No workers remain on this queue. Move it to the new
                 * flow without allocating another eight MTU buffers. */
                udp_tuple next = queue->next;
                queue->next.dport = 0;
                f->txq = NULL;
                c->pending_udp--;
                flow_stop(f);
                flow_start(c, f, &next, queue);
            } else {
                flow_stop(f);
            }
            continue;
        }
        if (f->txq->next.dport)
            continue; /* Already stopping for a replacement. */
        uint32_t last = __atomic_load_n(&f->last_activity, __ATOMIC_RELAXED);
        uint32_t timeout = f->dst_port == 53 ? 30000u : 120000u;
        /* A worker can refresh last_activity after the clock sample. */
        if (nk_is_stopped(&f->stop) || (int32_t)(now - last) >= (int32_t)timeout)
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
        const udp_tuple *next = &cur->txq->next;
        if (next->dport) {
            if (next->sport == sport && next->dport == dport &&
                ip_addr_eq(&next->src, src) && ip_addr_eq(&next->dst, dst))
                return cur;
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
    udp_tuple key = { *src, *dst, sport, dport };
    if (f) {
        if (f->active)
            flow_stop(f);
        return flow_start(c, f, &key, NULL);
    }
    if (!lru_slot)
        return NULL; /* Every slot already has a queued replacement. */

    /* Both upload loops check stop under the queue lock before dequeuing.
     * After this barrier the old worker can finish its in-flight packet,
     * but cannot send the new flow's datagrams to the old destination. */
    flow_signal_stop(lru_slot);
    udp_queue *queue = lru_slot->txq;
    queue->head = queue->tail = queue->count = 0;
    queue->next = key;
    c->pending_udp++;
    return lru_slot;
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
    __atomic_store_n(&f->last_activity, monotonic_ms(), __ATOMIC_RELAXED);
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
    if (s->direct_fd >= 0)
        close(s->direct_fd);
    if (s->pending)
        pbuf_free(s->pending);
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

static int handoff(tcp_sess *s, int fd)
{
    if (fd < 0)
        return -1;
    if (nk_set_nonblock(fd, 1)) {
        close(fd);
        return -1;
    }
    pthread_mutex_lock(&s->lock);
    s->direct_fd = fd;
    if (s->rx_cap > 16384) {
        uint8_t *small = realloc(s->rx_ring, 16384);
        if (small) {
            s->rx_ring = small;
            s->rx_cap = 16384;
        }
    }
    pthread_mutex_unlock(&s->lock);
    __atomic_store_n(&s->worker_done, 1, __ATOMIC_RELEASE);
    wake(s->ctx);
    return 0;
}

static int socket_owned(tcp_sess *s)
{
    return __atomic_load_n(&s->worker_done, __ATOMIC_ACQUIRE) && s->direct_fd >= 0;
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
        char sniffed[256] = { 0 };
        if (nk_router_needs_sniff(c->router)) {
            /* Wait briefly (<=100 ms) for first payload bytes so TLS SNI / HTTP Host
             * can be sniffed for geosite / .srs domain rules on TUN connections. */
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
        }

        const char *tag = (c->tun_tag && *c->tun_tag) ? c->tun_tag : "tun-in";
        int action = nk_router_match(c->router, tag, 0,
                                     sniffed[0] ? sniffed : s->host, s->host, s->port);
        if (action == NK_ROUTE_BLOCK)
            goto done;
        if (action == NK_ROUTE_DIRECT) {
            int dfd = nk_tcp_connect(s->host, s->port, 10000, err, sizeof(err));
            if (!handoff(s, dfd))
                return NULL;
            goto done;
        }
    }
#ifdef NK_HY2
    if (c->tls.hy2) {
        if (!handoff(s, nk_hy2_open(c->tls.hy2, s->host, s->port, 0)))
            return NULL;
        goto done;
    }
#endif

    if (nk_h2mux_has_pump(c->tls.h2mux)) {
        int fd = nk_h2mux_socket(c->tls.h2mux, s->host, s->port, err, sizeof(err));
        if (!handoff(s, fd))
            return NULL;
        goto done;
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
            /* If the VLESS request was still waiting for the first payload,
             * there is no remote request to finish. Leave already opened
             * transports and uploads with data free to drain their replies. */
            if (hlen && !sent_header)
                nk_set_stopped(&s->stop);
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

/* Release receive credit only after bytes have entered the socket. Before
 * handoff the sniff/dial worker needs an upload queue. Afterwards retain at
 * most one pbuf chain under backpressure and let lwIP retry refused data. */
static void socket_upload(tcp_sess *s)
{
    while (s->pending || s->tx_read != s->tx_write) {
        const uint8_t *data;
        size_t len;
        if (s->tx_read != s->tx_write) {
            /* The worker never consumes the initial, linear queue. */
            data = s->tx_ring + s->tx_read;
            len = s->tx_write - s->tx_read;
        } else {
            data = (const uint8_t *)s->pending->payload + s->pending_offset;
            len = s->pending->len - s->pending_offset;
        }
        ssize_t n = send(s->direct_fd, data, len, NK_MSG_NOSIGNAL);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            return;
        if (n <= 0) {
            nk_set_stopped(&s->stop);
            return;
        }
        s->tx_ack_pending += (size_t)n;
        if (s->tx_read != s->tx_write) {
            s->tx_read += (size_t)n;
        } else {
            s->pending_offset += (size_t)n;
            if (s->pending_offset == s->pending->len) {
                struct pbuf *p = s->pending;
                s->pending = p->next;
                p->next = NULL;
                pbuf_free(p);
                s->pending_offset = 0;
            }
        }
    }
    free(s->tx_ring);
    s->tx_ring = NULL;
    if (s->tx_eof && !s->write_closed) {
        shutdown(s->direct_fd, SHUT_WR);
        s->write_closed = 1;
    }
}

static short socket_interest(tcp_sess *s)
{
    if (!socket_owned(s) || s->dead || !s->pcb || nk_is_stopped(&s->stop))
        return 0;
    short events = s->pending || s->tx_read != s->tx_write ? POLLOUT : 0;
    if (s->rx_read == s->rx_write && tcp_sndbuf(s->pcb))
        events |= POLLIN;
    return events;
}

static void socket_ready(tcp_sess *s, short events)
{
    if (s->dead || !s->pcb)
        return;
    if (events & (POLLERR | POLLNVAL)) {
        nk_set_stopped(&s->stop);
        return;
    }
    if (events & POLLOUT)
        socket_upload(s);
    if ((events & (POLLIN | POLLHUP)) && s->rx_write == s->rx_read) {
        size_t room = tcp_sndbuf(s->pcb);
        if (!room)
            return;
        if (room > 16384)
            room = 16384;
        ssize_t n = recv(s->direct_fd, s->rx_ring, room, 0);
        if (n > 0) {
            s->rx_read = 0;
            s->rx_write = (size_t)n;
        } else if (!n || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
            nk_set_stopped(&s->stop);
        }
    }
}

static void sess_drain(tcp_sess *s)
{
    if (!s->pcb || s->dead)
        return;
    int owned = socket_owned(s);
    if (owned && s->up_started) {
        pthread_join(s->up, NULL);
        s->up_started = 0;
    }
    if (owned && !nk_is_stopped(&s->stop) && (s->tx_ring || s->tx_eof))
        socket_upload(s);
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
    if (rx_drained && !owned)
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
    if (socket_owned(s)) {
        if (s->pending)
            return ERR_MEM;
        s->pending = p;
        socket_upload(s);
        return ERR_OK;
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
    s->rx_cap = c->tls.hy2 ? 16384 : c->tcp_ring_size;
    s->tx_cap = TCP_RING_NORM;
    s->rx_ring = (uint8_t *)malloc(s->rx_cap);
    s->tx_ring = (uint8_t *)malloc(s->tx_cap);
    pthread_mutex_init(&s->lock, NULL);
    {
        pthread_condattr_t cattr;
        int has_cattr = (pthread_condattr_init(&cattr) == 0);
        if (has_cattr) {
#if defined(CLOCK_MONOTONIC) && (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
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

/* Called from the vendored lwIP input path: only the TUN netif ("nk") accepts
 * every destination address; WireGuard netif ("wg") uses normal IP matching. */
int nk_tun_lwip_accept(struct netif *netif)
{
    return netif != NULL && netif->state != NULL &&
           netif->name[0] == 'n' && netif->name[1] == 'k';
}

/* Incremental RFC 1624 checksum update when replacing an IPv4 or IPv6 address. */
static uint16_t csum_update_bytes(uint16_t old_csum, const uint8_t *old_b, const uint8_t *new_b,
                                  size_t len)
{
    uint32_t sum = (uint32_t)(~old_csum & 0xffffu);
    for (size_t i = 0; i + 1 < len; i += 2) {
        uint16_t o = (uint16_t)(((uint16_t)old_b[i] << 8) | old_b[i + 1]);
        uint16_t n = (uint16_t)(((uint16_t)new_b[i] << 8) | new_b[i + 1]);
        sum += (uint32_t)(~o & 0xffffu) + n;
    }
    while (sum >> 16)
        sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)(~sum & 0xffffu);
}

static void tun_wg_rewrite_ip(uint8_t *pkt, size_t len, int is_v6, int is_src,
                              const uint8_t *old_ip, const uint8_t *new_ip)
{
    size_t off;
    uint8_t proto;
    if (!is_v6) {
        off = (size_t)(pkt[0] & 15) * 4u;
        proto = pkt[9];
        size_t ip_off = is_src ? 12 : 16;
        memcpy(pkt + ip_off, new_ip, 4);
        uint16_t hc = csum_update_bytes(get16(pkt + 10), old_ip, new_ip, 4);
        put16(pkt + 10, hc);
    } else {
        off = IP6_HLEN;
        proto = pkt[6];
        size_t ip_off = is_src ? 8 : 24;
        memcpy(pkt + ip_off, new_ip, 16);
    }
    size_t alen = is_v6 ? 16 : 4;
    if (proto == IP_PROTO_TCP && off + 20 <= len) {
        uint16_t tc = csum_update_bytes(get16(pkt + off + 16), old_ip, new_ip, alen);
        put16(pkt + off + 16, tc);
    } else if (proto == IP_PROTO_UDP && off + 8 <= len) {
        uint16_t uc = get16(pkt + off + 6);
        if (uc != 0 || is_v6) {
            uc = csum_update_bytes(uc, old_ip, new_ip, alen);
            put16(pkt + off + 6, uc ? uc : 0xffffu);
        }
    } else if (is_v6 && proto == 58 && off + 4 <= len) {
        /* ICMPv6 checksum covers IPv6 pseudo-header */
        uint16_t ic = csum_update_bytes(get16(pkt + off + 2), old_ip, new_ip, 16);
        put16(pkt + off + 2, ic);
    }
}

static void tun_wg_rx_cb(void *user, const uint8_t *pkt, size_t len)
{
    tun_ctx *c = (tun_ctx *)user;
    if (!c || len < 20 || len > TUN_MTU)
        return;
    uint8_t copy[TUN_MTU];
    memcpy(copy, pkt, len);
    int is_v6 = (copy[0] >> 4) == 6;
    size_t off;
    uint8_t proto;
    uint8_t src_ip[16] = { 0 }, dst_ip[16] = { 0 };
    if (!is_v6) {
        off = (size_t)(copy[0] & 15) * 4u;
        if (off < 20 || off > len)
            return;
        proto = copy[9];
        memcpy(src_ip, copy + 12, 4);
        memcpy(dst_ip, copy + 16, 4);
    } else {
        if (len < 40)
            return;
        off = 40;
        proto = copy[6];
        memcpy(src_ip, copy + 8, 16);
        memcpy(dst_ip, copy + 24, 16);
    }
    uint16_t sport = 0, dport = 0;
    if ((proto == IP_PROTO_TCP || proto == IP_PROTO_UDP) && off + 4 <= len) {
        sport = get16(copy + off);
        dport = get16(copy + off + 2);
    } else if ((proto == 1 || proto == 58) && off + 8 <= len) {
        /* ICMP Echo Reply: match on identifier */
        dport = get16(copy + off + 4);
    }

    uint8_t orig_src[16] = { 0 };
    int found = 0;
    pthread_mutex_lock(&c->wg_nat_lock);
    for (int i = 0; i < TUN_WG_NAT_CAP; i++) {
        tun_wg_nat *e = &c->wg_nat[i];
        if (!e->used || e->is_v6 != is_v6 || e->proto != proto)
            continue;
        if (e->sport == dport && ((proto == 1 || proto == 58) || e->dport == sport) &&
            memcmp(e->dst_ip, src_ip, is_v6 ? 16 : 4) == 0) {
            memcpy(orig_src, e->orig_src, is_v6 ? 16 : 4);
            e->last_ms = monotonic_ms();
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(&c->wg_nat_lock);
    if (!found)
        return;

    tun_wg_rewrite_ip(copy, len, is_v6, 0, dst_ip, orig_src);
    pthread_mutex_lock(&c->write_lock);
    (void)tun_write_packet(c, copy, len);
    pthread_mutex_unlock(&c->write_lock);
}

static int tun_wg_forward(tun_ctx *c, const uint8_t *pkt, size_t len, int is_v6, uint8_t proto,
                          size_t off, const ip_addr_t *src, const ip_addr_t *dst)
{
    if (!c->tls.wg)
        return 0;
    if (!is_v6 && !c->wg_has_v4)
        return 0;
    if (is_v6 && !c->wg_has_v6)
        return 0;
    if (len > TUN_MTU)
        return 1;

    uint16_t sport = 0, dport = 0;
    if ((proto == IP_PROTO_TCP || proto == IP_PROTO_UDP) && off + 4 <= len) {
        sport = get16(pkt + off);
        dport = get16(pkt + off + 2);
    } else if ((proto == 1 || proto == 58) && off + 8 <= len) {
        sport = get16(pkt + off + 4);
    }

    /* Honor split routing rules if configured */
    if (c->router && nk_router_has_rules(c->router)) {
        char dstr[IPADDR_STRLEN_MAX];
        ipaddr_ntoa_r(dst, dstr, sizeof(dstr));
        int act = nk_router_match(c->router, c->tun_tag, proto == IP_PROTO_UDP, NULL, dstr, dport);
        if (act == NK_ROUTE_BLOCK)
            return 1;
        if (act == NK_ROUTE_DIRECT)
            return 0; /* let lwIP / direct UDP forward handle it */
    }

    uint8_t src_b[16] = { 0 }, dst_b[16] = { 0 };
    if (!is_v6) {
        memcpy(src_b, &ip_2_ip4(src)->addr, 4);
        memcpy(dst_b, &ip_2_ip4(dst)->addr, 4);
    } else {
        memcpy(src_b, ip_2_ip6(src)->addr, 16);
        memcpy(dst_b, ip_2_ip6(dst)->addr, 16);
    }

    uint32_t now = monotonic_ms();
    pthread_mutex_lock(&c->wg_nat_lock);
    int slot = -1, oldest = 0;
    for (int i = 0; i < TUN_WG_NAT_CAP; i++) {
        tun_wg_nat *e = &c->wg_nat[i];
        if (e->used && e->is_v6 == is_v6 && e->proto == proto && e->sport == sport &&
            e->dport == dport && memcmp(e->dst_ip, dst_b, is_v6 ? 16 : 4) == 0) {
            slot = i;
            break;
        }
        if (!e->used && slot < 0)
            slot = i;
        if (e->used && (now - e->last_ms) > (now - c->wg_nat[oldest].last_ms))
            oldest = i;
    }
    if (slot < 0)
        slot = oldest;
    tun_wg_nat *e = &c->wg_nat[slot];
    e->used = 1;
    e->is_v6 = is_v6;
    e->proto = proto;
    e->sport = sport;
    e->dport = dport;
    memcpy(e->dst_ip, dst_b, 16);
    memcpy(e->orig_src, src_b, 16);
    e->last_ms = now;
    pthread_mutex_unlock(&c->wg_nat_lock);

    uint8_t copy[TUN_MTU];
    memcpy(copy, pkt, len);
    tun_wg_rewrite_ip(copy, len, is_v6, 1, src_b, is_v6 ? c->wg_local_v6 : c->wg_local_v4);
    (void)nk_wg_send_ip(c->tls.wg, copy, len);
    return 1;
}

/* ------------------------------------------------------------------ */
/* netif                                                               */
/* ------------------------------------------------------------------ */

/* Merge only contiguous data from the same flow and poll iteration.
 * Control segments, TCP options and changes in ACK/window force a flush. */
static int flush_tcp(tun_ctx *c)
{
    size_t n = c->agg_len;
    if (!n)
        return 0;
    c->agg_len = 0;
    uint8_t *p = c->aggregate;
    size_t ip = c->agg_ip;
    if (n == ip + 20 + c->agg_mss)
        return tun_write_packet(c, p, n);

    uint8_t header[NK_VNET_HEADER] = {1, ip == 20 ? 1 : 4}; /* NEEDS_CSUM, TCPv4/v6 */
    uint16_t fields[] = {(uint16_t)(ip + 20), (uint16_t)c->agg_mss, (uint16_t)ip, 16};
    memcpy(header + 2, fields, sizeof(fields));
    uint32_t sum = (uint32_t)(n - ip) + IP_PROTO_TCP;
    if (ip == 20) {
        put16(p + 2, (uint16_t)n);
        put16(p + 10, 0);
        put16(p + 10, csum_fold(csum_add(0, p, ip)));
        sum = csum_add(sum, p + 12, 8);
    } else {
        put16(p + 4, (uint16_t)(n - ip));
        sum = csum_add(sum, p + 8, 32);
    }
    /* CHECKSUM_PARTIAL expects the non-complemented pseudo-header sum. */
    put16(p + ip + 16, (uint16_t)~csum_fold(sum));
    int rc = tun_write(c, p, n, header);
    if (rc < 0) {
        /* Let TCP retransmit as normal packets on kernels rejecting GSO. */
        free(c->aggregate);
        c->aggregate = NULL;
    }
    return rc;
}

static int queue_tcp(tun_ctx *c, const uint8_t *p, size_t n)
{
    size_t ip = n && p[0] == 0x45 ? 20 : 40;
    size_t h = ip + 20;
    if (n <= h || (ip == 20 ? p[9] != IP_PROTO_TCP : p[0] >> 4 != 6 || p[6] != IP_PROTO_TCP) ||
        p[ip + 12] != 0x50 || (p[ip + 13] & ~0x08) != 0x10) {
        if (flush_tcp(c))
            return -1;
        return tun_write_packet(c, p, n);
    }
    uint8_t *a = c->aggregate;
    size_t len = c->agg_len, data = n - h;
    if (len && c->agg_ip == ip && len + data <= 65535 && data <= c->agg_mss &&
        (len - h) % c->agg_mss == 0 && !(a[ip + 13] & 8) &&
        !memcmp(a + ip, p + ip, 4) && !memcmp(a + ip + 8, p + ip + 8, 4) &&
        !memcmp(a + ip + 14, p + ip + 14, 2) &&
        (ip == 20 ? (!memcmp(a, p, 2) && !memcmp(a + 6, p + 6, 4) && !memcmp(a + 12, p + 12, 8))
                  : (!memcmp(a, p, 4) && !memcmp(a + 6, p + 6, 34)))) {
        uint32_t start, seq;
        memcpy(&start, a + ip + 4, 4);
        memcpy(&seq, p + ip + 4, 4);
        if (ntohl(start) + (uint32_t)(len - h) == ntohl(seq)) {
            a[ip + 13] = p[ip + 13];
            memcpy(a + len, p + h, data);
            c->agg_len += data;
            return 0;
        }
    }
    if (flush_tcp(c))
        return -1;
    memcpy(a, p, n);
    c->agg_len = n;
    c->agg_ip = ip;
    c->agg_mss = data;
    return 0;
}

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
    int rc = c->aggregate && in_batch ? queue_tcp(c, packet, p->tot_len)
                                     : tun_write_packet(c, packet, p->tot_len);
    return rc < 0 ? ERR_IF : ERR_OK;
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

    /* Direct L3 NAT fast path for WireGuard / AmneziaWG (supports TCP, UDP, and ICMP) */
    if (c->tls.wg && (proto == IP_PROTO_TCP || proto == IP_PROTO_UDP || proto == 1 || proto == 58)) {
        if (tun_wg_forward(c, pkt, len, (pkt[0] >> 4) == 6, proto, off, &src, &dst))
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
        uint16_t sport = get16(transport);
        uint16_t dport = get16(transport + 2);
        if (nk_router_has_rules(c->router)) {
            char dhost[IPADDR_STRLEN_MAX];
            if (ipaddr_ntoa_r(&dst, dhost, sizeof(dhost))) {
                const char *tag = (c->tun_tag && *c->tun_tag) ? c->tun_tag : "tun-in";
                if (nk_router_match(c->router, tag, 1, NULL, dhost, dport) == NK_ROUTE_BLOCK)
                    return;
            }
        }
        udp_flow *f = flow_get(c, &src, &dst, sport, dport);
        if (f)
            flow_send(c, f, transport + 8, avail - 8);
    }
}

/* ------------------------------------------------------------------ */
/* main loop                                                           */
/* ------------------------------------------------------------------ */

/* Linux TUN uses the native-endian, 10-byte legacy virtio header.
 * Split large TCP skbs before lwIP so its normal MTU and window checks
 * apply to every segment. Input checksum verification is off for TUN. */
static void handle_vnet(tun_ctx *c, const uint8_t *wire, size_t size)
{
    if (size <= NK_VNET_HEADER)
        return;
    const uint8_t *pkt = wire + NK_VNET_HEADER;
    size_t len = size - NK_VNET_HEADER;
    int type = wire[1] & 0x7f;
    if (!type) {
        handle_packet(c, pkt, len);
        return;
    }
    uint16_t mss;
    memcpy(&mss, wire + 4, sizeof(mss));
    if (!mss || len > 65535)
        return;
    size_t ip;
    if (type == 1 && len >= 40 && pkt[0] >> 4 == 4 && pkt[9] == IP_PROTO_TCP &&
        get16(pkt + 2) == len && !(get16(pkt + 6) & 0x3fff)) {
        ip = (pkt[0] & 15u) * 4;
        if (ip < 20)
            return;
    } else if (type == 4 && len >= 60 && pkt[0] >> 4 == 6 && get16(pkt + 4) == len - 40) {
        uint8_t proto;
        ip = ipv6_transport(pkt, len, &proto);
        if (!ip || proto != IP_PROTO_TCP)
            return;
    } else {
        return;
    }
    if (ip + 20 > len || (pkt[ip + 13] & 0x26)) /* SYN/RST/URG */
        return;
    size_t hlen = ip + (pkt[ip + 12] >> 4) * 4u;
    if (hlen < ip + 20 || hlen >= len || hlen + mss > c->netif.mtu)
        return;
    uint8_t segment[TUN_MTU];
    uint32_t seq;
    memcpy(&seq, pkt + ip + 4, sizeof(seq));
    memcpy(segment, pkt, hlen);
    for (size_t pos = hlen; pos < len; pos += mss) {
        size_t n = len - pos < mss ? len - pos : mss;
        if (type == 1) {
            put16(segment + 2, (uint16_t)(hlen + n));
            put16(segment + 4, (uint16_t)(get16(pkt + 4) + (pos - hlen) / mss));
        } else {
            put16(segment + 4, (uint16_t)(hlen + n - 40));
        }
        uint32_t next = htonl(ntohl(seq) + (uint32_t)(pos - hlen));
        memcpy(segment + ip + 4, &next, sizeof(next));
        segment[ip + 13] = pkt[ip + 13];
        if (pos + n < len)
            segment[ip + 13] &= ~0x09; /* FIN/PSH only on last */
        if (pos != hlen)
            segment[ip + 13] &= ~0x80; /* CWR only on first */
        memcpy(segment + hlen, pkt + pos, n);
        handle_packet(c, segment, hlen + n);
    }
}

int nk_tun_run(int tun_fd, int mtu, int vnet, int control, int max_conns, const nk_outbound *ob, const nk_tls_cfg *tls, int h2,
               const nk_router *router, const char *tun_tag, volatile int *stop, char *err, size_t errlen)
{
    if (mtu < 1280 || mtu > TUN_MTU) {
        snprintf(err, errlen, "tun: invalid MTU %d (must be 1280..%d)", mtu, TUN_MTU);
        return -1;
    }
    nk_lwip_init_once();

    tun_ctx c;
    memset(&c, 0, sizeof(c));
    pthread_mutex_init(&c.write_lock, NULL);
    pthread_mutex_init(&c.wg_nat_lock, NULL);
    if (tls->wg) {
        c.wg_has_v4 = (nk_wg_local_ipv4(tls->wg, c.wg_local_v4) == 0);
        c.wg_has_v6 = (nk_wg_local_ipv6(tls->wg, c.wg_local_v6) == 0);
    }
    for (int i = 0; i < TUN_MAX_UDP; i++)
        c.flows[i].direct_fd = -1;
    c.tun_fd = tun_fd;
    c.vnet = vnet;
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
    size_t capacity = vnet ? NK_VNET_HEADER + 65535 : TUN_MTU + 128;
    if (vnet)
        c.aggregate = malloc(65535);
    uint8_t *pkt = malloc(capacity);
    if (!pkt) {
        snprintf(err, errlen, "tun: packet buffer allocation failed");
        goto cleanup;
    }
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
    if (c.tls.wg)
        nk_wg_set_raw_rx(c.tls.wg, tun_wg_rx_cb, &c);
    NK_LOGI("tun inbound ready (mtu %d, vnet %d)", mtu, vnet);

    rc = 0;
    uint32_t last_timer = sys_now();
    while (!__atomic_load_n(stop, __ATOMIC_ACQUIRE)) {
        struct pollfd pf[3 + TUN_MAX_TCP] = {
            { tun_fd, POLLIN, 0 }, { c.wake_pipe[0], POLLIN, 0 }, { control, 0, 0 }
        };
        tcp_sess *owners[TUN_MAX_TCP];
        int nfds = 3;
        for (tcp_sess *s = c.sessions; s; s = s->next) {
            short events = socket_interest(s);
            if (events) {
                owners[nfds - 3] = s;
                pf[nfds++] = (struct pollfd){s->direct_fd, events, 0};
            }
        }
        int r = poll(pf, (nfds_t)nfds, 250);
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
        for (int i = 3; i < nfds; ++i)
            if (pf[i].revents)
                socket_ready(owners[i - 3], pf[i].revents);
        batch_now = monotonic_ms();
        in_batch = 1;
        if (pf[0].revents & POLLIN) {
            for (int i = 0; i < TUN_READ_BATCH; i++) {
                ssize_t n = read(tun_fd, pkt, capacity);
                if (n > 0) {
                    if (vnet)
                        handle_vnet(&c, pkt, (size_t)n);
                    else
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
        } else if (c.pending_udp) {
            flow_reap(&c);
        }

        if (c.agg_len)
            flush_tcp(&c);
        in_batch = 0;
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

    in_batch = 0;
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
    if (c.tls.wg)
        nk_wg_set_raw_rx(c.tls.wg, NULL, NULL);
    if (c.listener)
        tcp_close(c.listener);
    netif_remove(&c.netif);
cleanup:
    pthread_mutex_destroy(&c.write_lock);
    pthread_mutex_destroy(&c.wg_nat_lock);
    free(c.aggregate);
    free(pkt);
    close(c.wake_pipe[0]);
    close(c.wake_pipe[1]);
    return rc;
}
