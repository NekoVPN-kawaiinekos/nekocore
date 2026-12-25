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
 * connection to a VLESS/XHTTP session; UDP is forwarded directly through
 * VLESS UDP sessions and replies are written back as IP packets. */

#define TUN_MAX_TCP 12
#define TUN_MAX_UDP 8
#define TCP_RING (32 * 1024)
#define TUN_MTU 1500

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
    nk_link *xh;
    pthread_t down;
    int down_started;
    int stop;
    int sent_header;
    uint8_t hdr[320];
    size_t hlen;

    uint8_t *ring;
    size_t cap, read_pos, write_pos;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int dead;
    struct tcp_sess *next;
} tcp_sess;

typedef struct {
    tun_ctx *ctx;
    ip_addr_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    nk_link *xh;
    pthread_t down;
    int down_started;
    int stop;
    int sent_header;
    uint8_t hdr[320];
    size_t hlen;
    unsigned long used;
    uint32_t last_activity;
} udp_flow;

struct tun_ctx {
    int tun_fd;
    int wake_pipe[2];
    volatile int *stop;
    const nk_outbound *ob;
    nk_tls_cfg tls;
    int h2;
    int post_size;
    uint8_t *ubuf;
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
    if (c->wake_pipe[1] >= 0) {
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
    nk_fd_write_all(f->ctx->tun_fd, pkt, iplen + ulen);
}

/* ------------------------------------------------------------------ */
/* UDP flows                                                           */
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
    wake(c);
    return NULL;
}

static void flow_stop(udp_flow *f)
{
    if (!f || !f->xh)
        return;
    nk_set_stopped(&f->stop);
    int fd = nk_link_down_fd(f->xh);
    if (fd >= 0)
        shutdown(fd, SHUT_RDWR);
    if (f->down_started)
        pthread_join(f->down, NULL);
    nk_link_free(f->xh);
    memset(f, 0, sizeof(*f));
}

static void flow_reap(tun_ctx *c)
{
    for (int i = 0; i < c->max_udp; i++) {
        udp_flow *f = &c->flows[i];
        if (!f->xh)
            continue;
        uint32_t last = __atomic_load_n(&f->last_activity, __ATOMIC_RELAXED);
        uint32_t timeout = f->dst_port == 53 ? 30000u : 120000u;
        if (nk_is_stopped(&f->stop) || sys_now() - last >= timeout)
            flow_stop(f);
    }
}

static udp_flow *flow_get(tun_ctx *c, const ip_addr_t *src, const ip_addr_t *dst,
                          uint16_t sport, uint16_t dport)
{
    /* The reader owns a pointer into this fixed array. Recycle a free or
     * finished slot, or the least recently used live flow, without moving it. */
    udp_flow *f = NULL;
    for (int i = 0; i < c->max_udp; i++) {
        udp_flow *cur = &c->flows[i];
        if (!cur->xh || nk_is_stopped(&cur->stop)) {
            f = cur;
            f->used = 0;
        } else if (ip_addr_eq(&cur->src_ip, src) && ip_addr_eq(&cur->dst_ip, dst) &&
                   cur->src_port == sport && cur->dst_port == dport) {
            cur->used = ++c->tick;
            return cur;
        } else if (!f || cur->used < f->used) {
            f = cur;
        }
    }
    flow_stop(f);
    f->ctx = c;
    f->src_ip = *src;
    f->dst_ip = *dst;
    f->src_port = sport;
    f->dst_port = dport;
    f->xh = nk_link_new(c->ob, &c->tls, c->h2);
    if (!f->xh)
        return NULL;
    char host[IPADDR_STRLEN_MAX];
    if (!ipaddr_ntoa_r(dst, host, sizeof(host)))
        goto fail;
    char err[256];
    if (nk_link_open(f->xh, host, dport, 1, f->hdr, &f->hlen, err, sizeof(err))) {
        NK_LOGW("tun udp: %s", err);
        goto fail;
    }
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 96 * 1024);
    int rc = pthread_create(&f->down, &attr, udp_down_main, f);
    pthread_attr_destroy(&attr);
    if (rc != 0)
        goto fail;
    f->down_started = 1;
    f->used = ++c->tick;
    NK_LOGD("tun udp flow created");
    return f;
fail:
    nk_link_free(f->xh);
    memset(f, 0, sizeof(*f));
    return NULL;
}

static void flow_send(tun_ctx *c, udp_flow *f, const uint8_t *data, size_t len)
{
    if (nk_link_post_udp(f->xh, c->ubuf, f->hdr, f->sent_header ? 0 : f->hlen, data, len)) {
        flow_stop(f);
        return;
    }
    f->sent_header = 1;
    __atomic_store_n(&f->last_activity, sys_now(), __ATOMIC_RELAXED);
}

/* ------------------------------------------------------------------ */
/* TCP sessions                                                        */
/* ------------------------------------------------------------------ */

static void sess_destroy(tcp_sess *s)
{
    if (!s)
        return;
    nk_set_stopped(&s->stop);
    if (s->xh) {
        int fd = nk_link_down_fd(s->xh);
        if (fd >= 0)
            shutdown(fd, SHUT_RDWR);
    }
    pthread_mutex_lock(&s->lock);
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->lock);
    if (s->down_started)
        pthread_join(s->down, NULL);
    if (s->xh)
        nk_link_free(s->xh);
    pthread_mutex_destroy(&s->lock);
    pthread_cond_destroy(&s->cond);
    free(s->ring);
    free(s);
}

static int ring_put(tcp_sess *s, const uint8_t *data, size_t len)
{
    pthread_mutex_lock(&s->lock);
    size_t off = 0;
    while (off < len && !nk_is_stopped(&s->stop)) {
        size_t used = s->write_pos - s->read_pos;
        size_t space = s->cap - used;
        if (space == 0) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 100 * 1000 * 1000;
            if (ts.tv_nsec >= 1000000000) {
                ts.tv_sec++;
                ts.tv_nsec -= 1000000000;
            }
            pthread_cond_timedwait(&s->cond, &s->lock, &ts);
            continue;
        }
        size_t take = len - off;
        if (take > space)
            take = space;
        size_t tail = s->write_pos % s->cap;
        if (take > s->cap - tail)
            take = s->cap - tail;
        memcpy(s->ring + tail, data + off, take);
        s->write_pos += take;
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
    uint8_t tmp[4096];
    if (nk_link_begin_down(s->xh, err, sizeof(err)) != 0) {
        if (!nk_is_stopped(&s->stop))
            NK_LOGW("tun down: %s", err);
        goto out;
    }
    while (!nk_is_stopped(&s->stop)) {
        ssize_t n = nk_link_read(s->xh, tmp, sizeof(tmp));
        if (n <= 0)
            break;
        if (ring_put(s, tmp, (size_t)n) != 0)
            break;
    }
out:
    nk_set_stopped(&s->stop);
    wake(s->ctx);
    return NULL;
}

static void sess_drain(tcp_sess *s)
{
    if (!s->pcb || s->dead)
        return;
    pthread_mutex_lock(&s->lock);
    while (s->read_pos != s->write_pos) {
        size_t avail = s->write_pos - s->read_pos;
        size_t space = tcp_sndbuf(s->pcb);
        if (space == 0)
            break;
        size_t n = avail < space ? avail : space;
        size_t head = s->read_pos % s->cap;
        if (n > s->cap - head)
            n = s->cap - head;
        err_t e = tcp_write(s->pcb, s->ring + head, (u16_t)n, TCP_WRITE_FLAG_COPY);
        if (e != ERR_OK) {
            NK_LOGW("tun: tcp_write error %d", (int)e);
            break;
        }
        NK_LOGD("tun: drain %zu bytes", n);
        s->read_pos += n;
    }
    int close_now = nk_is_stopped(&s->stop) && s->read_pos == s->write_pos;
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->lock);
    if (s->pcb) {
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
}

static err_t sess_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    tcp_sess *s = (tcp_sess *)arg;
    if (!s)
        return ERR_ABRT;
    if (!p) {
        nk_set_stopped(&s->stop);
        wake(s->ctx);
        return ERR_OK;
    }
    if (err != ERR_OK) {
        pbuf_free(p);
        return err;
    }
    char errbuf[256];
    size_t total = p->tot_len;
    size_t off = 0;
    while (off < total && !nk_is_stopped(&s->stop)) {
        size_t room = (size_t)s->ctx->post_size - (s->sent_header ? 0 : s->hlen);
        size_t n = total - off;
        if (n > room)
            n = room;
        if (!s->sent_header)
            memcpy(s->ctx->ubuf, s->hdr, s->hlen);
        pbuf_copy_partial(p, s->ctx->ubuf + (s->sent_header ? 0 : s->hlen), (u16_t)n,
                          (u16_t)off);
        if (nk_link_post(s->xh, s->ctx->ubuf, n + (s->sent_header ? 0 : s->hlen), errbuf,
                          sizeof(errbuf)) != 0) {
            NK_LOGW("tun up: %s", errbuf);
            nk_set_stopped(&s->stop);
            break;
        }
        s->sent_header = 1;
        off += n;
    }
    tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

static err_t sess_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    (void)pcb;
    (void)len;
    tcp_sess *s = (tcp_sess *)arg;
    if (s)
        wake(s->ctx);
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
    s->cap = TCP_RING;
    s->ring = (uint8_t *)malloc(s->cap);
    pthread_mutex_init(&s->lock, NULL);
    pthread_cond_init(&s->cond, NULL);
    if (!s->ring)
        goto fail;

    char xerr[256];
    s->xh = nk_link_new(c->ob, &c->tls, c->h2);
    if (!s->xh)
        goto fail;
    char host[IPADDR_STRLEN_MAX];
    if (!ipaddr_ntoa_r(&pcb->local_ip, host, sizeof(host)))
        goto fail;
    if (nk_link_open(s->xh, host, pcb->local_port, 0, s->hdr, &s->hlen, xerr, sizeof(xerr))) {
        NK_LOGW("tun: %s", xerr);
        goto fail;
    }
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 96 * 1024);
    int rc = pthread_create(&s->down, &attr, tcp_down_main, s);
    pthread_attr_destroy(&attr);
    if (rc != 0)
        goto fail;
    s->down_started = 1;

    tcp_arg(pcb, s);
    tcp_recv(pcb, sess_recv);
    tcp_sent(pcb, sess_sent);
    tcp_err(pcb, sess_err);
    tcp_nagle_disable(pcb);

    s->next = c->sessions;
    c->sessions = s;
    c->nsessions++;
    NK_LOGI(IP_IS_V6(&pcb->local_ip) ? "tun tcp [%s]:%u" : "tun tcp %s:%u",
            host, pcb->local_port);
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
    return nk_fd_write_all(c->tun_fd, packet, p->tot_len) < 0 ? ERR_IF : ERR_OK;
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
    c->listener = tcp_listen_with_backlog(pcb, 16);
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
               volatile int *stop, char *err, size_t errlen)
{
    static int lwip_ready;
    if (!lwip_ready) {
        lwip_init();
        lwip_ready = 1;
    }

    tun_ctx c;
    memset(&c, 0, sizeof(c));
    c.tun_fd = tun_fd;
    c.max_tcp = max_conns < TUN_MAX_TCP ? max_conns : TUN_MAX_TCP;
    c.max_udp = max_conns < TUN_MAX_UDP ? max_conns : TUN_MAX_UDP;
    c.stop = stop;
    c.ob = ob;
    c.tls = *tls;
    c.h2 = h2;
    c.wake_pipe[0] = c.wake_pipe[1] = -1;
    nk_xhttp_opts xo;
    nk_xhttp_resolve(ob, &xo);
    c.post_size = xo.post_size;
    c.ubuf = (uint8_t *)malloc((size_t)c.post_size);
    if (!c.ubuf) {
        snprintf(err, errlen, "tun: out of memory");
        return -1;
    }
    if (pipe(c.wake_pipe) != 0) {
        snprintf(err, errlen, "tun: pipe: %s", strerror(errno));
        free(c.ubuf);
        return -1;
    }
    nk_set_nonblock(c.wake_pipe[0], 1);
    nk_set_nonblock(c.wake_pipe[1], 1);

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
    if (control >= 0 && nk_write_all(control, "\1", 1) != 0) {
        snprintf(err, errlen, "tun: supervisor disconnected before startup");
        goto cleanup_netif;
    }
    NK_LOGI("tun inbound ready (mtu %d)", mtu);

    rc = 0;
    uint8_t pkt[TUN_MTU + 128];
    while (!*stop) {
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
            ssize_t n = read(tun_fd, pkt, sizeof(pkt));
            if (n > 0)
                handle_packet(&c, pkt, (size_t)n);
            else if (!n || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                snprintf(err, errlen, "tun: read: %s", n ? strerror(errno) : "EOF");
                rc = -1;
                break;
            }
        }
        if (r > 0 && (pf[1].revents & POLLIN))
            drain_wake(&c);

        for (tcp_sess *s = c.sessions; s; s = s->next)
            sess_drain(s);
        sys_check_timeouts();
        flow_reap(&c);

        tcp_sess **pp = &c.sessions;
        while (*pp) {
            tcp_sess *s = *pp;
            if (s->dead) {
                *pp = s->next;
                c.nsessions--;
                sess_destroy(s);
            } else {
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
    free(c.ubuf);
    return rc;
}
