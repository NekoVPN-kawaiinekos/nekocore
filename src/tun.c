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
#include "lwip/inet_chksum.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"

/* TUN inbound: lwIP terminates TCP from the TUN fd and bridges each
 * connection to a VLESS/XHTTP session; UDP is forwarded directly through
 * VLESS UDP sessions and replies are written back as IP packets. */

#define TUN_MAX_TCP 12
#define TUN_MAX_UDP 8
#define TUN_MAX_PORTS 24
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
    nk_xhttp *xh;
    pthread_t down;
    int down_started;
    volatile int stop;
    int sent_header;
    uint8_t hdr[320];
    size_t hlen;

    uint8_t *ring;
    size_t cap, read_pos, write_pos;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int close_req;
    int dead;
    struct tcp_sess *next;
} tcp_sess;

typedef struct {
    tun_ctx *ctx;
    uint32_t src_ip, dst_ip;
    uint16_t src_port, dst_port;
    nk_xhttp *xh;
    pthread_t down;
    int down_started;
    volatile int stop;
    int sent_header;
    uint8_t hdr[320];
    size_t hlen;
    unsigned long used;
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

    struct tcp_pcb *ports[TUN_MAX_PORTS];
    uint16_t port_num[TUN_MAX_PORTS];
    int nports;

    tcp_sess *sessions;
    int nsessions;

    udp_flow flows[TUN_MAX_UDP];
    int nflows;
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

static size_t write_ip_udp(uint8_t *out, size_t cap, uint32_t src, uint32_t dst,
                           uint16_t sport, uint16_t dport, const uint8_t *data, size_t len)
{
    size_t udp_len = 8 + len;
    size_t total = 20 + udp_len;
    if (total > cap || len > TUN_MTU)
        return 0;
    memset(out, 0, 20);
    out[0] = 0x45;
    out[2] = (uint8_t)(total >> 8);
    out[3] = (uint8_t)total;
    uint16_t id = (uint16_t)nk_rand32();
    out[4] = (uint8_t)(id >> 8);
    out[5] = (uint8_t)id;
    out[8] = 64;
    out[9] = 17;
    memcpy(out + 12, &src, 4);
    memcpy(out + 16, &dst, 4);
    uint16_t ipc = csum_fold(csum_add(0, out, 20));
    out[10] = (uint8_t)(ipc >> 8);
    out[11] = (uint8_t)ipc;

    uint8_t *u = out + 20;
    u[0] = (uint8_t)(sport >> 8);
    u[1] = (uint8_t)sport;
    u[2] = (uint8_t)(dport >> 8);
    u[3] = (uint8_t)dport;
    u[4] = (uint8_t)(udp_len >> 8);
    u[5] = (uint8_t)udp_len;
    memcpy(u + 8, data, len);
    u[6] = u[7] = 0;

    uint32_t sum = 0;
    sum = csum_add(sum, &src, 4);
    sum = csum_add(sum, &dst, 4);
    sum += 17;
    sum += (uint32_t)udp_len;
    sum = csum_add(sum, u, udp_len);
    uint16_t uc = csum_fold(sum);
    if (uc == 0)
        uc = 0xFFFF;
    u[6] = (uint8_t)(uc >> 8);
    u[7] = (uint8_t)uc;
    return total;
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
    uint8_t pkt[TUN_MTU + 128];
    uint8_t lenbuf[2];
    size_t lenhave = 0, need = 0, phave = 0;

    NK_LOGD("tun udp down begin");
    if (nk_xhttp_begin_down(f->xh, err, sizeof(err)) != 0) {
        if (!f->stop)
            NK_LOGW("tun udp down: %s", err);
        goto out;
    }
    NK_LOGD("tun udp down ready");
    while (!f->stop) {
        ssize_t n = nk_xhttp_read(f->xh, tmp, sizeof(tmp));
        NK_LOGD("tun udp down read %zd", n);
        if (n <= 0)
            break;
        for (ssize_t i = 0; i < n; i++) {
            uint8_t b = tmp[i];
            if (need == 0) {
                lenbuf[lenhave++] = b;
                if (lenhave == 2) {
                    need = ((size_t)lenbuf[0] << 8) | lenbuf[1];
                    lenhave = 0;
                    if (need == 0 || need > TUN_MTU)
                        need = 0;
                }
            } else {
                pkt[phave++] = b;
                if (phave == need) {
                    uint8_t ip[TUN_MTU + 128];
                    size_t total = write_ip_udp(ip, sizeof(ip), f->dst_ip, f->src_ip,
                                                f->dst_port, f->src_port, pkt, phave);
                    if (total) {
                        NK_LOGD("tun udp reply %zu", total);
                        nk_fd_write_all(c->tun_fd, ip, total);
                    }
                    phave = 0;
                    need = 0;
                }
            }
        }
    }
out:
    f->stop = 1;
    return NULL;
}

static void flow_stop(udp_flow *f)
{
    if (!f || !f->xh)
        return;
    f->stop = 1;
    int fd = nk_xhttp_down_fd(f->xh);
    if (fd >= 0)
        shutdown(fd, SHUT_RDWR);
    if (f->down_started)
        pthread_join(f->down, NULL);
    nk_xhttp_free(f->xh);
    memset(f, 0, sizeof(*f));
}

static udp_flow *flow_get(tun_ctx *c, uint32_t src, uint32_t dst, uint16_t sport,
                          uint16_t dport)
{
    for (int i = 0; i < c->nflows; i++) {
        udp_flow *f = &c->flows[i];
        if (f->xh && !f->stop && f->src_ip == src && f->dst_ip == dst &&
            f->src_port == sport && f->dst_port == dport) {
            f->used = ++c->tick;
            return f;
        }
    }
    if (c->nflows >= TUN_MAX_UDP) {
        NK_LOGW("tun: too many UDP flows");
        return NULL;
    }
    udp_flow *f = &c->flows[c->nflows];
    memset(f, 0, sizeof(*f));
    f->ctx = c;
    f->src_ip = src;
    f->dst_ip = dst;
    f->src_port = sport;
    f->dst_port = dport;
    f->xh = nk_xhttp_new(c->ob, &c->tls, c->h2);
    if (!f->xh)
        return NULL;
    uint8_t uuid[16];
    char host[16];
    struct in_addr a;
    a.s_addr = dst;
    inet_ntop(AF_INET, &a, host, sizeof(host));
    if (nk_uuid_parse(c->ob->uuid, uuid) != 0)
        goto fail;
    f->hlen = nk_vless_build_request(f->hdr, sizeof(f->hdr), uuid, 2, host, dport);
    if (!f->hlen)
        goto fail;
    char err[256];
    if (nk_xhttp_open_down(f->xh, err, sizeof(err)) != 0) {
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
    c->nflows++;
    NK_LOGD("tun udp flow created");
    return f;
fail:
    nk_xhttp_free(f->xh);
    memset(f, 0, sizeof(*f));
    return NULL;
}

static void flow_send(tun_ctx *c, udp_flow *f, const uint8_t *data, size_t len)
{
    size_t overhead = 2 + (f->sent_header ? 0 : f->hlen);
    if (len + overhead > (size_t)c->post_size)
        return;
    size_t o = 0;
    if (!f->sent_header) {
        memcpy(c->ubuf, f->hdr, f->hlen);
        o = f->hlen;
    }
    c->ubuf[o++] = (uint8_t)(len >> 8);
    c->ubuf[o++] = (uint8_t)len;
    memcpy(c->ubuf + o, data, len);
    o += len;
    char err[256];
    if (nk_xhttp_post(f->xh, c->ubuf, o, err, sizeof(err)) == 0) {
        f->sent_header = 1;
        NK_LOGD("tun udp up sent %zu", o);
    } else {
        NK_LOGW("tun udp up: %s", err);
    }
}

/* ------------------------------------------------------------------ */
/* TCP sessions                                                        */
/* ------------------------------------------------------------------ */

static void sess_destroy(tcp_sess *s)
{
    if (!s)
        return;
    s->stop = 1;
    if (s->xh) {
        int fd = nk_xhttp_down_fd(s->xh);
        if (fd >= 0)
            shutdown(fd, SHUT_RDWR);
    }
    pthread_mutex_lock(&s->lock);
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->lock);
    if (s->down_started)
        pthread_join(s->down, NULL);
    if (s->xh)
        nk_xhttp_free(s->xh);
    pthread_mutex_destroy(&s->lock);
    pthread_cond_destroy(&s->cond);
    free(s->ring);
    free(s);
}

static int ring_put(tcp_sess *s, const uint8_t *data, size_t len)
{
    pthread_mutex_lock(&s->lock);
    size_t off = 0;
    while (off < len && !s->stop) {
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
    if (nk_xhttp_begin_down(s->xh, err, sizeof(err)) != 0) {
        if (!s->stop)
            NK_LOGW("tun down: %s", err);
        s->stop = 1;
        s->close_req = 1;
        wake(s->ctx);
        return NULL;
    }
    while (!s->stop) {
        ssize_t n = nk_xhttp_read(s->xh, tmp, sizeof(tmp));
        if (n <= 0)
            break;
        if (ring_put(s, tmp, (size_t)n) != 0)
            break;
    }
    s->stop = 1;
    s->close_req = 1;
    wake(s->ctx);
    return NULL;
}

static void sess_drain(tcp_sess *s)
{
    if (!s->pcb || s->dead)
        return;
    pthread_mutex_lock(&s->lock);
    while (s->read_pos < s->write_pos) {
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
    int close_now = s->close_req && s->read_pos == s->write_pos;
    pthread_cond_broadcast(&s->cond);
    pthread_mutex_unlock(&s->lock);
    if (s->pcb) {
        tcp_output(s->pcb);
        if (close_now) {
            tcp_poll(s->pcb, NULL, 0);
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
        s->close_req = 1;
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
    while (off < total && !s->stop) {
        size_t room = (size_t)s->ctx->post_size - (s->sent_header ? 0 : s->hlen);
        size_t n = total - off;
        if (n > room)
            n = room;
        if (!s->sent_header)
            memcpy(s->ctx->ubuf, s->hdr, s->hlen);
        pbuf_copy_partial(p, s->ctx->ubuf + (s->sent_header ? 0 : s->hlen), (u16_t)n,
                          (u16_t)off);
        if (nk_xhttp_post(s->xh, s->ctx->ubuf, n + (s->sent_header ? 0 : s->hlen), errbuf,
                          sizeof(errbuf)) != 0) {
            NK_LOGW("tun up: %s", errbuf);
            s->stop = 1;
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

static err_t sess_poll(void *arg, struct tcp_pcb *pcb)
{
    (void)pcb;
    tcp_sess *s = (tcp_sess *)arg;
    if (!s)
        return ERR_ABRT;
    return s->stop ? ERR_ABRT : ERR_OK;
}

static err_t tcp_accept_cb(void *arg, struct tcp_pcb *pcb, err_t err)
{
    tun_ctx *c = (tun_ctx *)arg;
    if (err != ERR_OK || !pcb)
        return ERR_VAL;
    if (c->nsessions >= TUN_MAX_TCP) {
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
    s->xh = nk_xhttp_new(c->ob, &c->tls, c->h2);
    if (!s->xh)
        goto fail;
    uint8_t uuid[16];
    char host[16];
    struct in_addr a;
    a.s_addr = ip4_addr_get_u32(ip_2_ip4(&pcb->local_ip));
    inet_ntop(AF_INET, &a, host, sizeof(host));
    if (nk_uuid_parse(c->ob->uuid, uuid) != 0)
        goto fail;
    s->hlen = nk_vless_build_request(s->hdr, sizeof(s->hdr), uuid, 1, host, pcb->local_port);
    if (!s->hlen)
        goto fail;
    if (nk_xhttp_open_down(s->xh, xerr, sizeof(xerr)) != 0) {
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
    tcp_poll(pcb, sess_poll, 4);
    tcp_nagle_disable(pcb);

    s->next = c->sessions;
    c->sessions = s;
    c->nsessions++;
    NK_LOGI("tun tcp %s:%u", host, pcb->local_port);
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

static err_t tun_netif_output(struct netif *nif, struct pbuf *p, const ip4_addr_t *ipaddr)
{
    (void)ipaddr;
    tun_ctx *c = (tun_ctx *)nif->state;
    uint8_t buf[TUN_MTU + 64];
    if (p->tot_len > sizeof(buf))
        return ERR_BUF;
    pbuf_copy_partial(p, buf, p->tot_len, 0);
    if (nk_fd_write_all(c->tun_fd, buf, p->tot_len) < 0)
        return ERR_IF;
    return ERR_OK;
}

static err_t tun_netif_init(struct netif *nif)
{
    nif->output = tun_netif_output;
    nif->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

/* ------------------------------------------------------------------ */
/* listeners                                                           */
/* ------------------------------------------------------------------ */

static int ensure_port(tun_ctx *c, uint16_t port)
{
    for (int i = 0; i < c->nports; i++)
        if (c->port_num[i] == port)
            return 0;
    if (c->nports >= TUN_MAX_PORTS)
        return -1;
    struct tcp_pcb *pcb = tcp_new();
    if (!pcb) {
        NK_LOGW("tun: tcp_new failed");
        return -1;
    }
    if (tcp_bind(pcb, IP_ANY_TYPE, port) != ERR_OK) {
        NK_LOGW("tun: bind %u failed", port);
        tcp_close(pcb);
        return -1;
    }
    struct tcp_pcb *l = tcp_listen_with_backlog(pcb, 16);
    if (!l) {
        NK_LOGW("tun: listen %u failed", port);
        tcp_close(pcb);
        return -1;
    }
    NK_LOGD("tun: listener on %u", port);
    tcp_arg(l, c);
    tcp_accept(l, tcp_accept_cb);
    c->ports[c->nports] = l;
    c->port_num[c->nports] = port;
    c->nports++;
    return 0;
}

/* ------------------------------------------------------------------ */
/* packet input                                                        */
/* ------------------------------------------------------------------ */

static void handle_udp(tun_ctx *c, const uint8_t *pkt, size_t len, uint32_t src, uint32_t dst,
                       const uint8_t *udp, size_t udp_avail)
{
    if (udp_avail < 8)
        return;
    uint16_t sport = (uint16_t)((udp[0] << 8) | udp[1]);
    uint16_t dport = (uint16_t)((udp[2] << 8) | udp[3]);
    size_t ulen = (size_t)((udp[4] << 8) | udp[5]);
    if (ulen < 8 || ulen > udp_avail)
        ulen = udp_avail;
    char shost[16], dhost[16];
    struct in_addr a1, a2;
    a1.s_addr = src; a2.s_addr = dst;
    inet_ntop(AF_INET, &a1, shost, sizeof(shost));
    inet_ntop(AF_INET, &a2, dhost, sizeof(dhost));
    NK_LOGD("tun udp %s:%u -> %s:%u len %zu", shost, sport, dhost, dport, ulen - 8);
    udp_flow *f = flow_get(c, src, dst, sport, dport);
    if (f)
        flow_send(c, f, udp + 8, ulen - 8);
    else
        NK_LOGW("tun udp: no flow");
    (void)pkt;
    (void)len;
}

static void handle_packet(tun_ctx *c, uint8_t *pkt, size_t len)
{
    if (len < 20 || (pkt[0] >> 4) != 4)
        return; /* IPv6 is not handled yet */
    size_t ihl = (size_t)(pkt[0] & 0x0F) * 4;
    if (ihl < 20 || len < ihl)
        return;
    size_t total = (size_t)((pkt[2] << 8) | pkt[3]);
    if (total < ihl || total > len)
        total = len;
    uint16_t frag = (uint16_t)((pkt[6] << 8) | pkt[7]);
    if (frag & 0x3FFF)
        return; /* fragments unsupported */
    uint32_t src, dst;
    memcpy(&src, pkt + 12, 4);
    memcpy(&dst, pkt + 16, 4);
    uint8_t proto = pkt[9];

    if (proto == 6) { /* TCP */
        if (total < ihl + 4)
            return;
        uint16_t dport = (uint16_t)((pkt[ihl + 2] << 8) | pkt[ihl + 3]);
        if (ensure_port(c, dport) != 0)
            return;
        struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)total, PBUF_POOL);
        if (!p)
            return;
        pbuf_take(p, pkt, (u16_t)total);
        if (c->netif.input(p, &c->netif) != ERR_OK)
            pbuf_free(p);
    } else if (proto == 17) { /* UDP */
        handle_udp(c, pkt, total, src, dst, pkt + ihl, total - ihl);
    }
}

/* ------------------------------------------------------------------ */
/* main loop                                                           */
/* ------------------------------------------------------------------ */

int nk_tun_run(int tun_fd, const nk_outbound *ob, const nk_tls_cfg *tls, int h2,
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
    c.stop = stop;
    c.ob = ob;
    c.tls = *tls;
    c.h2 = h2;
    c.wake_pipe[0] = c.wake_pipe[1] = -1;
    nk_xhttp_opts xo;
    nk_xhttp_resolve(ob, &xo);
    c.post_size = xo.post_size;
    c.ubuf = (uint8_t *)malloc((size_t)c.post_size + 320);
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
    netif_add(&c.netif, &ip, &mask, &gw, &c, tun_netif_init, ip_input);
    netif_set_default(&c.netif);
    netif_set_up(&c.netif);

    NK_LOGI("tun inbound ready (mtu %d)", TUN_MTU);

    uint8_t pkt[TUN_MTU + 128];
    while (!*stop) {
        struct pollfd pf[2];
        pf[0].fd = tun_fd;
        pf[0].events = POLLIN;
        pf[0].revents = 0;
        pf[1].fd = c.wake_pipe[0];
        pf[1].events = POLLIN;
        pf[1].revents = 0;
        int r = poll(pf, 2, 250);
        if (r < 0 && errno != EINTR)
            break;
        if (r > 0 && (pf[0].revents & POLLIN)) {
            ssize_t n = read(tun_fd, pkt, sizeof(pkt));
            if (n > 0)
                handle_packet(&c, pkt, (size_t)n);
        }
        if (r > 0 && (pf[1].revents & POLLIN))
            drain_wake(&c);

        for (tcp_sess *s = c.sessions; s; s = s->next)
            sess_drain(s);
        sys_check_timeouts();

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

    for (int i = 0; i < c.nports; i++)
        if (c.ports[i])
            tcp_close(c.ports[i]);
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
    for (int i = 0; i < c.nflows; i++)
        flow_stop(&c.flows[i]);
    close(c.wake_pipe[0]);
    close(c.wake_pipe[1]);
    free(c.ubuf);
    return 0;
}
