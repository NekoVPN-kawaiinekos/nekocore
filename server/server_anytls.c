/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

/* Server-side AnyTLS v2 inbound handler:
 * - Authenticates SHA256(password) + padding0 on accepted TLS / ECH / REALITY stream
 * - Multiplexes concurrent TCP and UoT v2 (sp.v2.udp-over-tcp.arpa) streams
 * - Routes destinations through nekoserver router & outbound chains (freedom/block/VLESS/balancer)
 * - Reports per-user and per-inbound traffic counters
 */

#define ANYTLS_SRV_STACK (96u * 1024u)
#define ANYTLS_UOT_MAX   8192u

static int anytls_auth_hash(nk_srv_inbound *inb, const uint8_t hash[32], char email_out[128])
{
    email_out[0] = '\0';
    int ok = 0;
    pthread_rwlock_rdlock(&inb->clients_lock);
    for (size_t i = 0; i < inb->nclients; i++) {
        const char *pw = inb->clients[i].auth;
        if (!pw || !*pw)
            continue;
        uint8_t expect[32];
        if (nk_sha256(pw, strlen(pw), expect) == 0 && nk_ct_memcmp(expect, hash, 32) == 0) {
            if (inb->clients[i].email)
                snprintf(email_out, 128, "%s", inb->clients[i].email);
            ok = 1;
            nk_memzero(expect, sizeof(expect));
            break;
        }
        nk_memzero(expect, sizeof(expect));
    }
    pthread_rwlock_unlock(&inb->clients_lock);
    return ok ? 0 : -1;
}

static int srv_stream_read_full(nk_srv_stream *s, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = nk_srv_stream_read(s, buf + got, n - got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static ssize_t srv_anytls_io_read(void *ctx, void *buf, size_t len)
{
    return nk_srv_stream_read((nk_srv_stream *)ctx, buf, len);
}

static int srv_anytls_io_write(void *ctx, const void *buf, size_t len)
{
    return nk_srv_stream_write_all((nk_srv_stream *)ctx, buf, len);
}

static void srv_anytls_io_shutdown(void *ctx)
{
    nk_srv_stream_shutdown((nk_srv_stream *)ctx);
}

static void srv_anytls_io_close(void *ctx)
{
    (void)ctx; /* caller (nk_srv_anytls_serve) owns nk_srv_stream lifetime */
}

typedef struct {
    pthread_mutex_t lock;
    pthread_cond_t done;
    int active;
} anytls_wg;

typedef struct {
    nk_srv_cfg *cfg;
    nk_srv_inbound *inb;
    nk_anytls_stream *st;
    char email[128];
    volatile int *stop;
    anytls_wg *wg;
} anytls_stream_job;

typedef struct {
    nk_anytls_stream *st;
    int remote_fd;
    nk_srv_cfg *cfg;
    nk_srv_inbound *inb;
    nk_srv_outbound *ob;
    char email[128];
    volatile int *stop;
    int is_uot_connect;
} relay_down_arg;

static void *tcp_down_worker(void *arg)
{
    relay_down_arg *a = (relay_down_arg *)arg;
    uint8_t buf[16384];
    char err[128];
    while (!nk_is_stopped((const int *)a->stop)) {
        struct pollfd p = { a->remote_fd, POLLIN, 0 };
        int pr = poll(&p, 1, 200);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pr == 0)
            continue;
        ssize_t n = recv(a->remote_fd, buf, sizeof(buf), 0);
        if (n <= 0)
            break;
        if (nk_anytls_stream_write(a->st, buf, (size_t)n, err, sizeof(err)) != 0)
            break;
        nk_srv_stats_add_traffic(a->cfg->stats, a->inb, a->ob, a->email, 0, (uint64_t)n);
    }
    return NULL;
}

static void handle_tcp_stream(anytls_stream_job *j, const char *host, int port)
{
    nk_srv_outbound *ob = NULL;
    int blocked = 0;
    char err[256] = { 0 };
    int rfd = nk_srv_route_and_dial(j->cfg, j->inb, 0, host, port,
                                    10000,
                                    &ob, &blocked, err, sizeof(err));
    if (rfd < 0) {
        (void)nk_anytls_stream_send_synack(j->st, err[0] ? err : "dial failed");
        return;
    }
    if (nk_srv_check_resolved_block(j->cfg, j->inb, 0, host, port, rfd) != 0) {
        close(rfd);
        (void)nk_anytls_stream_send_synack(j->st, "blocked by route");
        return;
    }
    if (nk_anytls_stream_send_synack(j->st, NULL) != 0) {
        close(rfd);
        return;
    }

    relay_down_arg darg;
    memset(&darg, 0, sizeof(darg));
    darg.st = j->st;
    darg.remote_fd = rfd;
    darg.cfg = j->cfg;
    darg.inb = j->inb;
    darg.ob = ob;
    snprintf(darg.email, sizeof(darg.email), "%s", j->email);
    darg.stop = j->stop;

    pthread_t dtid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, ANYTLS_SRV_STACK);
    int started = pthread_create(&dtid, &attr, tcp_down_worker, &darg) == 0;
    pthread_attr_destroy(&attr);

    uint8_t buf[16384];
    while (!nk_is_stopped((const int *)j->stop)) {
        ssize_t n = nk_anytls_stream_read(j->st, buf, sizeof(buf));
        if (n <= 0)
            break;
        if (nk_write_all(rfd, buf, (size_t)n) != 0)
            break;
        nk_srv_stats_add_traffic(j->cfg->stats, j->inb, ob, j->email, (uint64_t)n, 0);
    }
    shutdown(rfd, SHUT_WR);
    if (started)
        pthread_join(dtid, NULL);
    close(rfd);
}

static int uot_read_full(nk_anytls_stream *st, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = nk_anytls_stream_read(st, buf + got, n - got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static void *uot_down_worker(void *arg)
{
    relay_down_arg *a = (relay_down_arg *)arg;
    uint8_t pkt[2 + 280 + ANYTLS_UOT_MAX];
    char err[128];
    while (!nk_is_stopped((const int *)a->stop)) {
        struct pollfd p = { a->remote_fd, POLLIN, 0 };
        int pr = poll(&p, 1, 200);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pr == 0)
            continue;
        if (a->is_uot_connect) {
            ssize_t n = recv(a->remote_fd, pkt + 2, ANYTLS_UOT_MAX, 0);
            if (n <= 0)
                break;
            pkt[0] = (uint8_t)((size_t)n >> 8);
            pkt[1] = (uint8_t)((size_t)n);
            if (nk_anytls_stream_write(a->st, pkt, 2 + (size_t)n, err, sizeof(err)) != 0)
                break;
            nk_srv_stats_add_traffic(a->cfg->stats, a->inb, a->ob, a->email, 0, (uint64_t)n);
        } else {
            struct sockaddr_storage src;
            socklen_t slen = sizeof(src);
            uint8_t body[ANYTLS_UOT_MAX];
            ssize_t n = recvfrom(a->remote_fd, body, sizeof(body), 0,
                                 (struct sockaddr *)&src, &slen);
            if (n <= 0)
                break;
            char shost[128] = { 0 };
            int sport = 0;
            if (src.ss_family == AF_INET) {
                const struct sockaddr_in *sin = (const struct sockaddr_in *)&src;
                inet_ntop(AF_INET, &sin->sin_addr, shost, sizeof(shost));
                sport = ntohs(sin->sin_port);
            } else if (src.ss_family == AF_INET6) {
                const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)&src;
                inet_ntop(AF_INET6, &sin6->sin6_addr, shost, sizeof(shost));
                sport = ntohs(sin6->sin6_port);
            } else {
                continue;
            }
            size_t alen = nk_uot_encode_addr(pkt, sizeof(pkt) - 2 - (size_t)n, shost, sport);
            if (!alen)
                continue;
            pkt[alen] = (uint8_t)((size_t)n >> 8);
            pkt[alen + 1] = (uint8_t)((size_t)n);
            memcpy(pkt + alen + 2, body, (size_t)n);
            if (nk_anytls_stream_write(a->st, pkt, alen + 2 + (size_t)n, err, sizeof(err)) != 0)
                break;
            nk_srv_stats_add_traffic(a->cfg->stats, a->inb, a->ob, a->email, 0, (uint64_t)n);
        }
    }
    return NULL;
}

static void handle_uot_stream(anytls_stream_job *j, int is_v2)
{
    int is_connect = 0;
    char host[256] = { 0 };
    int port = 0;
    if (is_v2) {
        if (nk_uot_read_req(j->st, &is_connect, host, &port) != 0) {
            (void)nk_anytls_stream_send_synack(j->st, "invalid UoT v2 header");
            return;
        }
    }

    nk_srv_outbound *ob = NULL;
    int rfd = -1;
    if (is_connect) {
        int blocked = 0;
        char err[256] = { 0 };
        rfd = nk_srv_route_and_dial(j->cfg, j->inb, 1, host, port,
                                    10000,
                                    &ob, &blocked, err, sizeof(err));
        if (rfd < 0) {
            (void)nk_anytls_stream_send_synack(j->st, err[0] ? err : "udp dial failed");
            return;
        }
        if (nk_srv_check_resolved_block(j->cfg, j->inb, 1, host, port, rfd) != 0) {
            close(rfd);
            (void)nk_anytls_stream_send_synack(j->st, "blocked by route");
            return;
        }
    } else {
        /* Multi-target Cone NAT UDP socket (IPv4/IPv6 dual-stack if possible) */
        rfd = socket(AF_INET6, SOCK_DGRAM, 0);
        if (rfd >= 0) {
            int off = 0;
            setsockopt(rfd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
            struct sockaddr_in6 bind6;
            memset(&bind6, 0, sizeof(bind6));
            bind6.sin6_family = AF_INET6;
            if (bind(rfd, (struct sockaddr *)&bind6, sizeof(bind6)) != 0) {
                close(rfd);
                rfd = -1;
            }
        }
        if (rfd < 0) {
            rfd = socket(AF_INET, SOCK_DGRAM, 0);
            if (rfd < 0) {
                (void)nk_anytls_stream_send_synack(j->st, "udp socket failed");
                return;
            }
        }
    }

    if (nk_anytls_stream_send_synack(j->st, NULL) != 0) {
        close(rfd);
        return;
    }

    relay_down_arg darg;
    memset(&darg, 0, sizeof(darg));
    darg.st = j->st;
    darg.remote_fd = rfd;
    darg.cfg = j->cfg;
    darg.inb = j->inb;
    darg.ob = ob;
    snprintf(darg.email, sizeof(darg.email), "%s", j->email);
    darg.stop = j->stop;
    darg.is_uot_connect = is_connect;

    pthread_t dtid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, ANYTLS_SRV_STACK);
    int started = pthread_create(&dtid, &attr, uot_down_worker, &darg) == 0;
    pthread_attr_destroy(&attr);

    uint8_t dgram[ANYTLS_UOT_MAX];
    while (!nk_is_stopped((const int *)j->stop)) {
        char dhost[256] = { 0 };
        int dport = 0;
        if (!is_connect) {
            if (nk_uot_read_addr(j->st, dhost, &dport) != 0)
                break;
        }
        uint8_t lbuf[2];
        if (uot_read_full(j->st, lbuf, 2) != 0)
            break;
        size_t plen = ((size_t)lbuf[0] << 8) | lbuf[1];
        if (plen > sizeof(dgram))
            break;
        if (plen > 0 && uot_read_full(j->st, dgram, plen) != 0)
            break;

        if (is_connect) {
            if (send(rfd, dgram, plen, 0) < 0)
                break;
            nk_srv_stats_add_traffic(j->cfg->stats, j->inb, ob, j->email, (uint64_t)plen, 0);
        } else {
            int blocked = 0;
            nk_srv_outbound *rob = nk_srv_route_outbound(j->cfg, j->inb, 1, dhost, dport, &blocked);
            if (blocked)
                continue;
            struct addrinfo hints, *res = NULL;
            memset(&hints, 0, sizeof(hints));
            hints.ai_socktype = SOCK_DGRAM;
            char pstr[16];
            snprintf(pstr, sizeof(pstr), "%d", dport);
            if (getaddrinfo(dhost, pstr, &hints, &res) == 0 && res) {
                (void)sendto(rfd, dgram, plen, 0, res->ai_addr, res->ai_addrlen);
                freeaddrinfo(res);
                nk_srv_stats_add_traffic(j->cfg->stats, j->inb, rob, j->email, (uint64_t)plen, 0);
            }
        }
    }

    shutdown(rfd, SHUT_RDWR);
    if (started)
        pthread_join(dtid, NULL);
    close(rfd);
}

static void *anytls_stream_worker(void *arg)
{
    anytls_stream_job *j = (anytls_stream_job *)arg;
    char host[256] = { 0 };
    int port = 0;
    if (nk_anytls_read_socksaddr(j->st, host, &port) == 0) {
        if (!strcasecmp(host, NK_UOT_MAGIC_V2))
            handle_uot_stream(j, 1);
        else if (!strcasecmp(host, NK_UOT_MAGIC_V1))
            handle_uot_stream(j, 0);
        else
            handle_tcp_stream(j, host, port);
    }
    nk_anytls_stream_close(j->st);
    anytls_wg *wg = j->wg;
    free(j);
    pthread_mutex_lock(&wg->lock);
    if (--wg->active == 0)
        pthread_cond_signal(&wg->done);
    pthread_mutex_unlock(&wg->lock);
    return NULL;
}

void nk_srv_anytls_serve(nk_srv_cfg *cfg, nk_srv_inbound *inb, nk_srv_stream *s,
                         volatile int *stop)
{
    /* 1. Authenticate AnyTLS header: SHA256(password)[32] || uint16_be(pad0) || pad0 */
    uint8_t auth_hdr[34];
    if (srv_stream_read_full(s, auth_hdr, sizeof(auth_hdr)) != 0)
        return;
    char email[128] = { 0 };
    if (anytls_auth_hash(inb, auth_hdr, email) != 0) {
        NK_LOGD("[%s] anytls: authentication failed", inb->tag);
        return;
    }
    size_t pad0 = ((size_t)auth_hdr[32] << 8) | auth_hdr[33];
    if (pad0 > 16384)
        return;
    if (pad0 > 0) {
        uint8_t skip[1024];
        size_t rem = pad0;
        while (rem > 0) {
            size_t chunk = rem > sizeof(skip) ? sizeof(skip) : rem;
            if (srv_stream_read_full(s, skip, chunk) != 0)
                return;
            rem -= chunk;
        }
    }

    /* 2. Start multiplexed AnyTLS v2 server session */
    nk_anytls_padding pad;
    if (inb->anytls_padding && *inb->anytls_padding) {
        if (nk_anytls_padding_parse(&pad, inb->anytls_padding, strlen(inb->anytls_padding)) != 0)
            nk_anytls_padding_default(&pad);
    } else {
        nk_anytls_padding_default(&pad);
    }

    nk_anytls_io io = {
        .ctx = s,
        .read = srv_anytls_io_read,
        .write_all = srv_anytls_io_write,
        .shutdown = srv_anytls_io_shutdown,
        .close = srv_anytls_io_close
    };
    nk_anytls_sess_cfg scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.is_server = 1;
    scfg.padding = &pad;

    nk_anytls_session *sess = nk_anytls_session_new(io, &scfg);
    if (!sess)
        return;

    anytls_wg wg;
    pthread_mutex_init(&wg.lock, NULL);
    pthread_cond_init(&wg.done, NULL);
    wg.active = 0;

    while (!nk_is_stopped((const int *)stop) && !nk_anytls_session_dead(sess)) {
        nk_anytls_stream *st = nk_anytls_session_accept(sess, 250);
        if (!st)
            continue;
        anytls_stream_job *j = (anytls_stream_job *)calloc(1, sizeof(*j));
        if (!j) {
            nk_anytls_stream_close(st);
            continue;
        }
        j->cfg = cfg;
        j->inb = inb;
        j->st = st;
        snprintf(j->email, sizeof(j->email), "%s", email);
        j->stop = stop;
        j->wg = &wg;

        pthread_mutex_lock(&wg.lock);
        wg.active++;
        pthread_mutex_unlock(&wg.lock);

        pthread_t tid;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, ANYTLS_SRV_STACK);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&tid, &attr, anytls_stream_worker, j) != 0) {
            pthread_mutex_lock(&wg.lock);
            wg.active--;
            pthread_mutex_unlock(&wg.lock);
            nk_anytls_stream_close(st);
            free(j);
        }
        pthread_attr_destroy(&attr);
    }

    nk_anytls_session_wait_close(sess);
    pthread_mutex_lock(&wg.lock);
    while (wg.active > 0)
        pthread_cond_wait(&wg.done, &wg.lock);
    pthread_mutex_unlock(&wg.lock);
    pthread_cond_destroy(&wg.done);
    pthread_mutex_destroy(&wg.lock);
}
