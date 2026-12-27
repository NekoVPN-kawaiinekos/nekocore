/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

/* Server-side VLESS v0 request parsing, constant-time dynamic UUID auth,
 * multi-outbound geo/routing (freedom + SO_BINDTODEVICE/SO_MARK/sendThrough,
 * blackhole), active connection tracking, and per-user/inbound/outbound stats. */

#define VLESS_CMD_TCP 1
#define VLESS_CMD_UDP 2

static int ct_eq16(const uint8_t a[16], const uint8_t b[16])
{
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

int nk_srv_vless_auth_uuid(nk_srv_inbound *inb, const uint8_t uuid[16],
                           char email_out[128])
{
    if (email_out)
        email_out[0] = '\0';
    int found = 0;
    if (inb->clients_lock_init)
        pthread_rwlock_rdlock(&inb->clients_lock);
    for (size_t i = 0; i < inb->nclients; i++) {
        if (ct_eq16(inb->clients[i].uuid, uuid)) {
            found = 1;
            if (email_out && inb->clients[i].email)
                snprintf(email_out, 128, "%s", inb->clients[i].email);
        }
    }
    if (inb->clients_lock_init)
        pthread_rwlock_unlock(&inb->clients_lock);
    return found;
}

int nk_srv_vless_parse_header(nk_srv_inbound *inb, const uint8_t *buf, size_t len,
                              nk_srv_vless_req *req, size_t *consumed, char *err, size_t errlen)
{
    memset(req, 0, sizeof(*req));
    if (len < 1 + 16 + 1) {
        snprintf(err, errlen, "vless: truncated header");
        return -1;
    }
    if (buf[0] != 0) {
        snprintf(err, errlen, "vless: unsupported version %u", buf[0]);
        return -1;
    }
    if (!nk_srv_vless_auth_uuid(inb, buf + 1, req->email)) {
        snprintf(err, errlen, "vless: unauthorized uuid");
        return -1;
    }
    size_t addon_len = buf[17];
    size_t o = 18 + addon_len;
    if (o + 1 + 2 + 1 > len) {
        snprintf(err, errlen, "vless: truncated request body");
        return -1;
    }
    req->cmd = buf[o++];
    if (req->cmd != VLESS_CMD_TCP && req->cmd != VLESS_CMD_UDP) {
        snprintf(err, errlen, "vless: unsupported command %d", req->cmd);
        return -1;
    }
    req->port = ((int)buf[o] << 8) | buf[o + 1];
    o += 2;
    uint8_t atype = buf[o++];
    if (atype == 1) {
        if (o + 4 > len) {
            snprintf(err, errlen, "vless: truncated ipv4");
            return -1;
        }
        inet_ntop(AF_INET, buf + o, req->host, sizeof(req->host));
        o += 4;
    } else if (atype == 2) {
        if (o + 1 > len) {
            snprintf(err, errlen, "vless: truncated domain len");
            return -1;
        }
        size_t dlen = buf[o++];
        if (dlen == 0 || o + dlen > len || dlen >= sizeof(req->host)) {
            snprintf(err, errlen, "vless: invalid domain len %zu", dlen);
            return -1;
        }
        memcpy(req->host, buf + o, dlen);
        req->host[dlen] = '\0';
        o += dlen;
    } else if (atype == 3) {
        if (o + 16 > len) {
            snprintf(err, errlen, "vless: truncated ipv6");
            return -1;
        }
        inet_ntop(AF_INET6, buf + o, req->host, sizeof(req->host));
        o += 16;
    } else {
        snprintf(err, errlen, "vless: unknown addr type %u", atype);
        return -1;
    }
    *consumed = o;
    return 0;
}

static int vs_read_exact(nk_srv_vstream *vs, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = vs->read(vs->ctx, buf + got, n - got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static int read_vless_header_stream(nk_srv_inbound *inb, nk_srv_vstream *vs,
                                    nk_srv_vless_req *req, char *err, size_t errlen)
{
    uint8_t fixed[18];
    if (vs_read_exact(vs, fixed, 18) != 0) {
        snprintf(err, errlen, "vless: EOF before header");
        return -1;
    }
    if (fixed[0] != 0) {
        snprintf(err, errlen, "vless: unsupported version %u", fixed[0]);
        return -1;
    }
    if (!nk_srv_vless_auth_uuid(inb, fixed + 1, req->email)) {
        snprintf(err, errlen, "vless: unauthorized uuid");
        return -1;
    }
    size_t addon = fixed[17];
    uint8_t skip[256];
    if (addon > 0 && vs_read_exact(vs, skip, addon) != 0) {
        snprintf(err, errlen, "vless: truncated addons");
        return -1;
    }
    uint8_t meta[4];
    if (vs_read_exact(vs, meta, 4) != 0) {
        snprintf(err, errlen, "vless: truncated command/port/atype");
        return -1;
    }
    req->cmd = meta[0];
    if (req->cmd != VLESS_CMD_TCP && req->cmd != VLESS_CMD_UDP) {
        snprintf(err, errlen, "vless: unsupported command %d", req->cmd);
        return -1;
    }
    req->port = ((int)meta[1] << 8) | meta[2];
    uint8_t atype = meta[3];
    if (atype == 1) {
        uint8_t v4[4];
        if (vs_read_exact(vs, v4, 4) != 0)
            return -1;
        inet_ntop(AF_INET, v4, req->host, sizeof(req->host));
    } else if (atype == 2) {
        uint8_t dl = 0;
        if (vs_read_exact(vs, &dl, 1) != 0 || dl == 0)
            return -1;
        if (vs_read_exact(vs, (uint8_t *)req->host, dl) != 0)
            return -1;
        req->host[dl] = '\0';
    } else if (atype == 3) {
        uint8_t v6[16];
        if (vs_read_exact(vs, v6, 16) != 0)
            return -1;
        inet_ntop(AF_INET6, v6, req->host, sizeof(req->host));
    } else {
        snprintf(err, errlen, "vless: unknown addr type %u", atype);
        return -1;
    }
    return 0;
}

/* Dials an upstream TCP or UDP socket honoring freedom outbound bind_iface,
 * send_through, and fwmark, or delegates to VLESS outbound chaining. */
int nk_srv_dial_outbound(const nk_srv_outbound *ob, const char *host, int port, int is_udp,
                         int timeout_ms, char *err, size_t errlen)
{
    if (ob && ob->kind == NK_SRV_OB_VLESS)
        return nk_srv_chain_dial(ob, host, port, is_udp, timeout_ms, err, errlen);
    if (!ob || (!ob->bind_iface[0] && !ob->send_through[0] && ob->fwmark == 0)) {
        if (is_udp)
            return nk_udp_connect(host, port);
        int fd = nk_tcp_connect(host, port, timeout_ms, err, errlen);
        if (fd >= 0)
            nk_set_nodelay(fd);
        return fd;
    }

    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = is_udp ? SOCK_DGRAM : SOCK_STREAM;
    if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res) {
        snprintf(err, errlen, "resolve %s failed", host);
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        int s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0)
            continue;
#ifdef SO_BINDTODEVICE
        if (ob->bind_iface[0]) {
            if (setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, ob->bind_iface,
                           (socklen_t)(strlen(ob->bind_iface) + 1)) != 0) {
                NK_LOGW("outbound '%s': SO_BINDTODEVICE(%s): %s", ob->tag, ob->bind_iface,
                        strerror(errno));
            }
        }
#endif
#ifdef SO_MARK
        if (ob->fwmark != 0) {
            uint32_t m = ob->fwmark;
            (void)setsockopt(s, SOL_SOCKET, SO_MARK, &m, sizeof(m));
        }
#endif
        if (ob->send_through[0]) {
            if (ai->ai_family == AF_INET) {
                struct sockaddr_in b4;
                memset(&b4, 0, sizeof(b4));
                b4.sin_family = AF_INET;
                if (inet_pton(AF_INET, ob->send_through, &b4.sin_addr) == 1)
                    (void)bind(s, (struct sockaddr *)&b4, sizeof(b4));
            } else if (ai->ai_family == AF_INET6) {
                struct sockaddr_in6 b6;
                memset(&b6, 0, sizeof(b6));
                b6.sin6_family = AF_INET6;
                if (inet_pton(AF_INET6, ob->send_through, &b6.sin6_addr) == 1)
                    (void)bind(s, (struct sockaddr *)&b6, sizeof(b6));
            }
        }

        if (is_udp) {
            if (connect(s, ai->ai_addr, ai->ai_addrlen) == 0) {
                fd = s;
                break;
            }
            close(s);
            continue;
        }

        nk_set_nonblock(s, 1);
        int rc = connect(s, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) {
            nk_set_nonblock(s, 0);
            nk_set_nodelay(s);
            fd = s;
            break;
        }
        if (errno == EINPROGRESS) {
            struct pollfd pf = { s, POLLOUT, 0 };
            if (poll(&pf, 1, timeout_ms > 0 ? timeout_ms : 10000) > 0) {
                int soerr = 0;
                socklen_t sl = sizeof(soerr);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr == 0) {
                    nk_set_nonblock(s, 0);
                    nk_set_nodelay(s);
                    fd = s;
                    break;
                }
            }
        }
        close(s);
    }
    freeaddrinfo(res);
    if (fd < 0 && !err[0])
        snprintf(err, errlen, "connect %s:%d via %s failed", host, port, ob->tag);
    return fd;
}

typedef struct {
    nk_srv_cfg *cfg;
    nk_srv_inbound *inb;
    nk_srv_outbound *ob;
    const char *email;
    nk_srv_vstream *vs;
    int remote_fd;
    int is_udp;
    int idle_ms;
    volatile int *stop;
} relay_down_ctx;

static void *relay_down_thread(void *arg)
{
    relay_down_ctx *rc = (relay_down_ctx *)arg;
    uint8_t buf[16384];
    while (!nk_is_stopped((const int *)rc->stop)) {
        struct pollfd p = { rc->remote_fd, POLLIN, 0 };
        int pr = poll(&p, 1, rc->idle_ms > 0 ? rc->idle_ms : 60000);
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr <= 0)
            break;
        if (rc->is_udp) {
            ssize_t n = recv(rc->remote_fd, buf + 2, sizeof(buf) - 2, 0);
            if (n <= 0)
                break;
            buf[0] = (uint8_t)((size_t)n >> 8);
            buf[1] = (uint8_t)((size_t)n & 0xff);
            if (rc->vs->write(rc->vs->ctx, buf, (size_t)n + 2) != 0)
                break;
            nk_srv_stats_add_traffic(rc->cfg->stats, rc->inb, rc->ob, rc->email, 0, (uint64_t)n);
        } else {
            ssize_t n = recv(rc->remote_fd, buf, sizeof(buf), 0);
            if (n <= 0)
                break;
            if (rc->vs->write(rc->vs->ctx, buf, (size_t)n) != 0)
                break;
            nk_srv_stats_add_traffic(rc->cfg->stats, rc->inb, rc->ob, rc->email, 0, (uint64_t)n);
        }
    }
    return NULL;
}

static nk_srv_outbound *resolve_outbound(nk_srv_cfg *cfg, int act, int *is_block)
{
    *is_block = 0;
    if (act == NK_ROUTE_BLOCK) {
        *is_block = 1;
        return NULL;
    }
    int idx = cfg->default_ob_idx;
    if (act >= NK_SRV_ACT_OB_BASE && (size_t)(act - NK_SRV_ACT_OB_BASE) < cfg->noutbounds)
        idx = act - NK_SRV_ACT_OB_BASE;
    if (idx < 0 || (size_t)idx >= cfg->noutbounds)
        return NULL;
    nk_srv_outbound *ob = &cfg->outbounds[idx];
    if (ob->is_block || ob->disabled) {
        *is_block = 1;
        return NULL;
    }
    return ob;
}

nk_srv_outbound *nk_srv_route_outbound(nk_srv_cfg *cfg, nk_srv_inbound *inb, int is_udp,
                                       const char *host, int port, int *blocked_out)
{
    const char *ip_str = nk_ip_is_literal(host) ? host : NULL;
    int act = NK_SRV_ACT_OB_BASE + cfg->default_ob_idx;
    if (cfg->router && nk_router_has_rules(cfg->router))
        act = nk_router_match(cfg->router, inb ? inb->tag : NULL, is_udp, host, ip_str, port);
    if (act >= NK_SRV_ACT_BAL_BASE &&
        (size_t)(act - NK_SRV_ACT_BAL_BASE) < cfg->nbalancers) {
        int cand[4];
        size_t nc = nk_srv_balancer_pick(cfg, act - NK_SRV_ACT_BAL_BASE, cand, 4);
        if (nc > 0)
            return resolve_outbound(cfg, NK_SRV_ACT_OB_BASE + cand[0], blocked_out);
    }
    return resolve_outbound(cfg, act, blocked_out);
}

int nk_srv_route_and_dial(nk_srv_cfg *cfg, nk_srv_inbound *inb, int is_udp,
                          const char *host, int port, int timeout_ms,
                          nk_srv_outbound **ob_out, int *blocked_out,
                          char *err, size_t errlen)
{
    *blocked_out = 0;
    *ob_out = NULL;
    const char *ip_str = nk_ip_is_literal(host) ? host : NULL;
    int act = NK_SRV_ACT_OB_BASE + cfg->default_ob_idx;
    if (cfg->router && nk_router_has_rules(cfg->router))
        act = nk_router_match(cfg->router, inb ? inb->tag : NULL, is_udp, host, ip_str, port);

    if (act >= NK_SRV_ACT_BAL_BASE &&
        (size_t)(act - NK_SRV_ACT_BAL_BASE) < cfg->nbalancers) {
        int cands[16];
        size_t nc = nk_srv_balancer_pick(cfg, act - NK_SRV_ACT_BAL_BASE, cands, 16);
        for (size_t i = 0; i < nc; i++) {
            int blk = 0;
            nk_srv_outbound *ob = resolve_outbound(cfg, NK_SRV_ACT_OB_BASE + cands[i], &blk);
            if (blk || !ob)
                continue;
            err[0] = '\0';
            int fd = nk_srv_dial_outbound(ob, host, port, is_udp, timeout_ms, err, errlen);
            if (fd >= 0) {
                *ob_out = ob;
                return fd;
            }
            NK_LOGD("balancer failover: '%s' -> %s:%d failed (%s)", ob->tag, host, port, err);
        }
        if (!err[0])
            snprintf(err, errlen, "all balancer outbounds failed for %s:%d", host, port);
        return -1;
    }

    nk_srv_outbound *ob = resolve_outbound(cfg, act, blocked_out);
    if (*blocked_out)
        return -1;
    *ob_out = ob;
    return nk_srv_dial_outbound(ob, host, port, is_udp, timeout_ms, err, errlen);
}

int nk_srv_check_resolved_block(nk_srv_cfg *cfg, nk_srv_inbound *inb, int is_udp,
                                const char *host, int port, int remote_fd)
{
    if (nk_ip_is_literal(host) || !cfg->router || !nk_router_has_rules(cfg->router))
        return 0;
    struct sockaddr_storage peer;
    socklen_t plen = sizeof(peer);
    if (getpeername(remote_fd, (struct sockaddr *)&peer, &plen) != 0)
        return 0;
    char resolved[INET6_ADDRSTRLEN] = { 0 };
    if (peer.ss_family == AF_INET)
        inet_ntop(AF_INET, &((struct sockaddr_in *)&peer)->sin_addr, resolved, sizeof(resolved));
    else if (peer.ss_family == AF_INET6)
        inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&peer)->sin6_addr, resolved, sizeof(resolved));
    if (!resolved[0])
        return 0;
    return nk_router_match(cfg->router, inb ? inb->tag : NULL, is_udp, host, resolved, port) ==
           NK_ROUTE_BLOCK;
}

void nk_srv_vless_serve(nk_srv_cfg *cfg, nk_srv_inbound *inb,
                        nk_srv_vstream *vs, volatile int *stop)
{
    nk_srv_vless_req req;
    memset(&req, 0, sizeof(req));
    char err[512] = { 0 };
    if (read_vless_header_stream(inb, vs, &req, err, sizeof(err)) != 0) {
        NK_LOGD("[%s] %s", inb->tag ? inb->tag : "in", err);
        return;
    }

    int is_udp = req.cmd == VLESS_CMD_UDP;
    int blocked = 0;
    nk_srv_outbound *ob = NULL;
    int remote_fd = nk_srv_route_and_dial(cfg, inb, is_udp, req.host, req.port, 10000,
                                          &ob, &blocked, err, sizeof(err));
    if (blocked) {
        NK_LOGD("[%s] blocked %s %s:%d (user=%s)", inb->tag ? inb->tag : "in",
                is_udp ? "udp" : "tcp", req.host, req.port, req.email[0] ? req.email : "-");
        return;
    }
    if (remote_fd < 0) {
        NK_LOGD("[%s] dial %s %s:%d failed: %s", inb->tag ? inb->tag : "in",
                is_udp ? "udp" : "tcp", req.host, req.port, err);
        return;
    }

    /* Post-resolve routing check (catches domain -> private IP SSRF) */
    if (nk_srv_check_resolved_block(cfg, inb, is_udp, req.host, req.port, remote_fd)) {
        NK_LOGD("[%s] blocked resolved %s:%d", inb->tag ? inb->tag : "in", req.host, req.port);
        close(remote_fd);
        return;
    }

    static const uint8_t vless_ok[2] = { 0, 0 };
    if (vs->write(vs->ctx, vless_ok, 2) != 0) {
        close(remote_fd);
        return;
    }

    NK_LOGD("[%s] %s -> %s:%d via %s (user=%s ip=%s)", inb->tag ? inb->tag : "in",
            is_udp ? "udp" : "tcp", req.host, req.port, ob ? ob->tag : "direct",
            req.email[0] ? req.email : "-", vs->client_ip[0] ? vs->client_ip : "-");

    nk_srv_active_conn conn_node;
    int cfd = vs->fd_hint ? vs->fd_hint(vs->ctx) : -1;
    nk_srv_conn_register(cfg->stats, &conn_node, req.email, vs->client_ip, cfd, remote_fd);

    relay_down_ctx dctx;
    dctx.cfg = cfg;
    dctx.inb = inb;
    dctx.ob = ob;
    dctx.email = req.email;
    dctx.vs = vs;
    dctx.remote_fd = remote_fd;
    dctx.is_udp = is_udp;
    dctx.idle_ms = cfg->idle_timeout_ms > 0 ? cfg->idle_timeout_ms : 60000;
    dctx.stop = stop;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    pthread_t dtid;
    int started = pthread_create(&dtid, &attr, relay_down_thread, &dctx) == 0;
    pthread_attr_destroy(&attr);
    if (!started) {
        nk_srv_conn_unregister(cfg->stats, &conn_node);
        close(remote_fd);
        return;
    }

    uint8_t buf[16384];
    if (is_udp) {
        while (!nk_is_stopped((const int *)stop)) {
            uint8_t lh[2];
            if (vs_read_exact(vs, lh, 2) != 0)
                break;
            size_t dlen = ((size_t)lh[0] << 8) | lh[1];
            if (dlen == 0)
                continue;
            if (dlen > sizeof(buf))
                break;
            if (vs_read_exact(vs, buf, dlen) != 0)
                break;
            if (send(remote_fd, buf, dlen, NK_MSG_NOSIGNAL) < 0)
                break;
            nk_srv_stats_add_traffic(cfg->stats, inb, ob, req.email, (uint64_t)dlen, 0);
        }
    } else {
        while (!nk_is_stopped((const int *)stop)) {
            ssize_t n = vs->read(vs->ctx, buf, sizeof(buf));
            if (n <= 0)
                break;
            if (nk_write_all(remote_fd, buf, (size_t)n) != 0)
                break;
            nk_srv_stats_add_traffic(cfg->stats, inb, ob, req.email, (uint64_t)n, 0);
        }
    }

    shutdown(remote_fd, SHUT_WR);
    if (is_udp)
        shutdown(remote_fd, SHUT_RDWR);
    pthread_join(dtid, NULL);
    nk_srv_conn_unregister(cfg->stats, &conn_node);
    close(remote_fd);
}
