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

/* Server-side VLESS v0 request parsing, constant-time dynamic UUID auth,
 * multi-outbound geo/routing (freedom + SO_BINDTODEVICE/SO_MARK/sendThrough,
 * blackhole), active connection tracking, and per-user/inbound/outbound stats. */

#define VLESS_CMD_TCP 1
#define VLESS_CMD_UDP 2
#define VLESS_CMD_MUX 3

static int parse_vless_addons_vision(const uint8_t *addons, size_t len)
{
    /* Protobuf Addons { string Flow = 1; } -> 0x0a <len> <utf8> */
    size_t o = 0;
    while (o < len) {
        uint8_t tag = addons[o++];
        uint8_t wt = tag & 0x07u;
        uint8_t field = tag >> 3;
        if (wt == 2) {
            if (o >= len)
                return 0;
            size_t flen = addons[o++];
            if (o + flen > len)
                return 0;
            if (field == 1 && flen == 16 && memcmp(addons + o, "xtls-rprx-vision", 16) == 0)
                return 1;
            o += flen;
        } else if (wt == 0) {
            while (o < len && (addons[o++] & 0x80u))
                ;
        } else {
            return 0;
        }
    }
    return 0;
}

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
    if (o + 1 > len) {
        snprintf(err, errlen, "vless: truncated request body");
        return -1;
    }
    req->cmd = buf[o++];
    if (req->cmd == VLESS_CMD_MUX) {
        *consumed = o;
        return 0;
    }
    if (req->cmd != VLESS_CMD_TCP && req->cmd != VLESS_CMD_UDP) {
        snprintf(err, errlen, "vless: unsupported command %d", req->cmd);
        return -1;
    }
    if (o + 2 + 1 > len) {
        snprintf(err, errlen, "vless: truncated request body");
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
    memcpy(req->uuid, fixed + 1, 16);
    size_t addon = fixed[17];
    uint8_t skip[256];
    if (addon > 0) {
        if (vs_read_exact(vs, skip, addon) != 0) {
            snprintf(err, errlen, "vless: truncated addons");
            return -1;
        }
        req->is_vision = parse_vless_addons_vision(skip, addon);
    }
    uint8_t cmd = 0;
    if (vs_read_exact(vs, &cmd, 1) != 0) {
        snprintf(err, errlen, "vless: truncated command");
        return -1;
    }
    req->cmd = cmd;
    if (req->cmd == VLESS_CMD_MUX) {
        /* XUDP carries target address in the first XUDP frame (works over all transports). */
        return 0;
    }
    if (req->cmd != VLESS_CMD_TCP && req->cmd != VLESS_CMD_UDP) {
        snprintf(err, errlen, "vless: unsupported command %d", req->cmd);
        return -1;
    }
    uint8_t meta[3];
    if (vs_read_exact(vs, meta, 3) != 0) {
        snprintf(err, errlen, "vless: truncated port/atype");
        return -1;
    }
    req->port = ((int)meta[0] << 8) | meta[1];
    uint8_t atype = meta[2];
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
        if (fd >= 0) {
            nk_set_nodelay(fd);
            if (ob && ob->tcp_cc[0])
                (void)nk_set_tcp_congestion(fd, ob->tcp_cc);
        }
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
        (void)nk_set_tcp_congestion(s, ob->tcp_cc[0] ? ob->tcp_cc : NULL);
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
    nk_srv_stream *stream;
    nk_vision_state st;
    nk_vision_io io;
} srv_vision_ctx;

static ssize_t srv_vis_tls_read(void *ctx, void *buf, size_t len)
{
    return nk_srv_stream_read((nk_srv_stream *)ctx, buf, len);
}

static ssize_t srv_vis_tls_write(void *ctx, const void *buf, size_t len)
{
    return nk_srv_stream_write_all((nk_srv_stream *)ctx, buf, len) == 0 ? (ssize_t)len : -1;
}

static size_t srv_vis_drain_raw(void *ctx, void *buf, size_t len)
{
    return nk_srv_stream_drain_raw((nk_srv_stream *)ctx, buf, len);
}

static ssize_t srv_vis_vs_read(void *ctx, void *buf, size_t len)
{
    srv_vision_ctx *vc = (srv_vision_ctx *)ctx;
    return nk_vision_read(&vc->st, &vc->io, (uint8_t *)buf, len);
}

static int srv_vis_vs_write(void *ctx, const void *buf, size_t len)
{
    srv_vision_ctx *vc = (srv_vision_ctx *)ctx;
    char err[128];
    return nk_vision_write(&vc->st, &vc->io, NULL, 0, (const uint8_t *)buf, len, err, sizeof(err));
}

static void srv_vis_vs_close(void *ctx)
{
    (void)ctx;
}

static int srv_vis_vs_fd(void *ctx)
{
    srv_vision_ctx *vc = (srv_vision_ctx *)ctx;
    return vc->stream ? vc->stream->fd : -1;
}

typedef struct {
    nk_srv_cfg *cfg;
    nk_srv_inbound *inb;
    nk_srv_outbound *ob;
    const char *email;
    nk_srv_vstream *vs;
    int remote_fd;
    int is_udp;
    int is_xudp;
    int xudp_cone;
    uint16_t xudp_sid;
    int idle_ms;
    volatile int *stop;
} relay_down_ctx;

static void *relay_down_thread(void *arg)
{
    relay_down_ctx *rc = (relay_down_ctx *)arg;
    uint8_t buf[16384 + 40];
    while (!nk_is_stopped((const int *)rc->stop)) {
        struct pollfd p = { rc->remote_fd, POLLIN, 0 };
        int pr = poll(&p, 1, rc->idle_ms > 0 ? rc->idle_ms : 60000);
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr <= 0)
            break;
        if (rc->is_xudp) {
            struct sockaddr_storage src;
            socklen_t srclen = sizeof(src);
            ssize_t n;
            if (rc->xudp_cone) {
                memset(&src, 0, sizeof(src));
                n = recvfrom(rc->remote_fd, buf + 36, 16384, 0,
                             (struct sockaddr *)&src, &srclen);
            } else {
                n = recv(rc->remote_fd, buf + 36, 16384, 0);
            }
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                    continue;
                break;
            }
            if (n == 0) {
                if (rc->xudp_cone)
                    continue;
                break;
            }
            uint8_t hdr[32];
            size_t hlen = nk_srv_xudp_encode_reply_hdr(hdr, rc->xudp_sid,
                                                       rc->xudp_cone ? &src : NULL);
            size_t total_hdr = hlen + 2;
            uint8_t *frame = buf + 36 - total_hdr;
            memcpy(frame, hdr, hlen);
            frame[hlen] = (uint8_t)((size_t)n >> 8);
            frame[hlen + 1] = (uint8_t)((size_t)n & 0xff);
            if (rc->vs->write(rc->vs->ctx, frame, total_hdr + (size_t)n) != 0)
                break;
            nk_srv_stats_add_traffic(rc->cfg->stats, rc->inb, rc->ob, rc->email, 0, (uint64_t)n);
        } else if (rc->is_udp) {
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

int nk_srv_xudp_parse_addr(const uint8_t *buf, size_t len, char host[256], int *port)
{
    /* [net=2 UDP][port 2B][atype 1B][addr][optional trailing GlobalID] */
    if (!buf || len < 4 || buf[0] != 2)
        return -1;
    *port = ((int)buf[1] << 8) | buf[2];
    uint8_t atype = buf[3];
    size_t o = 4;
    if (atype == 1) {
        if (o + 4 > len)
            return -1;
        inet_ntop(AF_INET, buf + o, host, 256);
    } else if (atype == 2) {
        if (o + 1 > len)
            return -1;
        size_t dl = buf[o++];
        if (!dl || o + dl > len || dl >= 256)
            return -1;
        memcpy(host, buf + o, dl);
        host[dl] = '\0';
    } else if (atype == 3) {
        if (o + 16 > len)
            return -1;
        inet_ntop(AF_INET6, buf + o, host, 256);
    } else {
        return -1;
    }
    return 0;
}

size_t nk_srv_xudp_encode_reply_hdr(uint8_t out[32], uint16_t sid,
                                    const struct sockaddr_storage *src)
{
    /* [mlen 2B][sid 2B][status=2 Keep][opt=1 Data]([net=2][port 2B][atype][addr]) */
    size_t o = 2;
    out[o++] = (uint8_t)(sid >> 8);
    out[o++] = (uint8_t)(sid & 0xff);
    out[o++] = 2; /* Keep */
    out[o++] = 1; /* Data */
    if (src) {
        if (src->ss_family == AF_INET) {
            const struct sockaddr_in *s4 = (const struct sockaddr_in *)src;
            uint16_t p = ntohs(s4->sin_port);
            out[o++] = 2; /* UDP */
            out[o++] = (uint8_t)(p >> 8);
            out[o++] = (uint8_t)(p & 0xff);
            out[o++] = 1; /* IPv4 */
            memcpy(out + o, &s4->sin_addr, 4);
            o += 4;
        } else if (src->ss_family == AF_INET6) {
            const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)src;
            uint16_t p = ntohs(s6->sin6_port);
            out[o++] = 2; /* UDP */
            out[o++] = (uint8_t)(p >> 8);
            out[o++] = (uint8_t)(p & 0xff);
            if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
                out[o++] = 1; /* IPv4 */
                memcpy(out + o, s6->sin6_addr.s6_addr + 12, 4);
                o += 4;
            } else {
                out[o++] = 3; /* IPv6 */
                memcpy(out + o, &s6->sin6_addr, 16);
                o += 16;
            }
        }
    }
    size_t mlen = o - 2;
    out[0] = (uint8_t)(mlen >> 8);
    out[1] = (uint8_t)(mlen & 0xff);
    return o;
}

static int xudp_resolve_dst(int sock_family, const char *host, int port,
                            struct sockaddr_storage *dst, socklen_t *dstlen)
{
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = (sock_family == AF_INET) ? AF_INET : AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, port_s, &hints, &res) != 0 || !res)
        return -1;
    int ok = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (sock_family == AF_INET6 && ai->ai_family == AF_INET) {
            struct sockaddr_in6 v6;
            memset(&v6, 0, sizeof(v6));
            v6.sin6_family = AF_INET6;
            v6.sin6_port = ((struct sockaddr_in *)ai->ai_addr)->sin_port;
            v6.sin6_addr.s6_addr[10] = 0xff;
            v6.sin6_addr.s6_addr[11] = 0xff;
            memcpy(v6.sin6_addr.s6_addr + 12, &((struct sockaddr_in *)ai->ai_addr)->sin_addr, 4);
            memcpy(dst, &v6, sizeof(v6));
            *dstlen = sizeof(v6);
            ok = 0;
            break;
        }
        if (ai->ai_family == sock_family || sock_family == AF_UNSPEC) {
            memcpy(dst, ai->ai_addr, ai->ai_addrlen);
            *dstlen = (socklen_t)ai->ai_addrlen;
            ok = 0;
            break;
        }
    }
    freeaddrinfo(res);
    return ok;
}

static int xudp_check_dst_block(nk_srv_cfg *cfg, nk_srv_inbound *inb, const char *host, int port,
                                const struct sockaddr_storage *dst)
{
    if (!cfg->router || !nk_router_has_rules(cfg->router))
        return 0;
    char resolved[INET6_ADDRSTRLEN] = { 0 };
    if (dst->ss_family == AF_INET) {
        inet_ntop(AF_INET, &((const struct sockaddr_in *)dst)->sin_addr, resolved,
                  sizeof(resolved));
    } else if (dst->ss_family == AF_INET6) {
        const struct in6_addr *a6 = &((const struct sockaddr_in6 *)dst)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(a6)) {
            struct in_addr a4;
            memcpy(&a4, a6->s6_addr + 12, 4);
            inet_ntop(AF_INET, &a4, resolved, sizeof(resolved));
        } else {
            inet_ntop(AF_INET6, a6, resolved, sizeof(resolved));
        }
    }
    return nk_router_match(cfg->router, inb ? inb->tag : NULL, 1, host,
                           resolved[0] ? resolved : NULL, port) == NK_ROUTE_BLOCK;
}

static int xudp_open_cone_udp(const nk_srv_outbound *ob, int *sock_family_out)
{
    int fam = AF_INET6;
    if (ob && ob->send_through[0]) {
        struct in_addr a4;
        if (inet_pton(AF_INET, ob->send_through, &a4) == 1)
            fam = AF_INET;
    }
    int s = socket(fam, SOCK_DGRAM, 0);
    if (s < 0 && fam == AF_INET6) {
        fam = AF_INET;
        s = socket(AF_INET, SOCK_DGRAM, 0);
    }
    if (s < 0)
        return -1;
    if (fam == AF_INET6) {
        int zero = 0;
        if (setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) != 0) {
            close(s);
            fam = AF_INET;
            s = socket(AF_INET, SOCK_DGRAM, 0);
            if (s < 0)
                return -1;
        }
    }
#ifdef SO_BINDTODEVICE
    if (ob && ob->bind_iface[0]) {
        (void)setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, ob->bind_iface,
                         (socklen_t)(strlen(ob->bind_iface) + 1));
    }
#endif
#ifdef SO_MARK
    if (ob && ob->fwmark != 0) {
        uint32_t m = ob->fwmark;
        (void)setsockopt(s, SOL_SOCKET, SO_MARK, &m, sizeof(m));
    }
#endif
    if (ob && ob->send_through[0]) {
        if (fam == AF_INET) {
            struct sockaddr_in b4;
            memset(&b4, 0, sizeof(b4));
            b4.sin_family = AF_INET;
            if (inet_pton(AF_INET, ob->send_through, &b4.sin_addr) == 1)
                (void)bind(s, (struct sockaddr *)&b4, sizeof(b4));
        } else {
            struct sockaddr_in6 b6;
            memset(&b6, 0, sizeof(b6));
            b6.sin6_family = AF_INET6;
            if (inet_pton(AF_INET6, ob->send_through, &b6.sin6_addr) == 1)
                (void)bind(s, (struct sockaddr *)&b6, sizeof(b6));
        }
    }
    *sock_family_out = fam;
    return s;
}

static int srv_read_xudp_first(nk_srv_vstream *vs, uint16_t *sid_out, char host[256], int *port,
                               uint8_t *payload, size_t cap, size_t *plen_out)
{
    uint8_t mlb[2];
    if (vs_read_exact(vs, mlb, 2) != 0)
        return -1;
    size_t mlen = ((size_t)mlb[0] << 8) | mlb[1];
    if (mlen < 8 || mlen > 512)
        return -1;
    uint8_t meta[512];
    if (vs_read_exact(vs, meta, mlen) != 0)
        return -1;
    /* meta: [sid 2B][status=1 New][opt][net=2 UDP][port 2B][atype][addr][opt GlobalID 8B] */
    if (meta[2] != 1)
        return -1;
    *sid_out = ((uint16_t)meta[0] << 8) | meta[1];
    if (nk_srv_xudp_parse_addr(meta + 4, mlen - 4, host, port) != 0)
        return -1;
    *plen_out = 0;
    if (meta[3] & 1) {
        uint8_t plb[2];
        if (vs_read_exact(vs, plb, 2) != 0)
            return -1;
        size_t plen = ((size_t)plb[0] << 8) | plb[1];
        if (plen > cap)
            return -1;
        if (plen && vs_read_exact(vs, payload, plen) != 0)
            return -1;
        *plen_out = plen;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Server-side sing-mux (smux v2) over VLESS                          */
/* ------------------------------------------------------------------ */

static ssize_t srv_smux_io_read(void *ctx, void *buf, size_t len)
{
    nk_srv_vstream *vs = (nk_srv_vstream *)ctx;
    return vs->read(vs->ctx, buf, len);
}

static int srv_smux_io_write(void *ctx, const void *buf, size_t len)
{
    nk_srv_vstream *vs = (nk_srv_vstream *)ctx;
    return vs->write(vs->ctx, buf, len);
}

static void srv_smux_io_shutdown(void *ctx)
{
    nk_srv_vstream *vs = (nk_srv_vstream *)ctx;
    if (vs->fd_hint) {
        int fd = vs->fd_hint(vs->ctx);
        if (fd >= 0)
            shutdown(fd, SHUT_RDWR);
    }
}

static int srv_smux_io_poll(void *ctx, int timeout_ms)
{
    nk_srv_vstream *vs = (nk_srv_vstream *)ctx;
    if (vs->pending && vs->pending(vs->ctx))
        return 1;
    if (vs->raw_stream && nk_srv_stream_pending(vs->raw_stream))
        return 1;
    int fd = vs->fd_hint ? vs->fd_hint(vs->ctx) : -1;
    if (fd < 0)
        return 1;
    struct pollfd pf;
    pf.fd = fd;
    pf.events = POLLIN;
    pf.revents = 0;
    int r = poll(&pf, 1, timeout_ms);
    if (r < 0)
        return errno == EINTR ? 0 : -1;
    return r;
}

typedef struct {
    nk_smux_stream *st;
    int status_sent;
} srv_smux_vs_ctx;

static ssize_t srv_smux_vs_read(void *ctx, void *buf, size_t len)
{
    srv_smux_vs_ctx *sc = (srv_smux_vs_ctx *)ctx;
    return nk_smux_stream_read(sc->st, buf, len);
}

static int srv_smux_vs_write(void *ctx, const void *buf, size_t len)
{
    srv_smux_vs_ctx *sc = (srv_smux_vs_ctx *)ctx;
    char err[64];
    if (!sc->status_sent) {
        sc->status_sent = 1;
        if (len <= 16384u) {
            uint8_t tmp[1 + 16384];
            tmp[0] = NK_SINGMUX_STATUS_OK;
            if (len)
                memcpy(tmp + 1, buf, len);
            return nk_smux_stream_write(sc->st, tmp, 1u + len, err, sizeof(err));
        }
        uint8_t ok = NK_SINGMUX_STATUS_OK;
        if (nk_smux_stream_write(sc->st, &ok, 1, err, sizeof(err)) != 0)
            return -1;
    }
    return nk_smux_stream_write(sc->st, buf, len, err, sizeof(err));
}

static void srv_smux_vs_close(void *ctx)
{
    (void)ctx;
}

static int srv_smux_vs_fd(void *ctx)
{
    (void)ctx;
    return -1;
}

typedef struct {
    nk_srv_cfg *cfg;
    nk_srv_inbound *inb;
    nk_smux_stream *st;
    char email[128];
    char client_ip[48];
    volatile int *stop;
    int *drop_flag;
    pthread_mutex_t *wlock;
    pthread_cond_t *wcond;
    int *active_workers;
} srv_smux_stream_job;

static void *srv_smux_stream_thread(void *arg)
{
    srv_smux_stream_job *job = (srv_smux_stream_job *)arg;
    nk_smux_stream *st = job->st;
    int is_udp = 0, packet_addr = 0, port = 0;
    char host[256] = { 0 };

    if (nk_singmux_read_stream_req(st, &is_udp, &packet_addr, host, &port) != 0)
        goto done;
    if (packet_addr) {
        nk_singmux_write_stream_resp_err(st, "packet_addr unsupported");
        goto done;
    }

    int blocked = 0;
    nk_srv_outbound *ob = NULL;
    char err[256] = { 0 };
    int remote_fd = nk_srv_route_and_dial(job->cfg, job->inb, is_udp, host, port, 10000,
                                          &ob, &blocked, err, sizeof(err));
    if (blocked) {
        NK_LOGD("[%s] smux blocked %s %s:%d (user=%s)",
                job->inb->tag ? job->inb->tag : "in", is_udp ? "udp" : "tcp", host, port,
                job->email[0] ? job->email : "-");
        nk_singmux_write_stream_resp_err(st, "blocked by rules");
        goto done;
    }
    if (remote_fd < 0) {
        NK_LOGD("[%s] smux dial %s %s:%d failed: %s",
                job->inb->tag ? job->inb->tag : "in", is_udp ? "udp" : "tcp", host, port, err);
        nk_singmux_write_stream_resp_err(st, err[0] ? err : "dial failed");
        goto done;
    }
    if (nk_srv_check_resolved_block(job->cfg, job->inb, is_udp, host, port, remote_fd)) {
        close(remote_fd);
        nk_singmux_write_stream_resp_err(st, "blocked resolved address");
        goto done;
    }

    NK_LOGD("[%s] smux %s -> %s:%d via %s (user=%s ip=%s)",
            job->inb->tag ? job->inb->tag : "in", is_udp ? "udp" : "tcp", host, port,
            ob ? ob->tag : "direct", job->email[0] ? job->email : "-",
            job->client_ip[0] ? job->client_ip : "-");

    srv_smux_vs_ctx sctx;
    sctx.st = st;
    sctx.status_sent = 0;
    nk_srv_vstream svs;
    memset(&svs, 0, sizeof(svs));
    svs.ctx = &sctx;
    svs.read = srv_smux_vs_read;
    svs.write = srv_smux_vs_write;
    svs.close = srv_smux_vs_close;
    svs.fd_hint = srv_smux_vs_fd;
    snprintf(svs.client_ip, sizeof(svs.client_ip), "%s", job->client_ip);

    relay_down_ctx dctx;
    dctx.cfg = job->cfg;
    dctx.inb = job->inb;
    dctx.ob = ob;
    dctx.email = job->email;
    dctx.vs = &svs;
    dctx.remote_fd = remote_fd;
    dctx.is_udp = is_udp;
    dctx.is_xudp = 0;
    dctx.idle_ms = job->cfg->idle_timeout_ms > 0 ? job->cfg->idle_timeout_ms : 60000;
    dctx.stop = job->stop;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 128 * 1024);
    pthread_t dtid;
    int started = pthread_create(&dtid, &attr, relay_down_thread, &dctx) == 0;
    pthread_attr_destroy(&attr);
    if (!started) {
        close(remote_fd);
        goto done;
    }

    uint8_t buf[16384];
    if (is_udp) {
        while (!nk_is_stopped((const int *)job->stop) &&
               !__atomic_load_n(job->drop_flag, __ATOMIC_ACQUIRE)) {
            uint8_t lh[2];
            if (vs_read_exact(&svs, lh, 2) != 0)
                break;
            size_t dlen = ((size_t)lh[0] << 8) | lh[1];
            if (dlen == 0)
                continue;
            if (dlen > sizeof(buf))
                break;
            if (vs_read_exact(&svs, buf, dlen) != 0)
                break;
            if (send(remote_fd, buf, dlen, NK_MSG_NOSIGNAL) < 0)
                break;
            nk_srv_stats_add_traffic(job->cfg->stats, job->inb, ob, job->email, (uint64_t)dlen, 0);
        }
    } else {
        while (!nk_is_stopped((const int *)job->stop) &&
               !__atomic_load_n(job->drop_flag, __ATOMIC_ACQUIRE)) {
            ssize_t n = nk_smux_stream_read(st, buf, sizeof(buf));
            if (n <= 0)
                break;
            if (nk_write_all(remote_fd, buf, (size_t)n) != 0)
                break;
            nk_srv_stats_add_traffic(job->cfg->stats, job->inb, ob, job->email, (uint64_t)n, 0);
        }
    }

    shutdown(remote_fd, SHUT_WR);
    if (is_udp)
        shutdown(remote_fd, SHUT_RDWR);
    pthread_join(dtid, NULL);
    close(remote_fd);

done:
    nk_smux_stream_close(st);
    pthread_mutex_lock(job->wlock);
    (*job->active_workers)--;
    if (*job->active_workers == 0)
        pthread_cond_signal(job->wcond);
    pthread_mutex_unlock(job->wlock);
    free(job);
    return NULL;
}

static void srv_handle_singmux(nk_srv_cfg *cfg, nk_srv_inbound *inb, nk_srv_vstream *vs,
                               const nk_srv_vless_req *req, volatile int *stop)
{
    static const uint8_t vless_ok[2] = { 0, 0 };
    if (vs->write(vs->ctx, vless_ok, 2) != 0)
        return;

    nk_smux_io io;
    io.ctx = vs;
    io.read = srv_smux_io_read;
    io.write_all = srv_smux_io_write;
    io.shutdown = srv_smux_io_shutdown;
    io.close = NULL;
    io.poll_read = srv_smux_io_poll;

    int proto = -1, padding = 0;
    if (nk_singmux_read_session_req(&io, &proto, &padding) != 0) {
        NK_LOGD("[%s] sing-mux: bad session header", inb->tag ? inb->tag : "in");
        return;
    }
    if (proto != NK_SINGMUX_PROTO_SMUX) {
        NK_LOGD("[%s] sing-mux: unsupported mux protocol %d (only smux=0 supported)",
                inb->tag ? inb->tag : "in", proto);
        return;
    }
    if (inb->smux_require_padding && !padding) {
        NK_LOGD("[%s] sing-mux: rejected unpadded session", inb->tag ? inb->tag : "in");
        return;
    }

    nk_singmux_pad pad;
    if (padding) {
        nk_singmux_pad_init(&pad, io, 0);
        io = nk_singmux_pad_io(&pad);
    }

    nk_smux_cfg scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.is_server = 1;
    scfg.version = 2;
    scfg.max_stream_buf = 512u * 1024u;
    scfg.max_recv_buf = 4u * 1024u * 1024u;
    scfg.max_streams = 256u;

    nk_smux_session *sess = nk_smux_session_new(io, &scfg);
    if (!sess) {
        if (padding)
            free(pad.wbuf);
        return;
    }

    NK_LOGD("[%s] sing-mux smux session started (padding=%d user=%s ip=%s)",
            inb->tag ? inb->tag : "in", padding, req->email[0] ? req->email : "-",
            vs->client_ip[0] ? vs->client_ip : "-");

    int drop_flag = 0;
    nk_srv_active_conn conn_node;
    int cfd = vs->fd_hint ? vs->fd_hint(vs->ctx) : -1;
    nk_srv_conn_register(cfg->stats, &conn_node, req->email, vs->client_ip, cfd, -1);
    conn_node.drop_flag = &drop_flag;

    pthread_mutex_t wlock;
    pthread_cond_t wcond;
    pthread_mutex_init(&wlock, NULL);
    pthread_cond_init(&wcond, NULL);
    int active_workers = 0;

    while (!nk_is_stopped((const int *)stop) &&
           !__atomic_load_n(&drop_flag, __ATOMIC_ACQUIRE)) {
        nk_smux_stream *st = nk_smux_session_accept(sess, 1000);
        if (!st) {
            if (nk_smux_session_dead(sess))
                break;
            continue;
        }
        srv_smux_stream_job *job = (srv_smux_stream_job *)calloc(1, sizeof(*job));
        if (!job) {
            nk_smux_stream_close(st);
            continue;
        }
        job->cfg = cfg;
        job->inb = inb;
        job->st = st;
        snprintf(job->email, sizeof(job->email), "%s", req->email);
        snprintf(job->client_ip, sizeof(job->client_ip), "%s", vs->client_ip);
        job->stop = stop;
        job->drop_flag = &drop_flag;
        job->wlock = &wlock;
        job->wcond = &wcond;
        job->active_workers = &active_workers;

        pthread_mutex_lock(&wlock);
        active_workers++;
        pthread_mutex_unlock(&wlock);

        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 192 * 1024);
        pthread_t th;
        int rc = pthread_create(&th, &attr, srv_smux_stream_thread, job);
        pthread_attr_destroy(&attr);
        if (rc != 0) {
            pthread_mutex_lock(&wlock);
            active_workers--;
            pthread_mutex_unlock(&wlock);
            nk_smux_stream_close(st);
            free(job);
            continue;
        }
        pthread_detach(th);
    }

    nk_smux_session_wait_close(sess);
    pthread_mutex_lock(&wlock);
    while (active_workers > 0)
        pthread_cond_wait(&wcond, &wlock);
    pthread_mutex_unlock(&wlock);

    nk_srv_conn_unregister(cfg->stats, &conn_node);
    pthread_cond_destroy(&wcond);
    pthread_mutex_destroy(&wlock);
    if (padding)
        free(pad.wbuf);
}

typedef struct {
    nk_venc_conn *conn;
    nk_srv_vstream *raw;
} srv_venc_ctx;

static ssize_t srv_venc_raw_read(void *ctx, void *buf, size_t len)
{
    nk_srv_vstream *vs = (nk_srv_vstream *)ctx;
    return vs->read(vs->ctx, buf, len);
}

static int srv_venc_raw_write(void *ctx, const void *buf, size_t len)
{
    nk_srv_vstream *vs = (nk_srv_vstream *)ctx;
    return vs->write(vs->ctx, buf, len);
}

static ssize_t srv_venc_vs_read(void *ctx, void *buf, size_t len)
{
    srv_venc_ctx *vc = (srv_venc_ctx *)ctx;
    return nk_venc_conn_read(vc->conn, buf, len);
}

static int srv_venc_vs_write(void *ctx, const void *buf, size_t len)
{
    srv_venc_ctx *vc = (srv_venc_ctx *)ctx;
    char err[128];
    return nk_venc_conn_write(vc->conn, buf, len, err, sizeof(err));
}

static void srv_venc_vs_close(void *ctx)
{
    srv_venc_ctx *vc = (srv_venc_ctx *)ctx;
    if (vc->raw->close)
        vc->raw->close(vc->raw->ctx);
}

static int srv_venc_vs_fd(void *ctx)
{
    srv_venc_ctx *vc = (srv_venc_ctx *)ctx;
    return vc->raw->fd_hint ? vc->raw->fd_hint(vc->raw->ctx) : -1;
}

static int srv_venc_vs_pending(void *ctx)
{
    srv_venc_ctx *vc = (srv_venc_ctx *)ctx;
    if (nk_venc_conn_pending(vc->conn))
        return 1;
    if (vc->raw->pending && vc->raw->pending(vc->raw->ctx))
        return 1;
    return vc->raw->raw_stream && nk_srv_stream_pending(vc->raw->raw_stream);
}

static void nk_srv_vless_serve_inner(nk_srv_cfg *cfg, nk_srv_inbound *inb,
                                     nk_srv_vstream *vs, volatile int *stop);

void nk_srv_vless_serve(nk_srv_cfg *cfg, nk_srv_inbound *inb,
                        nk_srv_vstream *vs, volatile int *stop)
{
    if (inb->venc) {
        nk_venc_io io;
        io.ctx = vs;
        io.read = srv_venc_raw_read;
        io.write_all = srv_venc_raw_write;
        char herr[256] = { 0 };
        nk_venc_conn *vc = nk_venc_server_handshake(inb->venc, io, herr, sizeof(herr));
        if (!vc) {
            NK_LOGD("[%s] %s", inb->tag ? inb->tag : "in", herr);
            return;
        }
        srv_venc_ctx vctx;
        vctx.conn = vc;
        vctx.raw = vs;
        nk_srv_vstream enc_vs;
        memset(&enc_vs, 0, sizeof(enc_vs));
        enc_vs.ctx = &vctx;
        enc_vs.read = srv_venc_vs_read;
        enc_vs.write = srv_venc_vs_write;
        enc_vs.close = srv_venc_vs_close;
        enc_vs.fd_hint = srv_venc_vs_fd;
        enc_vs.pending = srv_venc_vs_pending;
        enc_vs.raw_stream = NULL;
        snprintf(enc_vs.client_ip, sizeof(enc_vs.client_ip), "%s", vs->client_ip);
        nk_srv_vless_serve_inner(cfg, inb, &enc_vs, stop);
        nk_venc_conn_free(vc);
        return;
    }
    nk_srv_vless_serve_inner(cfg, inb, vs, stop);
}

static void nk_srv_vless_serve_inner(nk_srv_cfg *cfg, nk_srv_inbound *inb,
                                     nk_srv_vstream *vs, volatile int *stop)
{
    nk_srv_vless_req req;
    memset(&req, 0, sizeof(req));
    char err[512] = { 0 };
    if (read_vless_header_stream(inb, vs, &req, err, sizeof(err)) != 0) {
        NK_LOGD("[%s] %s", inb->tag ? inb->tag : "in", err);
        return;
    }

    if (!req.is_vision && req.cmd == VLESS_CMD_TCP && req.port == NK_SINGMUX_PORT &&
        strcasecmp(req.host, NK_SINGMUX_HOST) == 0) {
        srv_handle_singmux(cfg, inb, vs, &req, stop);
        return;
    }

    int use_vision = req.is_vision && vs->raw_stream &&
                     (vs->raw_stream->kind == NK_SRV_STREAM_REALITY ||
                      vs->raw_stream->kind == NK_SRV_STREAM_ECH ||
                      vs->raw_stream->kind == NK_SRV_STREAM_TLS);
    if (req.is_vision && !use_vision) {
        NK_LOGD("[%s] vless: vision requires raw TLS/REALITY transport",
                inb->tag ? inb->tag : "in");
        return;
    }

    srv_vision_ctx vctx;
    nk_srv_vstream vis_vs;
    nk_srv_vstream *io_vs = vs;
    if (use_vision) {
        memset(&vctx, 0, sizeof(vctx));
        vctx.stream = vs->raw_stream;
        nk_vision_init(&vctx.st, req.uuid, 1);
        vctx.io.raw_fd = vs->raw_stream->fd;
        vctx.io.tls_read = srv_vis_tls_read;
        vctx.io.tls_write = srv_vis_tls_write;
        vctx.io.drain_raw = srv_vis_drain_raw;
        vctx.io.ctx = vs->raw_stream;
        vis_vs.ctx = &vctx;
        vis_vs.read = srv_vis_vs_read;
        vis_vs.write = srv_vis_vs_write;
        vis_vs.close = srv_vis_vs_close;
        vis_vs.fd_hint = srv_vis_vs_fd;
        vis_vs.raw_stream = vs->raw_stream;
        snprintf(vis_vs.client_ip, sizeof(vis_vs.client_ip), "%s", vs->client_ip);
        io_vs = &vis_vs;
    }

    int is_xudp = (req.cmd == VLESS_CMD_MUX);
    int is_udp = (req.cmd == VLESS_CMD_UDP) || is_xudp;
    uint16_t xudp_sid = 0;
    int xudp_cone = 0;
    int xudp_fam = AF_INET;
    struct sockaddr_storage xudp_default_dst;
    socklen_t xudp_default_dstlen = 0;
    memset(&xudp_default_dst, 0, sizeof(xudp_default_dst));
    uint8_t first_dgram[16384];
    size_t first_dgram_len = 0;

    if (is_xudp) {
        if (srv_read_xudp_first(io_vs, &xudp_sid, req.host, &req.port, first_dgram,
                                sizeof(first_dgram), &first_dgram_len) != 0) {
            if (use_vision)
                nk_vision_destroy(&vctx.st);
            return;
        }
    }

    int blocked = 0;
    nk_srv_outbound *ob = NULL;
    int remote_fd = -1;
    if (is_xudp) {
        ob = nk_srv_route_outbound(cfg, inb, 1, req.host, req.port, &blocked);
        if (!blocked && (!ob || ob->kind == NK_SRV_OB_FREEDOM)) {
            remote_fd = xudp_open_cone_udp(ob, &xudp_fam);
            if (remote_fd < 0) {
                snprintf(err, sizeof(err), "xudp: socket failed");
            } else if (xudp_resolve_dst(xudp_fam, req.host, req.port, &xudp_default_dst,
                                        &xudp_default_dstlen) != 0) {
                snprintf(err, sizeof(err), "xudp: resolve %s:%d failed", req.host, req.port);
                close(remote_fd);
                remote_fd = -1;
            } else if (xudp_check_dst_block(cfg, inb, req.host, req.port, &xudp_default_dst)) {
                blocked = 1;
                close(remote_fd);
                remote_fd = -1;
            } else {
                xudp_cone = 1;
            }
        } else if (!blocked) {
            remote_fd = nk_srv_route_and_dial(cfg, inb, 1, req.host, req.port, 10000,
                                              &ob, &blocked, err, sizeof(err));
        }
    } else {
        remote_fd = nk_srv_route_and_dial(cfg, inb, is_udp, req.host, req.port, 10000,
                                          &ob, &blocked, err, sizeof(err));
    }
    if (blocked) {
        NK_LOGD("[%s] blocked %s %s:%d (user=%s)", inb->tag ? inb->tag : "in",
                is_udp ? "udp" : "tcp", req.host, req.port, req.email[0] ? req.email : "-");
        if (use_vision)
            nk_vision_destroy(&vctx.st);
        return;
    }
    if (remote_fd < 0) {
        NK_LOGD("[%s] dial %s %s:%d failed: %s", inb->tag ? inb->tag : "in",
                is_udp ? "udp" : "tcp", req.host, req.port, err);
        if (use_vision)
            nk_vision_destroy(&vctx.st);
        return;
    }

    /* Post-resolve routing check (catches domain -> private IP SSRF) */
    if (!xudp_cone && nk_srv_check_resolved_block(cfg, inb, is_udp, req.host, req.port, remote_fd)) {
        NK_LOGD("[%s] blocked resolved %s:%d", inb->tag ? inb->tag : "in", req.host, req.port);
        close(remote_fd);
        if (use_vision)
            nk_vision_destroy(&vctx.st);
        return;
    }

    /* VLESS response header is always sent unpadded on outer TLS before Vision starts. */
    static const uint8_t vless_ok[2] = { 0, 0 };
    if (vs->write(vs->ctx, vless_ok, 2) != 0) {
        close(remote_fd);
        if (use_vision)
            nk_vision_destroy(&vctx.st);
        return;
    }

    if (is_xudp && first_dgram_len > 0) {
        ssize_t sn = xudp_cone
                         ? sendto(remote_fd, first_dgram, first_dgram_len, NK_MSG_NOSIGNAL,
                                  (struct sockaddr *)&xudp_default_dst, xudp_default_dstlen)
                         : send(remote_fd, first_dgram, first_dgram_len, NK_MSG_NOSIGNAL);
        if (sn < 0) {
            close(remote_fd);
            if (use_vision)
                nk_vision_destroy(&vctx.st);
            return;
        }
        nk_srv_stats_add_traffic(cfg->stats, inb, ob, req.email, (uint64_t)first_dgram_len, 0);
    }

    NK_LOGD("[%s] %s%s -> %s:%d via %s (user=%s ip=%s)", inb->tag ? inb->tag : "in",
            is_xudp ? "xudp" : (is_udp ? "udp" : "tcp"), use_vision ? "+vision" : "", req.host,
            req.port, ob ? ob->tag : "direct", req.email[0] ? req.email : "-",
            vs->client_ip[0] ? vs->client_ip : "-");

    nk_srv_active_conn conn_node;
    int cfd = vs->fd_hint ? vs->fd_hint(vs->ctx) : -1;
    nk_srv_conn_register(cfg->stats, &conn_node, req.email, vs->client_ip, cfd, remote_fd);

    relay_down_ctx dctx;
    dctx.cfg = cfg;
    dctx.inb = inb;
    dctx.ob = ob;
    dctx.email = req.email;
    dctx.vs = io_vs;
    dctx.remote_fd = remote_fd;
    dctx.is_udp = is_udp;
    dctx.is_xudp = is_xudp;
    dctx.xudp_cone = xudp_cone;
    dctx.xudp_sid = xudp_sid;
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
        if (use_vision)
            nk_vision_destroy(&vctx.st);
        return;
    }

    uint8_t buf[16384];
    if (is_xudp) {
        while (!nk_is_stopped((const int *)stop)) {
            uint8_t mlb[2];
            if (vs_read_exact(io_vs, mlb, 2) != 0)
                break;
            size_t mlen = ((size_t)mlb[0] << 8) | mlb[1];
            if (mlen < 4 || mlen > 512)
                break;
            uint8_t meta[512];
            if (vs_read_exact(io_vs, meta, mlen) != 0)
                break;
            uint8_t status = meta[2];
            uint8_t opt = meta[3];
            if (status == 3)
                break;
            size_t dlen = 0;
            if (opt & 1) {
                uint8_t plb[2];
                if (vs_read_exact(io_vs, plb, 2) != 0)
                    break;
                dlen = ((size_t)plb[0] << 8) | plb[1];
                if (dlen > sizeof(buf))
                    break;
                if (dlen && vs_read_exact(io_vs, buf, dlen) != 0)
                    break;
            }
            if (status == 4 || dlen == 0)
                continue;
            if (xudp_cone) {
                struct sockaddr_storage pkt_dst = xudp_default_dst;
                socklen_t pkt_dstlen = xudp_default_dstlen;
                if (mlen > 4 && meta[4] == 2) {
                    char phost[256];
                    int pport = 0;
                    if (nk_srv_xudp_parse_addr(meta + 4, mlen - 4, phost, &pport) != 0)
                        continue;
                    int pblk = 0;
                    (void)nk_srv_route_outbound(cfg, inb, 1, phost, pport, &pblk);
                    if (pblk)
                        continue;
                    if (xudp_resolve_dst(xudp_fam, phost, pport, &pkt_dst, &pkt_dstlen) != 0)
                        continue;
                    if (xudp_check_dst_block(cfg, inb, phost, pport, &pkt_dst))
                        continue;
                }
                if (sendto(remote_fd, buf, dlen, NK_MSG_NOSIGNAL,
                           (struct sockaddr *)&pkt_dst, pkt_dstlen) < 0)
                    continue;
            } else {
                if (send(remote_fd, buf, dlen, NK_MSG_NOSIGNAL) < 0)
                    break;
            }
            nk_srv_stats_add_traffic(cfg->stats, inb, ob, req.email, (uint64_t)dlen, 0);
        }
    } else if (is_udp) {
        while (!nk_is_stopped((const int *)stop)) {
            uint8_t lh[2];
            if (vs_read_exact(io_vs, lh, 2) != 0)
                break;
            size_t dlen = ((size_t)lh[0] << 8) | lh[1];
            if (dlen == 0)
                continue;
            if (dlen > sizeof(buf))
                break;
            if (vs_read_exact(io_vs, buf, dlen) != 0)
                break;
            if (send(remote_fd, buf, dlen, NK_MSG_NOSIGNAL) < 0)
                break;
            nk_srv_stats_add_traffic(cfg->stats, inb, ob, req.email, (uint64_t)dlen, 0);
        }
    } else {
        while (!nk_is_stopped((const int *)stop)) {
            ssize_t n = io_vs->read(io_vs->ctx, buf, sizeof(buf));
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
    if (use_vision)
        nk_vision_destroy(&vctx.st);
}
