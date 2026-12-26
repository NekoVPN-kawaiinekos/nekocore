/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

/* Server-side VLESS v0 request parsing, constant-time UUID authentication,
 * geo/routing policy check, and TCP/UDP direct relay. */

#define VLESS_CMD_TCP 1
#define VLESS_CMD_UDP 2

static int ct_eq16(const uint8_t a[16], const uint8_t b[16])
{
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

int nk_srv_vless_auth_uuid(const nk_srv_inbound *inb, const uint8_t uuid[16],
                           const nk_srv_client **out_client)
{
    int found = 0;
    const nk_srv_client *hit = NULL;
    for (size_t i = 0; i < inb->nclients; i++) {
        if (ct_eq16(inb->clients[i].uuid, uuid)) {
            found = 1;
            hit = &inb->clients[i];
        }
    }
    if (out_client)
        *out_client = hit;
    return found;
}

int nk_srv_vless_parse_header(const nk_srv_inbound *inb, const uint8_t *buf, size_t len,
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
    if (!nk_srv_vless_auth_uuid(inb, buf + 1, &req->client)) {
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

static int read_vless_header_stream(const nk_srv_inbound *inb, nk_srv_vstream *vs,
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
    if (!nk_srv_vless_auth_uuid(inb, fixed + 1, &req->client)) {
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

typedef struct {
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
        } else {
            ssize_t n = recv(rc->remote_fd, buf, sizeof(buf), 0);
            if (n <= 0)
                break;
            if (rc->vs->write(rc->vs->ctx, buf, (size_t)n) != 0)
                break;
        }
    }
    return NULL;
}

void nk_srv_vless_serve(const nk_srv_cfg *cfg, const nk_srv_inbound *inb,
                        nk_srv_vstream *vs, volatile int *stop)
{
    nk_srv_vless_req req;
    memset(&req, 0, sizeof(req));
    char err[160] = { 0 };
    if (read_vless_header_stream(inb, vs, &req, err, sizeof(err)) != 0) {
        NK_LOGD("[%s] %s", inb->tag ? inb->tag : "in", err);
        return;
    }

    int is_udp = req.cmd == VLESS_CMD_UDP;
    const char *ip_str = nk_ip_is_literal(req.host) ? req.host : NULL;

    /* Evaluate server-side routing rules (e.g. geoip:private -> block) */
    if (cfg->router && nk_router_has_rules(cfg->router)) {
        int act = nk_router_match(cfg->router, inb->tag, is_udp, req.host, ip_str, req.port);
        if (act == NK_ROUTE_BLOCK) {
            NK_LOGD("[%s] blocked %s %s:%d (user=%s)", inb->tag ? inb->tag : "in",
                    is_udp ? "udp" : "tcp", req.host, req.port,
                    req.client && req.client->email ? req.client->email : "-");
            return;
        }
    }

    int remote_fd;
    if (is_udp) {
        remote_fd = nk_udp_connect(req.host, req.port);
    } else {
        remote_fd = nk_tcp_connect(req.host, req.port, 10000, err, sizeof(err));
        if (remote_fd >= 0)
            nk_set_nodelay(remote_fd);
    }
    if (remote_fd < 0) {
        NK_LOGD("[%s] dial %s %s:%d failed: %s", inb->tag ? inb->tag : "in",
                is_udp ? "udp" : "tcp", req.host, req.port, err);
        return;
    }

    /* Also check resolved peer IP against routing rules (SSRF protection when client sent a domain) */
    if (!ip_str && cfg->router && nk_router_has_rules(cfg->router)) {
        struct sockaddr_storage peer;
        socklen_t plen = sizeof(peer);
        if (getpeername(remote_fd, (struct sockaddr *)&peer, &plen) == 0) {
            char resolved[INET6_ADDRSTRLEN] = { 0 };
            if (peer.ss_family == AF_INET)
                inet_ntop(AF_INET, &((struct sockaddr_in *)&peer)->sin_addr, resolved, sizeof(resolved));
            else if (peer.ss_family == AF_INET6)
                inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&peer)->sin6_addr, resolved, sizeof(resolved));
            if (resolved[0] &&
                nk_router_match(cfg->router, inb->tag, is_udp, req.host, resolved, req.port) == NK_ROUTE_BLOCK) {
                NK_LOGD("[%s] blocked resolved %s (%s):%d", inb->tag ? inb->tag : "in",
                        req.host, resolved, req.port);
                close(remote_fd);
                return;
            }
        }
    }

    /* Send VLESS v0 response header (version=0, addons_len=0) */
    static const uint8_t vless_ok[2] = { 0, 0 };
    if (vs->write(vs->ctx, vless_ok, 2) != 0) {
        close(remote_fd);
        return;
    }

    NK_LOGD("[%s] %s -> %s:%d (user=%s)", inb->tag ? inb->tag : "in",
            is_udp ? "udp" : "tcp", req.host, req.port,
            req.client && req.client->email ? req.client->email : "-");

    relay_down_ctx dctx;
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
        close(remote_fd);
        return;
    }

    /* Pump uplink (client -> remote) on current thread */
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
        }
    } else {
        while (!nk_is_stopped((const int *)stop)) {
            ssize_t n = vs->read(vs->ctx, buf, sizeof(buf));
            if (n <= 0)
                break;
            if (nk_write_all(remote_fd, buf, (size_t)n) != 0)
                break;
        }
    }

    shutdown(remote_fd, SHUT_WR);
    if (is_udp)
        shutdown(remote_fd, SHUT_RDWR);
    pthread_join(dtid, NULL);
    close(remote_fd);
}
