/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"
#include "h3mux.h"

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Server-side VLESS outbound chaining (XHTTP / WS / HTTPUpgrade / gRPC / TCP
 * over TLS or REALITY) and outbound balancers (leastPing / roundRobin / random)
 * with lightweight TCP-RTT health probing and automatic dial failover. */

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

int nk_srv_chain_prepare_outbound(nk_srv_outbound *ob, char *err, size_t errlen)
{
    if (!ob || ob->kind != NK_SRV_OB_VLESS || !ob->vless)
        return 0;
    const nk_outbound *v = ob->vless;
    memset(&ob->vless_tls, 0, sizeof(ob->vless_tls));
    ob->vless_tls.sni = v->sni && *v->sni ? v->sni
                        : v->xp_host && *v->xp_host ? v->xp_host
                        : v->grpc_authority && *v->grpc_authority ? v->grpc_authority
                                                                  : v->addr;
    if (v->security == NK_SEC_REALITY) {
        size_t plen = 0;
        if (!v->r_pubkey ||
            nk_base64_url_decode(v->r_pubkey, strlen(v->r_pubkey), ob->reality_pub, 32, &plen) != 0 ||
            plen != 32) {
            snprintf(err, errlen, "outbound '%s': invalid REALITY publicKey", ob->tag);
            return -1;
        }
        ob->reality_sid_len = 0;
        if (v->r_shortid && *v->r_shortid) {
            const char *h = v->r_shortid;
            size_t n = strlen(h);
            if (n > 16 || (n & 1) || strspn(h, "0123456789abcdefABCDEF") != n) {
                snprintf(err, errlen, "outbound '%s': invalid REALITY shortId", ob->tag);
                return -1;
            }
            while (h[0] && h[1] && ob->reality_sid_len < 8) {
                int hi = h[0] <= '9' ? h[0] - '0' : (h[0] | 32) - 'a' + 10;
                int lo = h[1] <= '9' ? h[1] - '0' : (h[1] | 32) - 'a' + 10;
                ob->reality_sid[ob->reality_sid_len++] = (uint8_t)((hi << 4) | lo);
                h += 2;
            }
        }
        ob->vless_tls.reality_pubkey = ob->reality_pub;
        ob->vless_tls.reality_shortid = ob->reality_sid;
        ob->vless_tls.reality_shortid_len = ob->reality_sid_len;
    }

    ob->vless_tls.verify = !v->allow_insecure;
    ob->vless_tls.max_tls12 = v->tls_max12;
    ob->vless_tls.ech_config = v->ech_config;

    if (v->network == NK_NET_GRPC) {
        ob->vless_h2 = 1;
        ob->vless_tls.alpn = "h2";
    } else if (v->network == NK_NET_WS || v->network == NK_NET_HTTPUPGRADE) {
        ob->vless_h2 = 0;
        ob->vless_tls.alpn = "http/1.1";
    } else if (v->network == NK_NET_XHTTP) {
        nk_xhttp_opts xo;
        nk_xhttp_resolve(v, &xo);
        if (v->security == NK_SEC_TLS && nk_alpn_is_h3(v->alpn)) {
#ifndef NK_HY2
            snprintf(err, errlen,
                     "outbound '%s': XHTTP over HTTP/3 requires a QUIC=1 build", ob->tag);
            return -1;
#else
            ob->vless_h2 = 1;
            ob->vless_tls.alpn = "h3";
            if (!v->dl_ob)
                ob->h2mux = nk_h2mux_new(v, &ob->vless_tls, 256);
#endif
        } else {
            ob->vless_h2 = (v->security == NK_SEC_REALITY) ||
                           (v->security != NK_SEC_NONE &&
                            (xo.mode == NK_MODE_STREAM_ONE || (v->alpn && strstr(v->alpn, "h2"))));
            ob->vless_tls.alpn = ob->vless_h2 ? "h2" : "http/1.1";
            if (xo.mode == NK_MODE_STREAM_ONE && v->security != NK_SEC_NONE && ob->vless_h2 &&
                !v->dl_ob) {
                ob->h2mux = nk_h2mux_new(v, &ob->vless_tls, 256);
            }
        }
    } else {
        ob->vless_h2 = 0;
        ob->vless_tls.alpn = v->alpn && *v->alpn ? v->alpn : NULL;
    }

    ob->vless_tls.h2mux = ob->h2mux;
    return 0;
}

void nk_srv_chain_free_outbound(nk_srv_outbound *ob)
{
    if (!ob)
        return;
    if (ob->h2mux) {
        nk_h2mux_free(ob->h2mux);
        ob->h2mux = NULL;
    }
}

/* ------------------------------------------------------------------ */
/* Chained VLESS stream relay over a local socketpair                  */
/* ------------------------------------------------------------------ */

typedef struct {
    int local_fd;
    int is_udp;
    int net;
    nk_h2mux_stream *ms;
    nk_xhttp *xh;
    nk_ws *ws;
    nk_grpc *grpc;
    int tcp_fd;
    nk_tls *tcp_tls;
    uint8_t hdr[320];
    size_t hlen;
    int post_size;
    int stop;
} chain_relay;

static int chain_write_raw_tcp(chain_relay *r, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (len) {
        ssize_t n = r->tcp_tls ? nk_tls_write(r->tcp_tls, p, len)
                               : send(r->tcp_fd, p, len, NK_MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static ssize_t chain_read_raw_tcp(chain_relay *r, void *buf, size_t len)
{
    for (;;) {
        ssize_t n = r->tcp_tls ? nk_tls_read(r->tcp_tls, buf, len) : recv(r->tcp_fd, buf, len, 0);
        if (n < 0 && errno == EINTR)
            continue;
        return n;
    }
}

static int chain_read_exact_raw_tcp(chain_relay *r, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = chain_read_raw_tcp(r, buf + got, len - got);
        if (n <= 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

static int chain_begin_down(chain_relay *r, char *err, size_t errlen)
{
    if (r->ms)
        return nk_h2mux_begin_down(r->ms, err, errlen);
    if (r->xh)
        return nk_xhttp_begin_down(r->xh, err, errlen);
    if (r->ws)
        return nk_ws_begin_down(r->ws, err, errlen);
    if (r->grpc)
        return nk_grpc_begin_down(r->grpc, err, errlen);
    uint8_t resp[2];
    if (chain_read_exact_raw_tcp(r, resp, 2) != 0 || resp[0] != 0) {
        snprintf(err, errlen, "vless tcp: invalid response");
        return -1;
    }
    uint8_t skip[256];
    if (resp[1] && chain_read_exact_raw_tcp(r, skip, resp[1]) != 0) {
        snprintf(err, errlen, "vless tcp: truncated response addons");
        return -1;
    }
    return 0;
}

static ssize_t chain_read_down(chain_relay *r, void *buf, size_t len)
{
    if (r->ms)
        return nk_h2mux_read(r->ms, buf, len);
    if (r->xh)
        return nk_xhttp_read(r->xh, buf, len);
    if (r->ws)
        return nk_ws_read(r->ws, buf, len);
    if (r->grpc)
        return nk_grpc_read(r->grpc, buf, len);
    return chain_read_raw_tcp(r, buf, len);
}

static int chain_write_up(chain_relay *r, const void *buf, size_t len, char *err, size_t errlen)
{
    if (r->ms)
        return nk_h2mux_write(r->ms, buf, len, err, errlen);
    if (r->xh)
        return nk_xhttp_post(r->xh, buf, len, err, errlen);
    if (r->ws)
        return nk_ws_write(r->ws, buf, len, err, errlen);
    if (r->grpc)
        return nk_grpc_write(r->grpc, buf, len, err, errlen);
    if (chain_write_raw_tcp(r, buf, len) != 0) {
        snprintf(err, errlen, "vless tcp write failed");
        return -1;
    }
    return 0;
}

static void chain_abort(chain_relay *r)
{
    if (r->ms)
        nk_h2mux_abort(r->ms);
    else if (r->xh)
        nk_xhttp_abort(r->xh);
    else if (r->ws && nk_ws_fd(r->ws) >= 0)
        shutdown(nk_ws_fd(r->ws), SHUT_RDWR);
    else if (r->grpc && nk_grpc_fd(r->grpc) >= 0)
        shutdown(nk_grpc_fd(r->grpc), SHUT_RDWR);
    else if (r->tcp_fd >= 0)
        shutdown(r->tcp_fd, SHUT_RDWR);
}

static void chain_free(chain_relay *r)
{
    if (!r)
        return;
    if (r->local_fd >= 0)
        close(r->local_fd);
    if (r->ms)
        nk_h2mux_close(r->ms);
    if (r->xh)
        nk_xhttp_free(r->xh);
    if (r->ws)
        nk_ws_free(r->ws);
    if (r->grpc)
        nk_grpc_free(r->grpc);
    if (r->tcp_tls)
        nk_tls_close(r->tcp_tls);
    if (r->tcp_fd >= 0)
        close(r->tcp_fd);
    free(r);
}

static int chain_read_exact_down(chain_relay *r, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = chain_read_down(r, buf + got, len - got);
        if (n <= 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

static void *chain_down_thread(void *arg)
{
    chain_relay *r = (chain_relay *)arg;
    char err[256] = { 0 };
    uint8_t *buf = (uint8_t *)malloc(16384);
    if (!buf) {
        nk_set_stopped(&r->stop);
        shutdown(r->local_fd, SHUT_RDWR);
        return NULL;
    }
    if (chain_begin_down(r, err, sizeof(err)) != 0) {
        if (!nk_is_stopped(&r->stop))
            NK_LOGD("chain down: %s", err);
    } else if (r->is_udp) {
        while (!nk_is_stopped(&r->stop)) {
            uint8_t lh[2];
            if (chain_read_exact_down(r, lh, 2) != 0)
                break;
            size_t dlen = ((size_t)lh[0] << 8) | lh[1];
            if (dlen == 0)
                continue;
            if (dlen > 16384)
                break;
            if (chain_read_exact_down(r, buf, dlen) != 0)
                break;
            if (send(r->local_fd, buf, dlen, NK_MSG_NOSIGNAL) < 0)
                break;
        }
    } else {
        while (!nk_is_stopped(&r->stop)) {
            ssize_t n = chain_read_down(r, buf, 16384);
            if (n <= 0)
                break;
            if (nk_write_all(r->local_fd, buf, (size_t)n) != 0)
                break;
        }
    }
    nk_set_stopped(&r->stop);
    shutdown(r->local_fd, SHUT_RDWR);
    free(buf);
    return NULL;
}

static void *chain_up_thread(void *arg)
{
    chain_relay *r = (chain_relay *)arg;
    char err[256] = { 0 };
    size_t post = (size_t)(r->post_size > 0 ? r->post_size : 16384);
    uint8_t *buf = (uint8_t *)malloc(post + 320);
    if (!buf) {
        chain_abort(r);
        chain_free(r);
        return NULL;
    }

    pthread_t dtid;
    int down_started = 0;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    if (pthread_create(&dtid, &attr, chain_down_thread, r) == 0)
        down_started = 1;
    pthread_attr_destroy(&attr);
    if (!down_started) {
        free(buf);
        chain_abort(r);
        chain_free(r);
        return NULL;
    }

    int first = 1;
    if (r->is_udp) {
        uint8_t dgram[16384];
        while (!nk_is_stopped(&r->stop)) {
            ssize_t n = recv(r->local_fd, dgram, sizeof(dgram), 0);
            if (n <= 0)
                break;
            const uint8_t *hp = first ? r->hdr : NULL;
            size_t hl = first ? r->hlen : 0;
            if (r->xh) {
                if (nk_vless_post_udp(r->xh, buf, hp, hl, dgram, (size_t)n) != 0)
                    break;
            } else {
                size_t total = hl + 2 + (size_t)n;
                if (total > post + 320)
                    break;
                if (hl)
                    memcpy(buf, hp, hl);
                buf[hl] = (uint8_t)((size_t)n >> 8);
                buf[hl + 1] = (uint8_t)((size_t)n & 0xff);
                memcpy(buf + hl + 2, dgram, (size_t)n);
                if (chain_write_up(r, buf, total, err, sizeof(err)) != 0)
                    break;
            }
            first = 0;
        }
    } else {
        while (!nk_is_stopped(&r->stop)) {
            size_t off = first ? r->hlen : 0;
            size_t room = post > off ? post - off : 0;
            if (room == 0)
                break;
            if (first) {
                /* Wait briefly to coalesce client's initial payload (e.g. TLS ClientHello)
                 * with the VLESS request header; send bare header if server speaks first. */
                struct pollfd pf = { r->local_fd, POLLIN, 0 };
                int pr = poll(&pf, 1, 100);
                if (pr == 0) {
                    memcpy(buf, r->hdr, r->hlen);
                    if (chain_write_up(r, buf, r->hlen, err, sizeof(err)) != 0) {
                        NK_LOGD("chain up hdr: %s", err);
                        break;
                    }
                    first = 0;
                    continue;
                }
                if (pr < 0) {
                    if (errno == EINTR)
                        continue;
                    break;
                }
            }
            ssize_t n = recv(r->local_fd, buf + off, room, 0);
            if (n <= 0) {
                if (n < 0 && errno == EINTR)
                    continue;
                break;
            }
            size_t got = (size_t)n;
            while (got < room) {
                ssize_t more = recv(r->local_fd, buf + off + got, room - got, MSG_DONTWAIT);
                if (more <= 0)
                    break;
                got += (size_t)more;
            }
            size_t total = got;
            if (first) {
                memcpy(buf, r->hdr, r->hlen);
                total += r->hlen;
                first = 0;
            }
            if (chain_write_up(r, buf, total, err, sizeof(err)) != 0) {
                if (!nk_is_stopped(&r->stop))
                    NK_LOGD("chain up: %s", err);
                break;
            }
        }
    }

    nk_set_stopped(&r->stop);
    shutdown(r->local_fd, SHUT_RDWR);
    chain_abort(r);
    pthread_join(dtid, NULL);
    free(buf);
    chain_free(r);
    return NULL;
}

int nk_srv_chain_dial(const nk_srv_outbound *ob, const char *host, int port, int is_udp,
                      int timeout_ms, char *err, size_t errlen)
{
    if (!ob || ob->kind != NK_SRV_OB_VLESS || !ob->vless) {
        snprintf(err, errlen, "not a VLESS outbound");
        return -1;
    }
    const nk_outbound *v = ob->vless;

    /* Fast path: shared H2MUX pool for stream-one XHTTP over TLS/REALITY */
    if (!is_udp && ob->h2mux && nk_h2mux_has_pump(ob->h2mux)) {
        return nk_h2mux_socket(ob->h2mux, host, port, err, errlen);
    }

    uint8_t uuid[16];
    if (!v->uuid || nk_uuid_parse(v->uuid, uuid) != 0) {
        snprintf(err, errlen, "outbound '%s': invalid uuid", ob->tag);
        return -1;
    }

    chain_relay *r = (chain_relay *)calloc(1, sizeof(*r));
    if (!r) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    r->local_fd = -1;
    r->tcp_fd = -1;
    r->is_udp = is_udp;
    r->net = v->network;
    r->post_size = 16384;
    r->hlen = nk_vless_build_request(r->hdr, sizeof(r->hdr), uuid, is_udp ? 2 : 1, host, port);
    if (r->hlen == 0) {
        snprintf(err, errlen, "invalid VLESS target %s:%d", host, port);
        chain_free(r);
        return -1;
    }

    /* Open the upstream transport synchronously so dial failures return -1
     * immediately for balancer failover. */
    if (v->network == NK_NET_XHTTP) {
        if (ob->h2mux && nk_h2mux_is_stream_one(ob->h2mux)) {
            r->ms = nk_h2mux_open(ob->h2mux, err, errlen);
            if (!r->ms) {
                chain_free(r);
                return -1;
            }
            r->post_size = nk_h2mux_packet_size(ob->h2mux);
        } else {
            r->xh = nk_xhttp_new(v, &ob->vless_tls, ob->vless_h2);
            if (!r->xh) {
                snprintf(err, errlen, "out of memory");
                chain_free(r);
                return -1;
            }
            r->post_size = nk_xhttp_packet_size(r->xh);
            if (nk_xhttp_open_down(r->xh, err, errlen) != 0) {
                chain_free(r);
                return -1;
            }
        }
    } else if (v->network == NK_NET_WS || v->network == NK_NET_HTTPUPGRADE) {
        r->ws = nk_ws_new(v, &ob->vless_tls);
        if (!r->ws || nk_ws_open(r->ws, err, errlen) != 0) {
            if (!err[0])
                snprintf(err, errlen, "ws open failed");
            chain_free(r);
            return -1;
        }
    } else if (v->network == NK_NET_GRPC) {
        r->grpc = nk_grpc_new(v, &ob->vless_tls);
        if (!r->grpc || nk_grpc_open(r->grpc, err, errlen) != 0) {
            if (!err[0])
                snprintf(err, errlen, "grpc open failed");
            chain_free(r);
            return -1;
        }
    } else {
        r->tcp_fd = nk_tcp_connect(v->addr, v->port, timeout_ms > 0 ? timeout_ms : 10000,
                                   err, errlen);
        if (r->tcp_fd < 0) {
            chain_free(r);
            return -1;
        }
        nk_set_nodelay(r->tcp_fd);
        if (ob->tcp_cc[0])
            (void)nk_set_tcp_congestion(r->tcp_fd, ob->tcp_cc);
        if (v->security != NK_SEC_NONE) {
            r->tcp_tls = nk_tls_connect(r->tcp_fd, &ob->vless_tls, err, errlen);
            if (!r->tcp_tls) {
                chain_free(r);
                return -1;
            }
        }
    }

    int sp[2];
    if (socketpair(AF_UNIX, is_udp ? SOCK_DGRAM : SOCK_STREAM, 0, sp) != 0) {
        snprintf(err, errlen, "socketpair: %s", strerror(errno));
        chain_free(r);
        return -1;
    }
    r->local_fd = sp[1];

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    pthread_t tid;
    if (pthread_create(&tid, &attr, chain_up_thread, r) != 0) {
        pthread_attr_destroy(&attr);
        snprintf(err, errlen, "chain thread spawn failed");
        close(sp[0]);
        chain_free(r);
        return -1;
    }
    pthread_attr_destroy(&attr);
    return sp[0];
}

/* ------------------------------------------------------------------ */
/* Balancer selection & lightweight TCP-RTT health probing             */
/* ------------------------------------------------------------------ */

static int probe_outbound_rtt(const nk_srv_outbound *ob)
{
    if (!ob || ob->disabled || ob->is_block)
        return -1;
    if (ob->kind != NK_SRV_OB_VLESS || !ob->vless || !ob->vless->addr || ob->vless->port <= 0)
        return 0; /* freedom outbound is always locally reachable */
    uint64_t t0 = mono_ms();
    char err[128] = { 0 };
    int fd = nk_tcp_connect(ob->vless->addr, ob->vless->port, 3000, err, sizeof(err));
    if (fd < 0)
        return -1;
    int rtt = (int)(mono_ms() - t0);
    if (rtt < 1)
        rtt = 1;
    close(fd);
    return rtt;
}

static void probe_all_balancers(nk_srv_cfg *cfg)
{
    for (size_t bi = 0; bi < cfg->nbalancers && !nk_is_stopped((const int *)&cfg->probe_stop); bi++) {
        nk_srv_balancer *b = &cfg->balancers[bi];
        for (size_t i = 0; i < b->nob && !nk_is_stopped((const int *)&cfg->probe_stop); i++) {
            int oi = b->ob_indices[i];
            if (oi < 0 || (size_t)oi >= cfg->noutbounds)
                continue;
            int rtt = probe_outbound_rtt(&cfg->outbounds[oi]);
            pthread_mutex_lock(&b->lock);
            b->rtt_ms[i] = rtt;
            pthread_mutex_unlock(&b->lock);
            NK_LOGD("balancer '%s' probe '%s': %dms", b->tag, cfg->outbounds[oi].tag, rtt);
        }
    }
}

static void *balancer_probe_thread(void *arg)
{
    nk_srv_cfg *cfg = (nk_srv_cfg *)arg;
    int interval_ms = cfg->probe_interval_ms > 0 ? cfg->probe_interval_ms : 15000;
    if (interval_ms < 5000)
        interval_ms = 5000;
    if (interval_ms > 120000)
        interval_ms = 120000;

    while (!nk_is_stopped((const int *)&cfg->probe_stop)) {
        probe_all_balancers(cfg);
        int slept = 0;
        while (slept < interval_ms && !nk_is_stopped((const int *)&cfg->probe_stop)) {
            usleep(100000);
            slept += 100;
        }
    }
    return NULL;
}

void nk_srv_chain_start_probes(nk_srv_cfg *cfg)
{
    if (!cfg || cfg->nbalancers == 0 || cfg->probe_started)
        return;
    cfg->probe_stop = 0;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    if (pthread_create(&cfg->probe_tid, &attr, balancer_probe_thread, cfg) == 0)
        cfg->probe_started = 1;
    pthread_attr_destroy(&attr);
}

void nk_srv_chain_stop_probes(nk_srv_cfg *cfg)
{
    if (!cfg || !cfg->probe_started)
        return;
    nk_set_stopped((int *)&cfg->probe_stop);
    pthread_join(cfg->probe_tid, NULL);
    cfg->probe_started = 0;
}

size_t nk_srv_balancer_pick(nk_srv_cfg *cfg, int bal_idx, int *out_indices, size_t max_n)
{
    if (!cfg || bal_idx < 0 || (size_t)bal_idx >= cfg->nbalancers || !out_indices || max_n == 0)
        return 0;
    nk_srv_balancer *b = &cfg->balancers[bal_idx];
    if (b->nob == 0) {
        if (b->fallback_idx >= 0) {
            out_indices[0] = b->fallback_idx;
            return 1;
        }
        return 0;
    }

    size_t n = b->nob < max_n ? b->nob : max_n;
    int rtts[64];
    int idxs[64];
    if (n > 64)
        n = 64;

    pthread_mutex_lock(&b->lock);
    uint32_t rr = b->rr_cursor++;
    for (size_t i = 0; i < n; i++) {
        idxs[i] = b->ob_indices[i];
        rtts[i] = b->rtt_ms ? b->rtt_ms[i] : -1;
    }
    pthread_mutex_unlock(&b->lock);

    if (b->strategy == 1) {
        /* roundRobin */
        for (size_t i = 0; i < n; i++)
            out_indices[i] = idxs[(rr + i) % n];
    } else if (b->strategy == 2) {
        /* random */
        uint32_t start = nk_rand32() % (uint32_t)n;
        for (size_t i = 0; i < n; i++)
            out_indices[i] = idxs[(start + i) % n];
    } else {
        /* leastPing: ascending healthy RTTs first, then fallback, then rest */
        int used[64] = { 0 };
        size_t out_cnt = 0;
        for (;;) {
            int best = -1;
            int best_rtt = INT_MAX;
            for (size_t i = 0; i < n; i++) {
                if (!used[i] && rtts[i] >= 0 && rtts[i] < best_rtt) {
                    best_rtt = rtts[i];
                    best = (int)i;
                }
            }
            if (best < 0)
                break;
            used[best] = 1;
            out_indices[out_cnt++] = idxs[best];
        }
        if (b->fallback_idx >= 0) {
            for (size_t i = 0; i < n; i++) {
                if (!used[i] && idxs[i] == b->fallback_idx) {
                    used[i] = 1;
                    out_indices[out_cnt++] = idxs[i];
                    break;
                }
            }
        }
        for (size_t i = 0; i < n; i++) {
            if (!used[i])
                out_indices[out_cnt++] = idxs[i];
        }
        n = out_cnt;
    }

    if (b->fallback_idx >= 0 && n < max_n) {
        int found = 0;
        for (size_t i = 0; i < n; i++) {
            if (out_indices[i] == b->fallback_idx) {
                found = 1;
                break;
            }
        }
        if (!found)
            out_indices[n++] = b->fallback_idx;
    }
    return n;
}
