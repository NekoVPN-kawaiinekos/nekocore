/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"
#include "h3mux.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#ifdef __linux__
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#endif
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef IP_TRANSPARENT
#define IP_TRANSPARENT 19
#endif
#ifndef IPV6_TRANSPARENT
#define IPV6_TRANSPARENT 75
#endif
#ifndef SO_ORIGINAL_DST
#define SO_ORIGINAL_DST 80
#endif

#define NK_STACK_SIZE (96 * 1024)
#define NK_DEFAULT_MAX_CONNS 128

struct nk_runtime {
    nk_config *cfg;
    nk_router *router;
    nk_hy2 *hy2;
    nk_h2mux *h2mux;
    nk_smux_pool *smux;
    nk_anytls_pool *anytls;
    nk_dnstt *dnstt;
    nk_wg *wg;
    nk_venc_client *venc;
    const nk_outbound *ob;
    nk_inbound *inbounds;
    size_t ninbounds;
    volatile int stop;
    int insecure;
    const char *ca_file;
    int max_conns;
    int http1;
    int no_pq;
    const char *ech_override;
    int tcp_window_clamp;
    nk_tcp_frag_spec frag_override;
    nk_tcp_frag_spec direct_frag;
    int gid;
    int tun_fd, tun_mtu, tun_control;
    const char *tun_name;
    const char *tun_tag;
    char *listen_override;
    pthread_mutex_t lock;
    pthread_cond_t drained;
    struct conn_job *jobs;
    nk_evloop *loop;
    nk_traffic *traffic;
    int active;
    int stop_pipe[2];
};

typedef struct {
    nk_runtime *rt;
    nk_inbound in;
    int fd;
    int udp_fd;
    pthread_t thread;
    pthread_t udp_thread;
    int thread_started;
    int has_udp_thread;
} nk_listener;

typedef struct conn_job {
    nk_runtime *rt;
    struct conn_job *next;
    int relay, use_loop;
    int fd;
    int type;
    const char *tag;
    char listen_host[256];
    int listen_port;
    char dest_host[256];
    int dest_port;
    const char *user;
    const char *pass;
} conn_job;

typedef struct {
    nk_tls_cfg tls;
    uint8_t pub[32];
    uint8_t sid[8];
    size_t sid_len;
    int h2;
} tls_plan;

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

static int tls_plan_make(nk_runtime *rt, tls_plan *p, char *err, size_t errlen)
{
    memset(p, 0, sizeof(*p));
    const nk_outbound *ob = rt->ob;
    p->tls.hy2 = rt->hy2;
    p->tls.h2mux = rt->h2mux;
    p->tls.smux = rt->smux;
    p->tls.anytls = rt->anytls;
    p->tls.dnstt = rt->dnstt;
    p->tls.wg = rt->wg;
    p->tls.venc = rt->venc;
    p->tls.tcp_frag = rt->frag_override.enabled ? &rt->frag_override
                      : ob->tcp_frag.enabled    ? &ob->tcp_frag
                                                : NULL;
    p->tls.sni = ob->sni && *ob->sni ? ob->sni
                 : ob->xp_host && *ob->xp_host ? ob->xp_host
                 : ob->grpc_authority && *ob->grpc_authority ? ob->grpc_authority
                                                             : ob->addr;
    if (ob->security == NK_SEC_REALITY) {
        size_t plen = 0;
        if (!ob->r_pubkey || strspn(ob->r_pubkey, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != 43 ||
            (ob->r_pubkey[43] && strcmp(ob->r_pubkey + 43, "=")) ||
            nk_base64_url_decode(ob->r_pubkey, strlen(ob->r_pubkey), p->pub, 32, &plen) != 0 ||
            plen != 32) {
            snprintf(err, errlen, "invalid REALITY public key");
            return -1;
        }
        if (ob->r_shortid) {
            const char *h = ob->r_shortid;
            size_t n = strlen(h);
            if (n > 16 || (n & 1) || strspn(h, "0123456789abcdefABCDEF") != n) {
                snprintf(err, errlen, "invalid REALITY short ID");
                return -1;
            }
            while (h[0] && h[1] && p->sid_len < 8) {
                int hi = h[0] <= '9' ? h[0] - '0' : (h[0] | 32) - 'a' + 10;
                int lo = h[1] <= '9' ? h[1] - '0' : (h[1] | 32) - 'a' + 10;
                if (hi < 0 || hi > 15 || lo < 0 || lo > 15)
                    break;
                p->sid[p->sid_len++] = (uint8_t)((hi << 4) | lo);
                h += 2;
            }
        }
        p->tls.reality_pubkey = p->pub;
        p->tls.reality_shortid = p->sid;
        p->tls.reality_shortid_len = p->sid_len;
    }
    if (ob->network == NK_NET_TCP || ob->network == NK_NET_ANYTLS) {
        p->tls.alpn = ob->alpn;
    } else if (ob->network == NK_NET_GRPC) {
        p->h2 = 1;
        p->tls.alpn = "h2";
    } else if (ob->network == NK_NET_WS || ob->network == NK_NET_HTTPUPGRADE) {
        p->h2 = 0;
        p->tls.alpn = "http/1.1";
    } else {
        nk_xhttp_opts xo;
        nk_xhttp_resolve(ob, &xo);
        if (ob->security == NK_SEC_TLS && nk_alpn_is_h3(ob->alpn)) {
#ifdef NK_HY2
            p->h2 = 1;
            p->tls.alpn = "h3";
#else
            snprintf(err, errlen, "XHTTP over HTTP/3 requires a QUIC=1 build");
            return -1;
#endif
        } else {
            p->h2 = ob->security == NK_SEC_REALITY ||
                    (!rt->http1 && ob->security != NK_SEC_NONE &&
                     (xo.mode == NK_MODE_STREAM_ONE || (ob->alpn && strstr(ob->alpn, "h2"))));
            p->tls.alpn = p->h2 ? "h2" : "http/1.1";
        }
    }
    p->tls.verify = !(rt->insecure || ob->allow_insecure);
    p->tls.max_tls12 = ob->tls_max12;
    p->tls.no_pq = rt->no_pq || ob->no_pq;
    p->tls.ech_config = (ob->security == NK_SEC_TLS)
                            ? (rt->ech_override && *rt->ech_override ? rt->ech_override
                                                                     : ob->ech_config)
                            : NULL;
    p->tls.tcp_window_clamp = rt->tcp_window_clamp > 0 ? rt->tcp_window_clamp : ob->tcp_window_clamp;
    p->tls.ca_file = rt->ca_file;
    return 0;
}

static int write_all_tcp(int fd, const void *buf, size_t len)
{
    return nk_write_all(fd, buf, len);
}

/* ------------------------------------------------------------------ */
/* VLESS relay                                                         */
/* ------------------------------------------------------------------ */

typedef struct {
    int fd;
    nk_link *xh;
    pthread_t down;
    nk_traffic *traffic;
    int down_started;
    int stop;
} relay_ctx;

static void *download_main(void *arg)
{
    relay_ctx *c = (relay_ctx *)arg;
    char err[256];
    unsigned char *buf = (unsigned char *)malloc(16384);
    if (!buf) {
        nk_set_stopped(&c->stop);
        shutdown(c->fd, SHUT_RDWR);
        return NULL;
    }
    if (nk_link_begin_down(c->xh, err, sizeof(err)) < 0) {
        if (!nk_is_stopped(&c->stop))
            NK_LOGW("download: %s", err);
    } else {
        while (!nk_is_stopped(&c->stop)) {
            ssize_t n = nk_link_read(c->xh, buf, 16384);
            if (n <= 0)
                break;
            if (write_all_tcp(c->fd, buf, (size_t)n) < 0)
                break;
            nk_count(c->traffic, 1, (size_t)n);
        }
    }
    nk_set_stopped(&c->stop);
    shutdown(c->fd, SHUT_RDWR);
    free(buf);
    return NULL;
}

static void tunnel(conn_job *j, int fd, const char *host, int port,
                   const uint8_t *initial, size_t initial_len)
{
    nk_runtime *rt = j->rt;
    char err[256] = { 0 };
    tls_plan plan;
    if (tls_plan_make(rt, &plan, err, sizeof(err)) != 0) {
        NK_LOGE("%s", err);
        return;
    }
    if (j->use_loop && (rt->hy2 || rt->wg || (!rt->venc && nk_h2mux_has_pump(rt->h2mux)))) {
        int remote;
#ifdef NK_HY2
        if (rt->hy2)
            remote = nk_hy2_open(rt->hy2, host, port, 0);
        else
#endif
        if (rt->wg)
            remote = nk_wg_open(rt->wg, host, port, 0);
        else
            remote = nk_h2mux_socket(rt->h2mux, host, port, err, sizeof(err));
        if (remote < 0)
            return;
        if (initial_len && nk_write_all(remote, initial, initial_len)) {
            close(remote);
            return;
        }
        nk_count(rt->traffic, 0, initial_len);
        j->relay = remote;
        return;
    }
    nk_link *xh = nk_link_new(rt->ob, &plan.tls, plan.h2);
    if (!xh) {
        NK_LOGE("out of memory");
        return;
    }

    relay_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fd = fd;
    ctx.xh = xh;
    ctx.traffic = rt->traffic;

    int post = nk_link_packet_size(xh);
    unsigned char *buf = (unsigned char *)malloc((size_t)post + 320);
    if (!buf) {
        nk_link_free(xh);
        return;
    }
    unsigned char *hdr = buf + post;
    size_t hlen = 0;
    if (nk_link_open(xh, host, port, 0, hdr, &hlen, err, sizeof(err))) {
        NK_LOGW("open download: %s", err);
        free(buf);
        nk_link_free(xh);
        return;
    }
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, NK_STACK_SIZE);
    if (pthread_create(&ctx.down, &attr, download_main, &ctx) == 0)
        ctx.down_started = 1;
    pthread_attr_destroy(&attr);
    if (!ctx.down_started) {
        free(buf);
        nk_link_free(xh);
        return;
    }

    int first = 1;
    size_t ioff = 0;
    while (initial && ioff < initial_len && !nk_is_stopped(&ctx.stop)) {
        size_t room = (size_t)post - (first ? hlen : 0);
        size_t n = initial_len - ioff;
        if (n > room)
            n = room;
        if (first)
            memcpy(buf, hdr, hlen);
        memcpy(buf + (first ? hlen : 0), initial + ioff, n);
        if (nk_link_post(xh, buf, n + (first ? hlen : 0), err, sizeof(err)) < 0) {
            nk_set_stopped(&ctx.stop);
            break;
        }
        first = 0;
        nk_count(rt->traffic, 0, n);
        ioff += n;
    }
    while (!nk_is_stopped(&ctx.stop)) {
        size_t off = first ? hlen : 0;
        size_t room = (size_t)post - off;
        ssize_t n = recv(fd, buf + off, room, 0);
        if (n <= 0)
            break;
        size_t got = (size_t)n;
        /* Drain any additional immediately queued bytes up to post size
         * (zero-latency coalescing for packet-up / large uploads). */
        while (got < room) {
            ssize_t more = recv(fd, buf + off + got, room - got, MSG_DONTWAIT);
            if (more <= 0)
                break;
            got += (size_t)more;
        }
        size_t total = got;
        if (first) {
            memcpy(buf, hdr, hlen);
            total += hlen;
            first = 0;
        }
        if (nk_link_post(xh, buf, total, err, sizeof(err)) < 0) {
            if (!nk_is_stopped(&ctx.stop))
                NK_LOGW("upload: %s", err);
            break;
        }
        nk_count(rt->traffic, 0, got);
    }
    nk_set_stopped(&ctx.stop);
    shutdown(fd, SHUT_RDWR);
    nk_link_abort(xh);
    pthread_join(ctx.down, NULL);
    free(buf);
    nk_link_free(xh);
}

static void tunnel_direct(conn_job *j, int fd, const char *host, int port,
                          const uint8_t *initial, size_t initial_len)
{
    nk_runtime *rt = j->rt;
    char err[256] = { 0 };
    int remote = nk_tcp_connect(host, port, 10000, err, sizeof(err));
    if (remote < 0) {
        NK_LOGW("direct %s:%d: %s", host, port, err);
        return;
    }
    nk_set_nodelay(remote);
    if (initial && initial_len) {
        if (rt->direct_frag.enabled) {
            nk_tcp_frag_state fst;
            memset(&fst, 0, sizeof(fst));
            if (nk_tcp_frag_write(remote, &fst, &rt->direct_frag, initial, initial_len) < 0) {
                close(remote);
                return;
            }
        } else if (write_all_tcp(remote, initial, initial_len) < 0) {
            close(remote);
            return;
        }
    }
    nk_count(rt->traffic, 0, initial_len);
    if (j->use_loop && !rt->direct_frag.enabled) {
        j->relay = remote;
        return;
    }
    nk_tcp_frag_state direct_fst;
    memset(&direct_fst, 0, sizeof(direct_fst));
    if (initial && initial_len)
        direct_fst.handshake_done = 1;
    unsigned char *buf = (unsigned char *)malloc(16384);
    if (!buf) {
        close(remote);
        return;
    }
    int c_eof = 0, r_eof = 0;
    while (!__atomic_load_n(&rt->stop, __ATOMIC_ACQUIRE) && !(c_eof && r_eof)) {
        struct pollfd pf[2];
        int nfds = 0;
        int ci = -1, ri = -1;
        if (!c_eof) {
            ci = nfds;
            pf[nfds].fd = fd;
            pf[nfds].events = POLLIN;
            pf[nfds].revents = 0;
            nfds++;
        }
        if (!r_eof) {
            ri = nfds;
            pf[nfds].fd = remote;
            pf[nfds].events = POLLIN;
            pf[nfds].revents = 0;
            nfds++;
        }
        int pr = poll(pf, (nfds_t)nfds, 1000);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pr == 0)
            continue;
        if (ci >= 0 && (pf[ci].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = recv(fd, buf, 16384, 0);
            if (n <= 0) {
                c_eof = 1;
                shutdown(remote, SHUT_WR);
            } else if (rt->direct_frag.enabled && !direct_fst.handshake_done) {
                if (nk_tcp_frag_write(remote, &direct_fst, &rt->direct_frag, buf, (size_t)n) < 0)
                    break;
            } else if (write_all_tcp(remote, buf, (size_t)n) < 0) {
                break;
            }
            if (n > 0)
                nk_count(rt->traffic, 0, (size_t)n);
        }
        if (ri >= 0 && (pf[ri].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t n = recv(remote, buf, 16384, 0);
            if (n <= 0) {
                r_eof = 1;
                shutdown(fd, SHUT_WR);
            } else if (write_all_tcp(fd, buf, (size_t)n) < 0) {
                break;
            }
            if (n > 0)
                nk_count(rt->traffic, 1, (size_t)n);
        }
    }
    free(buf);
    close(remote);
}

static void route_and_tunnel(conn_job *j, int fd, const char *in_tag, const char *host, int port,
                             const uint8_t *initial, size_t initial_len)
{
    nk_runtime *rt = j->rt;
    if (!nk_router_has_rules(rt->router)) {
        tunnel(j, fd, host, port, initial, initial_len);
        return;
    }

    uint8_t peek_buf[2048];
    const uint8_t *init = initial;
    size_t ilen = initial_len;
    char sniffed[256] = { 0 };
    int host_is_ip = nk_ip_is_literal(host);

    if (host_is_ip) {
        if (init && ilen > 0) {
            nk_sniff_host(init, ilen, sniffed);
        } else {
            struct pollfd pf = { fd, POLLIN, 0 };
            if (poll(&pf, 1, 100) > 0 && (pf.revents & (POLLIN | POLLHUP | POLLERR))) {
                ssize_t n;
                do {
                    n = recv(fd, peek_buf, sizeof(peek_buf), 0);
                } while (n < 0 && errno == EINTR);
                if (n <= 0)
                    return;
                init = peek_buf;
                ilen = (size_t)n;
                nk_sniff_host(init, ilen, sniffed);
            }
        }
    }

    const char *match_host = sniffed[0] ? sniffed : host;
    const char *match_ip = host_is_ip ? host : NULL;
    int action = nk_router_match(rt->router, in_tag, 0, match_host, match_ip, port);
    if (action == NK_ROUTE_BLOCK) {
        NK_LOGD("route block %s:%d", match_host, port);
        return;
    }
    if (action == NK_ROUTE_DIRECT) {
        NK_LOGD("route direct %s:%d", match_host, port);
        tunnel_direct(j, fd, host, port, init, ilen);
        return;
    }
    tunnel(j, fd, host, port, init, ilen);
}

/* ------------------------------------------------------------------ */
/* inbounds                                                            */
/* ------------------------------------------------------------------ */

/* One connected stream, no listeners or routes. The calling app performs
 * HTTPS over the tunnel and validates the response itself. */
void nk_probe_tunnel(nk_runtime *rt, int fd)
{
    conn_job probe = {.rt = rt};
    tunnel(&probe, fd, "www.gstatic.com", 443, NULL, 0);
}

static void handle_socks(conn_job *j, int fd, const char *in_tag, const char *user, const char *pass)
{
    nk_runtime *rt = j->rt;
    char host[256];
    int port = 0;
    char err[256] = { 0 };
    if (nk_socks5_greeting(fd, user, pass, err, sizeof(err)) < 0) {
        NK_LOGW("socks: %s", err);
        return;
    }
    int cmd = 0;
    if (nk_socks5_request(fd, &cmd, host, &port, err, sizeof(err)) < 0) {
        NK_LOGW("socks: %s", err);
        return;
    }
    if (cmd == 3) {
        tls_plan plan;
        if (tls_plan_make(rt, &plan, err, sizeof(err)) != 0)
            return;
        NK_LOGI("udp associate");
        if (nk_udp_relay(NK_UDP_SOCKS, fd, -1, NULL, 0, rt->ob, &plan.tls, plan.h2,
                         rt->router, in_tag, &rt->stop, rt->traffic, err, sizeof(err)) != 0)
            NK_LOGW("udp: %s", err);
        return;
    }
    if (cmd != 1) {
        nk_socks5_reply(fd, 7, "0.0.0.0", 0, err, sizeof(err));
        NK_LOGW("socks: unsupported command %d", cmd);
        return;
    }
    if (nk_socks5_reply(fd, 0, "0.0.0.0", 0, err, sizeof(err)) != 0) {
        NK_LOGW("socks: %s", err);
        return;
    }
    NK_LOGI("connect %s:%d", host, port);
    route_and_tunnel(j, fd, in_tag, host, port, NULL, 0);
}

typedef struct {
    int fd;
    char buf[4096];
    size_t pos;
    size_t len;
} http_buf;

/* Returns line length (>=0), -1 on EOF/IO error, -2 on overflow or illegal CR/NUL. */
static int hb_read_line(http_buf *hb, char *line, size_t cap)
{
    size_t o = 0;
    for (;;) {
        if (hb->pos < hb->len) {
            char *nl = (char *)memchr(hb->buf + hb->pos, '\n', hb->len - hb->pos);
            size_t avail = nl ? (size_t)(nl - (hb->buf + hb->pos)) : (hb->len - hb->pos);
            if (o + avail >= cap)
                return -2;
            memcpy(line + o, hb->buf + hb->pos, avail);
            o += avail;
            hb->pos += avail;
            if (nl) {
                hb->pos++;
                if (o > 0 && line[o - 1] == '\r')
                    o--;
                for (size_t i = 0; i < o; i++) {
                    if (line[i] == '\r' || line[i] == '\0')
                        return -2;
                }
                line[o] = '\0';
                return (int)o;
            }
        }
        hb->pos = 0;
        hb->len = 0;
        ssize_t n;
        do {
            n = recv(hb->fd, hb->buf, sizeof(hb->buf), 0);
        } while (n < 0 && errno == EINTR);
        if (n <= 0)
            return -1;
        hb->len = (size_t)n;
    }
}

static int http_token_ok(const char *s)
{
    if (!s || !*s)
        return 0;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c <= 0x20 || c >= 0x7f)
            return 0;
    }
    return 1;
}

typedef struct {
    http_buf hb;
    char line[1024];
    char h[1024];
    char proxyauth[512];
    char headers[8192];
    char req[16384];
} http_scratch;

static void handle_http(conn_job *j, int fd, const char *in_tag, const char *user, const char *pass)
{
    http_scratch *sc = (http_scratch *)calloc(1, sizeof(*sc));
    if (!sc)
        return;
    sc->hb.fd = fd;

    int lrc = hb_read_line(&sc->hb, sc->line, sizeof(sc->line));
    if (lrc <= 0) {
        if (lrc == -2) {
            static const char big[] = "HTTP/1.1 414 URI Too Long\r\nConnection: close\r\n\r\n";
            write_all_tcp(fd, big, sizeof(big) - 1);
        }
        free(sc);
        return;
    }
    char method[16] = { 0 }, target[512] = { 0 }, version[16] = { 0 }, extra_tok[2] = { 0 };
    if (sscanf(sc->line, "%15s %511s %15s %1s", method, target, version, extra_tok) != 3 ||
        !http_token_ok(method) ||
        (strcmp(version, "HTTP/1.1") != 0 && strcmp(version, "HTTP/1.0") != 0)) {
        static const char bad[] = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
        write_all_tcp(fd, bad, sizeof(bad) - 1);
        free(sc);
        return;
    }

    size_t hlen = 0;
    for (;;) {
        int n = hb_read_line(&sc->hb, sc->h, sizeof(sc->h));
        if (n < 0) {
            if (n == -2) {
                static const char big[] =
                    "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n";
                write_all_tcp(fd, big, sizeof(big) - 1);
            }
            free(sc);
            return;
        }
        if (n == 0)
            break;
        if (!strchr(sc->h, ':')) {
            static const char bad[] = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
            write_all_tcp(fd, bad, sizeof(bad) - 1);
            free(sc);
            return;
        }
        if (!strncasecmp(sc->h, "Proxy-Authorization:", 20)) {
            const char *v = sc->h + 20;
            while (*v == ' ' || *v == '\t')
                v++;
            snprintf(sc->proxyauth, sizeof(sc->proxyauth), "%.*s",
                     (int)(sizeof(sc->proxyauth) - 1), v);
            continue;
        }
        if (!strncasecmp(sc->h, "Proxy-Connection:", 17) || !strncasecmp(sc->h, "Connection:", 11) ||
            !strncasecmp(sc->h, "Host:", 5))
            continue;
        if (hlen + (size_t)n + 3 >= sizeof(sc->headers)) {
            static const char big[] =
                "HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n";
            write_all_tcp(fd, big, sizeof(big) - 1);
            free(sc);
            return;
        }
        memcpy(sc->headers + hlen, sc->h, (size_t)n);
        hlen += (size_t)n;
        sc->headers[hlen++] = '\r';
        sc->headers[hlen++] = '\n';
        sc->headers[hlen] = '\0';
    }

    if ((user && *user) || (pass && *pass)) {
        char cred[256], b64[400], expect[420];
        int cl = snprintf(cred, sizeof(cred), "%s:%s", user ? user : "", pass ? pass : "");
        int auth_ok = 0;
        if (cl >= 0 && (size_t)cl < sizeof(cred) &&
            nk_base64_encode_std(cred, (size_t)cl, b64, sizeof(b64)) >= 0) {
            int el = snprintf(expect, sizeof(expect), "Basic %s", b64);
            if (el > 0 && (size_t)el < sizeof(expect) &&
                strlen(sc->proxyauth) == (size_t)el &&
                nk_ct_memcmp(sc->proxyauth, expect, (size_t)el) == 0)
                auth_ok = 1;
        }
        nk_memzero(cred, sizeof(cred));
        nk_memzero(b64, sizeof(b64));
        nk_memzero(expect, sizeof(expect));
        nk_memzero(sc->proxyauth, sizeof(sc->proxyauth));
        if (!auth_ok) {
            static const char msg[] =
                "HTTP/1.1 407 Proxy Authentication Required\r\n"
                "Proxy-Authenticate: Basic realm=\"nekocore\"\r\n"
                "Connection: close\r\n\r\n";
            write_all_tcp(fd, msg, sizeof(msg) - 1);
            free(sc);
            return;
        }
    }

    const uint8_t *extra = (const uint8_t *)(sc->hb.buf + sc->hb.pos);
    size_t extra_len = sc->hb.len - sc->hb.pos;

    if (!strcmp(method, "CONNECT")) {
        char host[256];
        int port;
        if (nk_parse_hostport(target, host, &port, 443) != 0 || port < 1 || port > 65535)
            goto bad_authority;
        static const char ok[] = "HTTP/1.1 200 Connection established\r\n\r\n";
        if (write_all_tcp(fd, ok, sizeof(ok) - 1) < 0) {
            free(sc);
            return;
        }
        NK_LOGI("http connect %s:%d", host, port);
        route_and_tunnel(j, fd, in_tag, host, port, extra_len ? extra : NULL, extra_len);
        free(sc);
        return;
    }

    /* Plain HTTP: the target is an absolute URI. Rewrite it to origin form
     * and forward the request through the tunnel. */
    char scheme[8] = { 0 }, origin[300] = { 0 }, path[600] = { 0 };
    int oport = 80;
    if (sscanf(target, "%7[^:]://%299[^/]%599s", scheme, origin, path) < 2 ||
        strcmp(scheme, "http") != 0) {
        static const char msg[] = "HTTP/1.1 501 Not Implemented\r\nConnection: close\r\n\r\n";
        write_all_tcp(fd, msg, sizeof(msg) - 1);
        free(sc);
        return;
    }
    char host[256];
    if (nk_parse_hostport(origin, host, &oport, 80) != 0 || oport < 1 || oport > 65535)
        goto bad_authority;
    if (!path[0])
        snprintf(path, sizeof(path), "/");

    size_t rl = 0;
    int n = snprintf(sc->req, sizeof(sc->req), "%s %s HTTP/1.1\r\nHost: %s\r\n", method, path, origin);
    if (n < 0 || (size_t)n >= sizeof(sc->req))
        goto bad_authority;
    rl = (size_t)n;
    if (hlen + 22 + extra_len >= sizeof(sc->req) - rl)
        goto bad_authority;
    if (hlen) {
        memcpy(sc->req + rl, sc->headers, hlen);
        rl += hlen;
    }
    memcpy(sc->req + rl, "Connection: close\r\n\r\n", 21);
    rl += 21;
    if (extra_len) {
        memcpy(sc->req + rl, extra, extra_len);
        rl += extra_len;
    }
    NK_LOGI("http forward %s", origin);
    route_and_tunnel(j, fd, in_tag, host, oport, (const uint8_t *)sc->req, rl);
    free(sc);
    return;

bad_authority: {
        static const char bad[] = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
        write_all_tcp(fd, bad, sizeof(bad) - 1);
        free(sc);
    }
}

static int is_self_dest(const char *host, int port, const char *lhost, int lport)
{
    if (port != lport)
        return 0;
    if (!strcmp(host, lhost))
        return 1;
    if (!strcmp(lhost, "0.0.0.0") || !strcmp(lhost, "::")) {
        if (!strcmp(host, "127.0.0.1") || !strcmp(host, "::1"))
            return 1;
    }
    return 0;
}

static void *conn_entry(void *arg)
{
    conn_job *j = (conn_job *)arg;
    nk_runtime *rt = j->rt;
    int fd = j->fd;
    j->relay = -1;
    switch (j->type) {
    case NK_IN_SOCKS:
        handle_socks(j, fd, j->tag, j->user, j->pass);
        break;
    case NK_IN_HTTP:
        handle_http(j, fd, j->tag, j->user, j->pass);
        break;
    case NK_IN_TPROXY: {
        struct sockaddr_storage ss;
        socklen_t sl = sizeof(ss);
        if (getsockname(fd, (struct sockaddr *)&ss, &sl) == 0) {
            char host[256] = { 0 };
            int port = 0;
            if (ss.ss_family == AF_INET) {
                struct sockaddr_in *in = (struct sockaddr_in *)&ss;
                inet_ntop(AF_INET, &in->sin_addr, host, sizeof(host));
                port = ntohs(in->sin_port);
            } else if (ss.ss_family == AF_INET6) {
                struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&ss;
                inet_ntop(AF_INET6, &in6->sin6_addr, host, sizeof(host));
                port = ntohs(in6->sin6_port);
            }
            if (port && !is_self_dest(host, port, j->listen_host, j->listen_port))
                route_and_tunnel(j, fd, j->tag, host, port, NULL, 0);
        }
        break;
    }
    case NK_IN_REDIRECT: {
#ifdef __linux__
        struct sockaddr_storage ss, self_ss;
        socklen_t sl = sizeof(ss), self_sl = sizeof(self_ss);
        int ok = getsockopt(fd, SOL_IP, SO_ORIGINAL_DST, &ss, &sl) == 0;
#ifdef SOL_IPV6
        if (!ok) {
            sl = sizeof(ss);
            ok = getsockopt(fd, SOL_IPV6, SO_ORIGINAL_DST, &ss, &sl) == 0;
        }
#endif
        if (ok) {
            char host[256] = { 0 };
            int port = 0;
            int same_as_self = 0;
            if (getsockname(fd, (struct sockaddr *)&self_ss, &self_sl) == 0 &&
                self_ss.ss_family == ss.ss_family) {
                if (ss.ss_family == AF_INET) {
                    const struct sockaddr_in *a = (const struct sockaddr_in *)&ss;
                    const struct sockaddr_in *b = (const struct sockaddr_in *)&self_ss;
                    same_as_self = (a->sin_addr.s_addr == b->sin_addr.s_addr &&
                                    a->sin_port == b->sin_port);
                } else if (ss.ss_family == AF_INET6) {
                    const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&ss;
                    const struct sockaddr_in6 *b = (const struct sockaddr_in6 *)&self_ss;
                    same_as_self = (!memcmp(&a->sin6_addr, &b->sin6_addr, 16) &&
                                    a->sin6_port == b->sin6_port);
                }
            }
            if (ss.ss_family == AF_INET) {
                struct sockaddr_in *in = (struct sockaddr_in *)&ss;
                inet_ntop(AF_INET, &in->sin_addr, host, sizeof(host));
                port = ntohs(in->sin_port);
            } else if (ss.ss_family == AF_INET6) {
                struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&ss;
                inet_ntop(AF_INET6, &in6->sin6_addr, host, sizeof(host));
                port = ntohs(in6->sin6_port);
            }
            if (port && !same_as_self && !is_self_dest(host, port, j->listen_host, j->listen_port))
                route_and_tunnel(j, fd, j->tag, host, port, NULL, 0);
        }
#endif
        break;
    }
    case NK_IN_DOKODEMO:
        route_and_tunnel(j, fd, j->tag, j->dest_host, j->dest_port, NULL, 0);
        break;
    default:
        break;
    }
    pthread_mutex_lock(&rt->lock);
    conn_job **slot = &rt->jobs;
    while (*slot != j)
        slot = &(*slot)->next;
    *slot = j->next;
    if (j->relay >= 0) {
        if (!__atomic_load_n(&rt->stop, __ATOMIC_ACQUIRE) &&
            !nk_evloop_submit(rt->loop, fd, j->relay)) {
            pthread_mutex_unlock(&rt->lock);
            free(j);
            return NULL;
        }
        close(j->relay);
    }
    close(fd);
    rt->active--;
    if (!rt->active)
        pthread_cond_signal(&rt->drained);
    pthread_mutex_unlock(&rt->lock);
    free(j);
    return NULL;
}

static void spawn_conn(nk_listener *l, int fd)
{
    nk_runtime *rt = l->rt;
    nk_set_nonblock(fd, 0);
    nk_set_nodelay(fd);
    pthread_mutex_lock(&rt->lock);
    if (__atomic_load_n(&rt->stop, __ATOMIC_ACQUIRE) || rt->active >= rt->max_conns) {
        pthread_mutex_unlock(&rt->lock);
        if (!__atomic_load_n(&rt->stop, __ATOMIC_ACQUIRE))
            NK_LOGW("connection limit reached (%d)", rt->max_conns);
        close(fd);
        return;
    }
    rt->active++;
    pthread_mutex_unlock(&rt->lock);

    conn_job *j = (conn_job *)calloc(1, sizeof(*j));
    if (!j) {
        close(fd);
        pthread_mutex_lock(&rt->lock);
        rt->active--;
        if (!rt->active)
            pthread_cond_signal(&rt->drained);
        pthread_mutex_unlock(&rt->lock);
        return;
    }
    j->rt = rt;
    j->use_loop = rt->loop != NULL;
    j->fd = fd;
    j->type = l->in.type;
    j->tag = l->in.tag;
    if (l->in.listen)
        snprintf(j->listen_host, sizeof(j->listen_host), "%s", l->in.listen);
    j->listen_port = l->in.port;
    if (l->in.dest_host)
        snprintf(j->dest_host, sizeof(j->dest_host), "%s", l->in.dest_host);
    j->dest_port = l->in.dest_port;
    j->user = l->in.user;
    j->pass = l->in.pass;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, NK_STACK_SIZE);
    pthread_t t;
    pthread_mutex_lock(&rt->lock);
    j->next = rt->jobs;
    rt->jobs = j;
    int rc = pthread_create(&t, &attr, conn_entry, j);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        NK_LOGE("pthread_create: %s", strerror(rc));
        rt->jobs = j->next;
        free(j);
        close(fd);
        rt->active--;
        if (!rt->active)
            pthread_cond_signal(&rt->drained);
    } else {
        pthread_detach(t);
    }
    pthread_mutex_unlock(&rt->lock);
}

static void *listener_main(void *arg)
{
    nk_listener *l = (nk_listener *)arg;
    nk_runtime *rt = l->rt;
    nk_set_nonblock(l->fd, 1);
    for (;;) {
        struct pollfd pf[2];
        pf[0].fd = l->fd;
        pf[0].events = POLLIN;
        pf[0].revents = 0;
        pf[1].fd = rt->stop_pipe[0];
        pf[1].events = POLLIN;
        pf[1].revents = 0;
        int r = poll(pf, 2, -1);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pf[1].revents)
            break;
        if (!(pf[0].revents & POLLIN))
            continue;
        for (;;) {
            int fd = accept(l->fd, NULL, NULL);
            if (fd < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                    break;
                if (errno == EMFILE || errno == ENFILE) {
                    usleep(100 * 1000);
                    break;
                }
                break;
            }
            spawn_conn(l, fd);
        }
    }
    return NULL;
}

static void *dns_udp_main(void *arg)
{
    nk_listener *l = (nk_listener *)arg;
    nk_runtime *rt = l->rt;
    char err[256];
    tls_plan plan;
    if (tls_plan_make(rt, &plan, err, sizeof(err)) != 0) {
        NK_LOGE("%s", err);
        return NULL;
    }
    nk_udp_relay(NK_UDP_DNS, -1, l->udp_fd, l->in.dest_host, l->in.dest_port, rt->ob,
                 &plan.tls, plan.h2, rt->router, l->in.tag, &rt->stop, rt->traffic, err, sizeof(err));
    return NULL;
}

/* ------------------------------------------------------------------ */
/* lifecycle                                                           */
/* ------------------------------------------------------------------ */

static int tcp_listen(const nk_inbound *in, char *err, size_t errlen)
{
    if (in->type != NK_IN_TPROXY)
        return nk_tcp_listen(in->listen, in->port, err, errlen);

    int is_v6 = (in->listen && strchr(in->listen, ':') != NULL);
    int fd = socket(is_v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        snprintf(err, errlen, "socket: %s", strerror(errno));
        return -1;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (is_v6) {
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_TRANSPARENT, &one, sizeof(one)) != 0) {
            snprintf(err, errlen, "IPV6_TRANSPARENT: %s", strerror(errno));
            close(fd);
            return -1;
        }
        struct sockaddr_in6 addr6;
        memset(&addr6, 0, sizeof(addr6));
        addr6.sin6_family = AF_INET6;
        addr6.sin6_port = htons((uint16_t)in->port);
        if (inet_pton(AF_INET6, in->listen, &addr6.sin6_addr) != 1)
            addr6.sin6_addr = in6addr_loopback;
        if (bind(fd, (struct sockaddr *)&addr6, sizeof(addr6)) != 0 || listen(fd, 128) != 0) {
            snprintf(err, errlen, "tproxy listen [%s]:%d: %s", in->listen, in->port,
                     strerror(errno));
            close(fd);
            return -1;
        }
        return fd;
    }
    if (setsockopt(fd, SOL_IP, IP_TRANSPARENT, &one, sizeof(one)) != 0) {
        snprintf(err, errlen, "IP_TRANSPARENT: %s", strerror(errno));
        close(fd);
        return -1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)in->port);
    if (inet_pton(AF_INET, in->listen, &addr.sin_addr) != 1)
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 128) != 0) {
        snprintf(err, errlen, "tproxy listen %s:%d: %s", in->listen, in->port,
                 strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

/* Bind the DNS UDP socket to exactly the address and family previously
 * selected for TCP, including when a hostname resolves to both families. */
static int udp_bind(int tcp_fd, char *err, size_t errlen)
{
    struct sockaddr_storage addr;
    socklen_t len = sizeof(addr);
    if (getsockname(tcp_fd, (struct sockaddr *)&addr, &len) != 0) {
        snprintf(err, errlen, "dns listener: %s", strerror(errno));
        return -1;
    }
    int fd = socket(addr.ss_family, SOCK_DGRAM, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&addr, len) != 0) {
        snprintf(err, errlen, "dns udp bind: %s", strerror(errno));
        if (fd >= 0)
            close(fd);
        return -1;
    }
    return fd;
}

static int net_supported(int net)
{
    return net == NK_NET_TCP || net == NK_NET_XHTTP || net == NK_NET_HY2 || net == NK_NET_WS ||
           net == NK_NET_HTTPUPGRADE || net == NK_NET_GRPC || net == NK_NET_DNSTT ||
           net == NK_NET_WG || net == NK_NET_ANYTLS;
}

nk_runtime *nk_runtime_new(nk_config *cfg, const nk_run_opts *opts, nk_error *err)
{
    if (!cfg || !cfg->nprofiles) {
        nk_err_set(err, "empty configuration");
        return NULL;
    }
    nk_run_opts def;
    memset(&def, 0, sizeof(def));
    def.profile = -1;
    def.max_conns = NK_DEFAULT_MAX_CONNS;
    if (!opts)
        opts = &def;

    int pid = opts->profile >= 0 ? opts->profile : 0;
    if (pid >= (int)cfg->nprofiles) {
        nk_err_set(err, "profile %d out of range", pid);
        return NULL;
    }
    nk_profile *p = &cfg->profiles[pid];

    const nk_outbound *pick = NULL;
    if (opts->tag) {
        for (size_t i = 0; i < p->nout; i++) {
            if (p->outbounds[i].tag && !strcmp(p->outbounds[i].tag, opts->tag)) {
                pick = &p->outbounds[i];
                break;
            }
        }
        if (!pick) {
            nk_err_set(err, "outbound tag '%s' not found in profile %d", opts->tag, pid);
            return NULL;
        }
    } else {
        for (size_t i = 0; i < p->nout; i++) {
            if (net_supported(p->outbounds[i].network)) {
                pick = &p->outbounds[i];
                break;
            }
        }
        if (!pick && p->nout)
            pick = &p->outbounds[0];
    }
    if (!pick) {
        nk_err_set(err, "profile %d has no usable outbound", pid);
        return NULL;
    }
    if (!net_supported(pick->network)) {
        nk_err_set(err, "outbound '%s': unsupported transport", pick->tag);
        return NULL;
    }
    nk_xhttp_opts xo;
    memset(&xo, 0, sizeof(xo));
    if (pick->network == NK_NET_XHTTP) {
        nk_xhttp_resolve(pick, &xo);
        if (xo.mode == NK_MODE_STREAM_ONE &&
            (pick->security == NK_SEC_NONE || opts->http1)) {
            nk_err_set(err, "stream-one requires TLS or REALITY with HTTP/2");
            return NULL;
        }
    }

    nk_runtime *rt = (nk_runtime *)calloc(1, sizeof(*rt));
    if (!rt) {
        nk_err_set(err, "out of memory");
        return NULL;
    }
    rt->cfg = cfg;
    rt->ob = pick;
    rt->insecure = opts->insecure;
    rt->ca_file = opts->ca_file;
    rt->max_conns = opts->max_conns > 0 ? opts->max_conns : NK_DEFAULT_MAX_CONNS;
    rt->http1 = opts->http1;
    rt->no_pq = opts->no_pq;
    rt->ech_override = opts->ech;
    rt->tcp_window_clamp = opts->tcp_window_clamp;
    rt->direct_frag = p->direct_frag;
    if (opts->tls_fragment || opts->tls_record_fragment) {
        rt->frag_override.enabled = 1;
        rt->frag_override.sni_split_packet = opts->tls_fragment ? 1 : 0;
        rt->frag_override.sni_split_record = opts->tls_record_fragment ? 1 : 0;
        rt->frag_override.fallback_delay_ms = 500;
        if (!rt->direct_frag.enabled)
            rt->direct_frag = rt->frag_override;
    }
    rt->gid = opts->gid;
    rt->tun_fd = opts->tun_fd;
    rt->tun_name = p->tun_name;
    rt->tun_tag = p->tun_tag;
    rt->tun_mtu = opts->tun_mtu ? opts->tun_mtu : (p->tun_mtu ? p->tun_mtu : 1500);
    rt->tun_control = opts->tun_control > 0 ? opts->tun_control : -1;
    if (opts->fwmark)
        nk_set_outbound_mark(opts->fwmark);
    else if (pick->fwmark)
        nk_set_outbound_mark(pick->fwmark);
    /* A profile without an override must return to automatic selection
     * even if an earlier runtime in this process requested another CC. */
    const char *cc = opts->tcp_cc && *opts->tcp_cc ? opts->tcp_cc : pick->tcp_cc;
    nk_set_default_tcp_cc(nk_tcp_cc_valid(cc) ? cc : NULL);
    rt->stop_pipe[0] = rt->stop_pipe[1] = -1;
    pthread_mutex_init(&rt->lock, NULL);
    pthread_cond_init(&rt->drained, NULL);
    if (pipe(rt->stop_pipe) != 0) {
        nk_err_set(err, "pipe: %s", strerror(errno));
        nk_runtime_free(rt);
        return NULL;
    }
    nk_set_nonblock(rt->stop_pipe[0], 1);
    nk_set_nonblock(rt->stop_pipe[1], 1);
    {
        char rerr[256] = { 0 };
        rt->router = nk_router_build(p, opts->asset_dir, rerr, sizeof(rerr));
        if (!rt->router && rerr[0]) {
            nk_err_set(err, "%s", rerr);
            nk_runtime_free(rt);
            return NULL;
        }
    }

    if (pick->vless_encryption && *pick->vless_encryption) {
        char verr[256] = { 0 };
        if (!(rt->venc = nk_venc_client_new(pick->vless_encryption, verr, sizeof(verr)))) {
            nk_err_set(err, "%s", verr[0] ? verr : "cannot initialize VLESS encryption");
            nk_runtime_free(rt);
            return NULL;
        }
    }
    if (opts->test_only) {
        if (pick->network == NK_NET_ANYTLS) {
        tls_plan plan;
        char perr[128] = { 0 };
        if (tls_plan_make(rt, &plan, perr, sizeof(perr)) != 0 ||
            !(rt->anytls = nk_anytls_pool_new(pick, &plan.tls, rt->max_conns))) {
            nk_err_set(err, "%s", perr[0] ? perr : "cannot initialize AnyTLS");
            nk_runtime_free(rt);
            return NULL;
        }
    }
    if (pick->network == NK_NET_WG) {
            char werr[256] = { 0 };
            if (nk_wg_validate(pick, werr, sizeof(werr)) != 0) {
                nk_err_set(err, "%s", werr[0] ? werr : "invalid WireGuard configuration");
                nk_runtime_free(rt);
                return NULL;
            }
        }
        return rt;
    }

#ifdef NK_HY2
    if (pick->network == NK_NET_HY2 &&
        !(rt->hy2 = nk_hy2_new(pick, opts->ca_file, rt->max_conns, opts->quic_cc))) {
        nk_err_set(err, "cannot initialize Hysteria 2");
        nk_runtime_free(rt);
        return NULL;
    }
#endif
    if (pick->network == NK_NET_DNSTT &&
        !(rt->dnstt = nk_dnstt_new(pick, opts->ca_file, rt->insecure))) {
        nk_err_set(err, "cannot initialize dnstt/noizdns");
        nk_runtime_free(rt);
        return NULL;
    }
    if (pick->network == NK_NET_ANYTLS) {
        tls_plan plan;
        char perr[128] = { 0 };
        if (tls_plan_make(rt, &plan, perr, sizeof(perr)) != 0 ||
            !(rt->anytls = nk_anytls_pool_new(pick, &plan.tls, rt->max_conns))) {
            nk_err_set(err, "%s", perr[0] ? perr : "cannot initialize AnyTLS");
            nk_runtime_free(rt);
            return NULL;
        }
    }
    if (pick->network == NK_NET_WG) {
        char werr[256] = { 0 };
        if (!(rt->wg = nk_wg_new(pick, rt->max_conns, werr, sizeof(werr)))) {
            nk_err_set(err, "%s", werr[0] ? werr : "cannot initialize WireGuard");
            nk_runtime_free(rt);
            return NULL;
        }
    }
    if (pick->network == NK_NET_XHTTP &&
        (xo.mode == NK_MODE_STREAM_ONE || xo.mode == NK_MODE_PACKET_UP ||
         xo.mode == NK_MODE_STREAM_UP) &&
        pick->security != NK_SEC_NONE) {
        tls_plan plan;
        char perr[128];
        if (tls_plan_make(rt, &plan, perr, sizeof(perr)) == 0 && plan.h2)
            rt->h2mux = nk_h2mux_new(pick, &plan.tls, rt->max_conns);
    }
    if ((opts->smux || pick->smux_enabled) && !nk_vision_is_flow(pick->flow) &&
        (pick->network == NK_NET_TCP || pick->network == NK_NET_WS ||
         pick->network == NK_NET_HTTPUPGRADE)) {
        tls_plan plan;
        char perr[128];
        if (tls_plan_make(rt, &plan, perr, sizeof(perr)) == 0)
            rt->smux = nk_smux_pool_new(pick, &plan.tls, rt->max_conns,
                                        opts->smux_padding || pick->smux_padding);
    }
    if (opts->listen) {
        char host[256];
        int port;
        if (nk_parse_hostport(opts->listen, host, &port, 10808) != 0) {
            nk_err_set(err, "bad listen address '%s'", opts->listen);
            nk_runtime_free(rt);
            return NULL;
        }
        rt->inbounds = (nk_inbound *)calloc(1, sizeof(nk_inbound));
        if (!rt->inbounds) {
            nk_runtime_free(rt);
            return NULL;
        }
        rt->inbounds[0].type = NK_IN_SOCKS;
        rt->listen_override = strdup(host);
        if (!rt->listen_override) {
            nk_err_set(err, "out of memory");
            nk_runtime_free(rt);
            return NULL;
        }
        rt->inbounds[0].listen = rt->listen_override;
        rt->inbounds[0].port = port;
        rt->ninbounds = 1;
    } else if (p->ninbounds) {
        rt->inbounds = (nk_inbound *)calloc(p->ninbounds, sizeof(nk_inbound));
        if (!rt->inbounds) {
            nk_runtime_free(rt);
            return NULL;
        }
        memcpy(rt->inbounds, p->inbounds, p->ninbounds * sizeof(nk_inbound));
        rt->ninbounds = p->ninbounds;
    } else {
        rt->inbounds = (nk_inbound *)calloc(1, sizeof(nk_inbound));
        if (!rt->inbounds) {
            nk_runtime_free(rt);
            return NULL;
        }
        rt->inbounds[0].type = NK_IN_SOCKS;
        rt->inbounds[0].listen = "127.0.0.1";
        rt->inbounds[0].port = 10808;
        rt->ninbounds = 1;
    }

    if (rt->tun_fd > 0) {
        int flags = fcntl(rt->tun_fd, F_GETFL);
        if (flags < 0 || (flags & O_ACCMODE) != O_RDWR ||
            rt->tun_mtu < 1280 || rt->tun_mtu > 1500) {
            nk_err_set(err, "invalid TUN descriptor or MTU");
            nk_runtime_free(rt);
            return NULL;
        }
    } else if (rt->tun_name && *rt->tun_name && (rt->tun_mtu < 1280 || rt->tun_mtu > 1500)) {
        nk_err_set(err, "invalid TUN MTU %d (must be 1280..1500)", rt->tun_mtu);
        nk_runtime_free(rt);
        return NULL;
    }
    return rt;
}

static void relay_done(void *arg)
{
    nk_runtime *rt = arg;
    pthread_mutex_lock(&rt->lock);
    if (!--rt->active)
        pthread_cond_signal(&rt->drained);
    pthread_mutex_unlock(&rt->lock);
}

void nk_runtime_set_traffic(nk_runtime *rt, nk_traffic *traffic)
{
    rt->traffic = traffic;
    traffic->down = traffic->up = 0;
    __atomic_store_n(&traffic->ready, 1, __ATOMIC_RELEASE);
}

int nk_runtime_run(nk_runtime *rt)
{
    if (!rt)
        return -1;
    if (rt->gid > 0) {
        if (setgroups(0, NULL) != 0 && errno != EPERM) {
            NK_LOGE("setgroups: %s", strerror(errno));
            return -1;
        }
        if (setgid((gid_t)rt->gid) != 0) {
            NK_LOGE("setgid(%d): %s", rt->gid, strerror(errno));
            return -1;
        }
    }

    char err[256] = {0};
    tls_plan plan;
    uint8_t uuid[16];
    int need_uuid = !rt->hy2 && !rt->wg && !rt->anytls && (!rt->dnstt || (rt->ob->uuid && *rt->ob->uuid));
    if ((need_uuid && nk_uuid_parse(rt->ob->uuid, uuid) != 0) ||
        tls_plan_make(rt, &plan, err, sizeof(err)) != 0) {
        NK_LOGE("%s", err[0] ? err : "invalid VLESS UUID");
        return -1;
    }
    nk_listener *ls = (nk_listener *)calloc(rt->ninbounds, sizeof(nk_listener));
    if (!ls)
        return -1;

    int rc = -1;
    int run_tun_fd = rt->tun_fd;
    int owned_tun_fd = -1, vnet = 0;
    if (rt->hy2 || rt->wg || (!rt->venc && nk_h2mux_has_pump(rt->h2mux)) || nk_router_has_rules(rt->router))
        rt->loop = nk_evloop_new(rt->max_conns, relay_done, rt, rt->traffic);
    size_t opened = 0;
    for (size_t i = 0; i < rt->ninbounds; i++) {
        nk_listener *l = &ls[opened++];
        l->rt = rt;
        l->in = rt->inbounds[i];
        l->udp_fd = -1;
        l->fd = tcp_listen(&l->in, err, sizeof(err));
        if (l->fd < 0) {
            NK_LOGE("%s", err);
            goto finish;
        }
        if (l->in.type == NK_IN_DOKODEMO) {
            l->udp_fd = udp_bind(l->fd, err, sizeof(err));
            if (l->udp_fd < 0) {
                NK_LOGE("%s", err);
                goto finish;
            }
        }
    }
    for (size_t i = 0; i < opened; i++) {
        nk_listener *l = &ls[i];
        NK_LOGI("inbound %s:%d type %d", l->in.listen, l->in.port, l->in.type);
        if (pthread_create(&l->thread, NULL, listener_main, l) != 0) {
            NK_LOGE("cannot start listener");
            goto finish;
        }
        l->thread_started = 1;
        if (l->udp_fd >= 0) {
            if (pthread_create(&l->udp_thread, NULL, dns_udp_main, l) != 0) {
                NK_LOGE("cannot start UDP listener");
                goto finish;
            }
            l->has_udp_thread = 1;
        }
    }
    NK_LOGI("nekocore %s (%s) -> %s [%s]", NK_VERSION, nk_tls_backend(), rt->ob->tag,
            rt->ob->addr);

    /* Own lwIP on this thread. A broken VPN must take the proxy listeners
     * down too, otherwise a child with no packet path can look healthy. */
    rc = 0;
#ifdef __linux__
    if (run_tun_fd <= 0 && rt->tun_name && *rt->tun_name) {
        struct ifreq ifr;
#if defined(IFF_VNET_HDR) && defined(TUNSETOFFLOAD) && defined(TUN_F_TSO6) && defined(TUNSETVNETHDRSZ)
        const char *opt = getenv("NEKOCORE_VNET_HDR");
        if (opt && !strcmp(opt, "1")) {
            int header = NK_VNET_HEADER;
            owned_tun_fd = open("/dev/net/tun", O_RDWR);
            memset(&ifr, 0, sizeof(ifr));
            ifr.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR;
            snprintf(ifr.ifr_name, IFNAMSIZ, "%s", rt->tun_name);
            if (owned_tun_fd >= 0 && !ioctl(owned_tun_fd, TUNSETIFF, &ifr) &&
                !ioctl(owned_tun_fd, TUNSETVNETHDRSZ, &header) &&
                !ioctl(owned_tun_fd, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6)) {
                vnet = 1;
            } else if (owned_tun_fd >= 0) {
                close(owned_tun_fd);
                owned_tun_fd = -1;
            }
        }
#endif
        if (!vnet) {
            owned_tun_fd = open("/dev/net/tun", O_RDWR);
            memset(&ifr, 0, sizeof(ifr));
            ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
            snprintf(ifr.ifr_name, IFNAMSIZ, "%s", rt->tun_name);
            if (owned_tun_fd < 0 || ioctl(owned_tun_fd, TUNSETIFF, &ifr) != 0) {
                NK_LOGE("create TUN %s: %s", rt->tun_name, strerror(errno));
                rc = -1;
                goto finish;
            }
        }
        run_tun_fd = owned_tun_fd;
    }
#endif
    if (run_tun_fd > 0) {
        rc = nk_tun_run(run_tun_fd, rt->tun_mtu, vnet, rt->tun_control, rt->max_conns, rt->ob, &plan.tls,
                        plan.h2, rt->router, rt->tun_tag, &rt->stop, err, sizeof(err));
        if (rc != 0)
            NK_LOGE("%s", err);
    }
finish:
    if (owned_tun_fd >= 0)
        close(owned_tun_fd);
    if (rc != 0 || run_tun_fd > 0)
        nk_runtime_stop(rt);
    for (size_t i = 0; i < opened; i++) {
        nk_listener *l = &ls[i];
        if (l->thread_started)
            pthread_join(l->thread, NULL);
        if (l->has_udp_thread)
            pthread_join(l->udp_thread, NULL);
        if (l->fd >= 0)
            close(l->fd);
        if (l->udp_fd >= 0)
            close(l->udp_fd);
    }
    free(ls);
    /* All acceptors have stopped. Wake and drain every active relay worker
     * before returning so nk_runtime_free()/nk_config_free() never race them. */
    nk_runtime_stop(rt);
#ifdef NK_HY2
    if (rt->hy2)
        nk_hy2_stop(rt->hy2);
#endif
    if (rt->h2mux)
        nk_h2mux_stop(rt->h2mux);
    if (rt->smux)
        nk_smux_pool_stop(rt->smux);
    if (rt->anytls)
        nk_anytls_pool_stop(rt->anytls);
    if (rt->dnstt)
        nk_dnstt_stop(rt->dnstt);
    if (rt->wg)
        nk_wg_stop(rt->wg);
    pthread_mutex_lock(&rt->lock);
    for (conn_job *j = rt->jobs; j; j = j->next)
        shutdown(j->fd, SHUT_RDWR);
    /* No further handoffs after stop under the lock. Join outside it
     * because the loop reports completed relays through relay_done. */
    pthread_mutex_unlock(&rt->lock);
    nk_evloop_free(rt->loop);
    pthread_mutex_lock(&rt->lock);
    while (rt->active)
        pthread_cond_wait(&rt->drained, &rt->lock);
    rt->loop = NULL;
    pthread_mutex_unlock(&rt->lock);
    return rc;
}

void nk_runtime_stop(nk_runtime *rt)
{
    if (!rt)
        return;
    __atomic_store_n(&rt->stop, 1, __ATOMIC_RELEASE);
    int wfd = __atomic_load_n(&rt->stop_pipe[1], __ATOMIC_ACQUIRE);
    if (wfd >= 0) {
        char b = 1;
        ssize_t ignored = write(wfd, &b, 1);
        (void)ignored;
    }
}

void nk_runtime_free(nk_runtime *rt)
{
    if (!rt)
        return;
    int wfd = __atomic_exchange_n(&rt->stop_pipe[1], -1, __ATOMIC_ACQ_REL);
    if (wfd >= 0)
        close(wfd);
    if (rt->stop_pipe[0] >= 0) {
        close(rt->stop_pipe[0]);
        rt->stop_pipe[0] = -1;
    }
#ifdef NK_HY2
    nk_hy2_free(rt->hy2);
#endif
    nk_h2mux_free(rt->h2mux);
    nk_smux_pool_free(rt->smux);
    nk_anytls_pool_free(rt->anytls);
    nk_venc_client_free(rt->venc);
    nk_dnstt_free(rt->dnstt);
    nk_wg_free(rt->wg);
    nk_router_free(rt->router);
    free(rt->listen_override);
    free(rt->inbounds);
    pthread_cond_destroy(&rt->drained);
    pthread_mutex_destroy(&rt->lock);
    free(rt);
}
