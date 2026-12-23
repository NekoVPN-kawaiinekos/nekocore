#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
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

#define NK_STACK_SIZE (96 * 1024)
#define NK_DEFAULT_MAX_CONNS 128

struct nk_runtime {
    nk_config *cfg;
    const nk_outbound *ob;
    nk_inbound *inbounds;
    size_t ninbounds;
    volatile int stop;
    int insecure;
    const char *ca_file;
    int max_conns;
    int http1;
    int gid;
    int tun_fd;
    pthread_mutex_t lock;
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

typedef struct {
    nk_runtime *rt;
    int fd;
    int type;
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
    p->tls.sni = ob->sni && *ob->sni ? ob->sni
                 : ob->xp_host && *ob->xp_host ? ob->xp_host
                                              : ob->addr;
    if (ob->security == NK_SEC_REALITY) {
        size_t plen = 0;
        if (!ob->r_pubkey ||
            nk_base64_url_decode(ob->r_pubkey, strlen(ob->r_pubkey), p->pub, 32, &plen) != 0 ||
            plen != 32) {
            snprintf(err, errlen, "invalid REALITY public key");
            return -1;
        }
        if (ob->r_shortid) {
            const char *h = ob->r_shortid;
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
    p->h2 = ob->security == NK_SEC_REALITY ||
           (!rt->http1 && ob->security != NK_SEC_NONE && ob->alpn && strstr(ob->alpn, "h2"));
    p->tls.alpn = p->h2 ? "h2" : "http/1.1";
    p->tls.verify = !(rt->insecure || ob->allow_insecure);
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
    nk_xhttp *xh;
    pthread_t down;
    int down_started;
    volatile int stop;
} relay_ctx;

static void *download_main(void *arg)
{
    relay_ctx *c = (relay_ctx *)arg;
    char err[256];
    unsigned char *buf = (unsigned char *)malloc(16384);
    if (!buf) {
        c->stop = 1;
        shutdown(c->fd, SHUT_RDWR);
        return NULL;
    }
    if (nk_xhttp_start_down(c->xh, err, sizeof(err)) < 0) {
        if (!c->stop)
            NK_LOGW("download: %s", err);
    } else {
        while (!c->stop) {
            ssize_t n = nk_xhttp_read(c->xh, buf, 16384);
            if (n <= 0)
                break;
            if (write_all_tcp(c->fd, buf, (size_t)n) < 0)
                break;
        }
    }
    c->stop = 1;
    shutdown(c->fd, SHUT_RDWR);
    free(buf);
    return NULL;
}

static void tunnel(nk_runtime *rt, int fd, const char *host, int port,
                   const uint8_t *initial, size_t initial_len)
{
    char err[256] = { 0 };
    tls_plan plan;
    if (tls_plan_make(rt, &plan, err, sizeof(err)) != 0) {
        NK_LOGE("%s", err);
        return;
    }
    nk_xhttp *xh = nk_xhttp_new(rt->ob, &plan.tls, plan.h2);
    if (!xh) {
        NK_LOGE("out of memory");
        return;
    }

    relay_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.fd = fd;
    ctx.xh = xh;

    int post = nk_xhttp_packet_size(xh);
    unsigned char *buf = (unsigned char *)malloc((size_t)post + 320);
    uint8_t uuid[16];
    unsigned char *hdr = buf ? buf + post : NULL;
    size_t hlen = 0;
    if (buf && nk_uuid_parse(rt->ob->uuid, uuid) == 0)
        hlen = nk_vless_build_request(hdr, 320, uuid, 1, host, port);
    if (!buf || hlen == 0) {
        NK_LOGE("cannot build VLESS request");
        free(buf);
        nk_xhttp_free(xh);
        return;
    }

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, NK_STACK_SIZE);
    if (pthread_create(&ctx.down, &attr, download_main, &ctx) == 0)
        ctx.down_started = 1;
    pthread_attr_destroy(&attr);

    int first = 1;
    size_t ioff = 0;
    while (initial && ioff < initial_len && !ctx.stop) {
        size_t room = (size_t)post - (first ? hlen : 0);
        size_t n = initial_len - ioff;
        if (n > room)
            n = room;
        if (first)
            memcpy(buf, hdr, hlen);
        memcpy(buf + (first ? hlen : 0), initial + ioff, n);
        if (nk_xhttp_post(xh, buf, n + (first ? hlen : 0), err, sizeof(err)) < 0)
            break;
        first = 0;
        ioff += n;
    }
    while (!ctx.stop) {
        size_t room = (size_t)post - (first ? hlen : 0);
        ssize_t n = recv(fd, buf + (first ? hlen : 0), room, 0);
        if (n <= 0)
            break;
        size_t total = (size_t)n;
        if (first) {
            memcpy(buf, hdr, hlen);
            total += hlen;
            first = 0;
        }
        if (nk_xhttp_post(xh, buf, total, err, sizeof(err)) < 0) {
            if (!ctx.stop)
                NK_LOGW("upload: %s", err);
            break;
        }
    }
    ctx.stop = 1;
    shutdown(fd, SHUT_RDWR);
    if (ctx.down_started)
        pthread_join(ctx.down, NULL);
    free(buf);
    nk_xhttp_free(xh);
}

/* ------------------------------------------------------------------ */
/* inbounds                                                            */
/* ------------------------------------------------------------------ */

static void handle_socks(nk_runtime *rt, int fd, const char *user, const char *pass)
{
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
        if (nk_udp_relay(NK_UDP_SOCKS, fd, -1, NULL, 0, rt->ob, &plan.tls, plan.h2, &rt->stop,
                         err, sizeof(err)) != 0)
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
    tunnel(rt, fd, host, port, NULL, 0);
}

static int read_line(int fd, char *line, size_t cap)
{
    size_t o = 0;
    for (;;) {
        char ch;
        ssize_t n = recv(fd, &ch, 1, 0);
        if (n <= 0)
            return -1;
        if (ch == '\n') {
            while (o && line[o - 1] == '\r')
                o--;
            line[o] = '\0';
            return (int)o;
        }
        if (o + 1 < cap)
            line[o++] = ch;
    }
}

static void handle_http(nk_runtime *rt, int fd, const char *user, const char *pass)
{
    char line[1024];
    if (read_line(fd, line, sizeof(line)) < 0)
        return;
    char method[16] = { 0 }, target[512] = { 0 }, version[16] = { 0 };
    if (sscanf(line, "%15s %511s %15s", method, target, version) != 3)
        return;

    char proxyauth[512] = { 0 };
    char headers[8192];
    size_t hlen = 0;
    headers[0] = '\0';
    for (;;) {
        char h[1024];
        int n = read_line(fd, h, sizeof(h));
        if (n <= 0)
            break;
        if (!strncasecmp(h, "Proxy-Authorization:", 20)) {
            const char *v = h + 20;
            while (*v == ' ')
                v++;
            snprintf(proxyauth, sizeof(proxyauth), "%.*s", (int)(sizeof(proxyauth) - 1), v);
            continue;
        }
        if (!strncasecmp(h, "Proxy-Connection:", 17) || !strncasecmp(h, "Connection:", 11) ||
            !strncasecmp(h, "Host:", 5))
            continue;
        if (hlen + (size_t)n + 3 < sizeof(headers)) {
            memcpy(headers + hlen, h, (size_t)n);
            hlen += (size_t)n;
            headers[hlen++] = '\r';
            headers[hlen++] = '\n';
            headers[hlen] = '\0';
        }
    }

    if (user && *user) {
        char cred[256], b64[400], expect[420];
        int cl = snprintf(cred, sizeof(cred), "%s:%s", user, pass ? pass : "");
        if (cl < 0 || nk_base64_encode_std(cred, (size_t)cl, b64, sizeof(b64)) < 0 ||
            snprintf(expect, sizeof(expect), "Basic %s", b64) < 0 ||
            strcmp(proxyauth, expect) != 0) {
            static const char msg[] =
                "HTTP/1.1 407 Proxy Authentication Required\r\n"
                "Proxy-Authenticate: Basic realm=\"nekocore\"\r\n"
                "Connection: close\r\n\r\n";
            write_all_tcp(fd, msg, sizeof(msg) - 1);
            return;
        }
    }

    if (!strcmp(method, "CONNECT")) {
        char *host = target;
        int port = 443;
        char *colon = strrchr(target, ':');
        if (colon) {
            *colon = '\0';
            port = atoi(colon + 1);
        }
        static const char ok[] = "HTTP/1.1 200 Connection established\r\n\r\n";
        if (write_all_tcp(fd, ok, sizeof(ok) - 1) < 0)
            return;
        NK_LOGI("http connect %s:%d", host, port);
        tunnel(rt, fd, host, port, NULL, 0);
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
        return;
    }
    char *colon = strrchr(origin, ':');
    if (colon) {
        *colon = '\0';
        oport = atoi(colon + 1);
    }
    if (!path[0])
        snprintf(path, sizeof(path), "/");

    char req[9216];
    size_t rl = 0;
    int n = snprintf(req, sizeof(req), "%s %s HTTP/1.1\r\nHost: %s\r\n", method, path, origin);
    if (n < 0)
        return;
    rl = (size_t)n;
    if (hlen && rl + hlen < sizeof(req)) {
        memcpy(req + rl, headers, hlen);
        rl += hlen;
    }
    n = snprintf(req + rl, sizeof(req) - rl, "Connection: close\r\n\r\n");
    if (n < 0)
        return;
    rl += (size_t)n;
    NK_LOGI("http forward %s:%d", origin, oport);
    tunnel(rt, fd, origin, oport, (const uint8_t *)req, rl);
}

static void *conn_entry(void *arg)
{
    conn_job *j = (conn_job *)arg;
    nk_runtime *rt = j->rt;
    int fd = j->fd;
    switch (j->type) {
    case NK_IN_SOCKS:
        handle_socks(rt, fd, j->user, j->pass);
        break;
    case NK_IN_HTTP:
        handle_http(rt, fd, j->user, j->pass);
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
            if (port)
                tunnel(rt, fd, host, port, NULL, 0);
        }
        break;
    }
    case NK_IN_DOKODEMO:
        tunnel(rt, fd, j->dest_host, j->dest_port, NULL, 0);
        break;
    default:
        break;
    }
    close(fd);
    pthread_mutex_lock(&rt->lock);
    rt->active--;
    pthread_mutex_unlock(&rt->lock);
    free(j);
    return NULL;
}

static void spawn_conn(nk_listener *l, int fd)
{
    nk_runtime *rt = l->rt;
    nk_set_nodelay(fd);
    pthread_mutex_lock(&rt->lock);
    if (rt->active >= rt->max_conns) {
        pthread_mutex_unlock(&rt->lock);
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
        pthread_mutex_unlock(&rt->lock);
        return;
    }
    j->rt = rt;
    j->fd = fd;
    j->type = l->in.type;
    if (l->in.dest_host)
        snprintf(j->dest_host, sizeof(j->dest_host), "%s", l->in.dest_host);
    j->dest_port = l->in.dest_port;
    j->user = l->in.user;
    j->pass = l->in.pass;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, NK_STACK_SIZE);
    pthread_t t;
    int rc = pthread_create(&t, &attr, conn_entry, j);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        NK_LOGE("pthread_create: %s", strerror(rc));
        free(j);
        close(fd);
        pthread_mutex_lock(&rt->lock);
        rt->active--;
        pthread_mutex_unlock(&rt->lock);
    } else {
        pthread_detach(t);
    }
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

static void *tun_main(void *arg)
{
    nk_listener *l = (nk_listener *)arg;
    nk_runtime *rt = l->rt;
    char err[256];
    tls_plan plan;
    if (tls_plan_make(rt, &plan, err, sizeof(err)) != 0) {
        NK_LOGE("%s", err);
        return NULL;
    }
    nk_tun_run(l->in.fd, rt->ob, &plan.tls, plan.h2, &rt->stop, err, sizeof(err));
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
                 &plan.tls, plan.h2, &rt->stop, err, sizeof(err));
    return NULL;
}

/* ------------------------------------------------------------------ */
/* lifecycle                                                           */
/* ------------------------------------------------------------------ */

static int tcp_listen(const nk_inbound *in, char *err, size_t errlen)
{
    if (in->type != NK_IN_TPROXY)
        return nk_tcp_listen(in->listen, in->port, err, errlen);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        snprintf(err, errlen, "socket: %s", strerror(errno));
        return -1;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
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

static int udp_bind(const nk_inbound *in, char *err, size_t errlen)
{
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)in->port);
    if (inet_pton(AF_INET, in->listen, &addr.sin_addr) != 1)
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        snprintf(err, errlen, "udp bind %s:%d: %s", in->listen, in->port, strerror(errno));
        if (fd >= 0)
            close(fd);
        return -1;
    }
    return fd;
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
            if (p->outbounds[i].network == NK_NET_XHTTP) {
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
    if (pick->network != NK_NET_XHTTP) {
        nk_err_set(err, "outbound '%s': only XHTTP transport is implemented", pick->tag);
        return NULL;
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
    rt->gid = opts->gid;
    rt->tun_fd = opts->tun_fd;
    pthread_mutex_init(&rt->lock, NULL);

    if (opts->listen) {
        char *host = NULL;
        int port = 0;
        nk_arena *tmp = nk_arena_new(4096);
        if (!tmp || nk_parse_hostport(opts->listen, &host, &port, 10808, tmp) != 0 || !host) {
            nk_err_set(err, "bad listen address '%s'", opts->listen);
            if (tmp)
                nk_arena_free(tmp);
            nk_runtime_free(rt);
            return NULL;
        }
        rt->inbounds = (nk_inbound *)calloc(1, sizeof(nk_inbound));
        if (!rt->inbounds) {
            nk_arena_free(tmp);
            nk_runtime_free(rt);
            return NULL;
        }
        rt->inbounds[0].type = NK_IN_SOCKS;
        rt->inbounds[0].listen = strdup(host);
        rt->inbounds[0].port = port;
        rt->ninbounds = 1;
        nk_arena_free(tmp);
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
        rt->inbounds[0].listen = strdup("127.0.0.1");
        rt->inbounds[0].port = 10808;
        rt->ninbounds = 1;
    }

    if (rt->tun_fd >= 0) {
        nk_inbound *nb = (nk_inbound *)realloc(rt->inbounds, (rt->ninbounds + 1) * sizeof(*nb));
        if (!nb) {
            nk_runtime_free(rt);
            return NULL;
        }
        rt->inbounds = nb;
        memset(&rt->inbounds[rt->ninbounds], 0, sizeof(*nb));
        rt->inbounds[rt->ninbounds].type = NK_IN_TUN;
        rt->inbounds[rt->ninbounds].fd = rt->tun_fd;
        rt->inbounds[rt->ninbounds].listen = strdup("tun");
        rt->ninbounds++;
    }
    return rt;
}

int nk_runtime_run(nk_runtime *rt)
{
    if (!rt)
        return -1;
    if (rt->gid > 0 && setgid((gid_t)rt->gid) != 0)
        NK_LOGW("setgid(%d): %s", rt->gid, strerror(errno));

    if (pipe(rt->stop_pipe) != 0) {
        NK_LOGE("pipe: %s", strerror(errno));
        return -1;
    }
    nk_set_nonblock(rt->stop_pipe[0], 1);
    nk_set_nonblock(rt->stop_pipe[1], 1);

    nk_listener *ls = (nk_listener *)calloc(rt->ninbounds, sizeof(nk_listener));
    if (!ls)
        return -1;

    for (size_t i = 0; i < rt->ninbounds; i++) {
        char err[256];
        nk_listener *l = &ls[i];
        l->rt = rt;
        l->in = rt->inbounds[i];
        l->fd = -1;
        l->udp_fd = -1;
        if (l->in.type == NK_IN_TUN) {
            NK_LOGI("inbound tun fd %d", l->in.fd);
            if (pthread_create(&l->thread, NULL, tun_main, l) == 0)
                l->thread_started = 1;
            continue;
        }
        l->fd = tcp_listen(&l->in, err, sizeof(err));
        if (l->fd < 0) {
            NK_LOGE("%s", err);
            continue;
        }
        if (l->in.type == NK_IN_DOKODEMO) {
            l->udp_fd = udp_bind(&l->in, err, sizeof(err));
            if (l->udp_fd < 0)
                NK_LOGW("%s", err);
        }
        NK_LOGI("inbound %s:%d type %d", l->in.listen, l->in.port, l->in.type);
        if (pthread_create(&l->thread, NULL, listener_main, l) != 0) {
            NK_LOGE("cannot start listener");
            close(l->fd);
            l->fd = -1;
            if (l->udp_fd >= 0) {
                close(l->udp_fd);
                l->udp_fd = -1;
            }
            continue;
        }
        l->thread_started = 1;
        if (l->udp_fd >= 0 && pthread_create(&l->udp_thread, NULL, dns_udp_main, l) == 0)
            l->has_udp_thread = 1;
    }
    NK_LOGI("nekocore %s (%s) -> %s [%s]", NK_VERSION, nk_tls_backend(), rt->ob->tag,
            rt->ob->addr);

    for (size_t i = 0; i < rt->ninbounds; i++) {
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
    close(rt->stop_pipe[0]);
    close(rt->stop_pipe[1]);
    rt->stop_pipe[0] = rt->stop_pipe[1] = -1;
    return 0;
}

void nk_runtime_stop(nk_runtime *rt)
{
    if (!rt)
        return;
    rt->stop = 1;
    if (rt->stop_pipe[1] >= 0) {
        char b = 1;
        ssize_t ignored = write(rt->stop_pipe[1], &b, 1);
        (void)ignored;
    }
}

void nk_runtime_free(nk_runtime *rt)
{
    if (!rt)
        return;
    free(rt->inbounds);
    pthread_mutex_destroy(&rt->lock);
    free(rt);
}
