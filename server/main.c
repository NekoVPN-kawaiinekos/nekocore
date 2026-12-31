/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"
#include "h3mux.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

/* nekoserver - compact low-RAM VLESS server (REALITY, TLS, XHTTP, WS, HTTPUpgrade, gRPC) */

static volatile int g_stop = 0;

static void on_signal(int sig)
{
    (void)sig;
    nk_set_stopped((int *)&g_stop);
}

static const char *net_name(int n)
{
    switch (n) {
    case NK_NET_TCP: return "tcp";
    case NK_NET_XHTTP: return "xhttp";
    case NK_NET_WS: return "ws";
    case NK_NET_HTTPUPGRADE: return "httpupgrade";
    case NK_NET_GRPC: return "grpc";
    default: return "?";
    }
}

static const char *sec_name(int s)
{
    switch (s) {
    case NK_SEC_NONE: return "none";
    case NK_SEC_TLS: return "tls";
    case NK_SEC_REALITY: return "reality";
    default: return "?";
    }
}

static int cmd_keygen(void)
{
    uint8_t priv[32], pub[32], sid[8];
    if (nk_x25519_keypair(pub, priv) != 0) {
        fprintf(stderr, "nekoserver: key generation failed\n");
        return 1;
    }
    nk_rand_bytes(sid, sizeof(sid));
    char uuid[37];
    nk_uuid_generate(uuid);

    nk_arena *a = nk_arena_new(1024);
    char *priv_b64 = nk_base64_url_encode(a, priv, 32);
    char *pub_b64 = nk_base64_url_encode(a, pub, 32);
    printf("PrivateKey: %s\n", priv_b64 ? priv_b64 : "");
    printf("PublicKey:  %s\n", pub_b64 ? pub_b64 : "");
    printf("UUID:       %s\n", uuid);
    printf("ShortId:    ");
    for (size_t i = 0; i < sizeof(sid); i++)
        printf("%02x", sid[i]);
    printf("\n");
    nk_arena_free(a);
    return 0;
}

static int cmd_vlessenc(void)
{
    char xdec[160], xenc[160], mdec[256], menc[2048];
    if (nk_venc_keygen(xdec, sizeof(xdec), xenc, sizeof(xenc),
                       mdec, sizeof(mdec), menc, sizeof(menc)) != 0) {
        fprintf(stderr, "nekoserver: vlessenc key generation failed\n");
        return 1;
    }
    printf("Choose one Authentication to use, do not mix them. "
           "Ephemeral key exchange is Post-Quantum safe anyway.\n\n");
    printf("Authentication: X25519, not Post-Quantum\n"
           "\"decryption\": \"%s\"\n"
           "\"encryption\": \"%s\"\n\n", xdec, xenc);
    printf("Authentication: ML-KEM-768, Post-Quantum\n"
           "\"decryption\": \"%s\"\n"
           "\"encryption\": \"%s\"\n", mdec, menc);
    nk_memzero(xdec, sizeof(xdec));
    nk_memzero(mdec, sizeof(mdec));
    return 0;
}

static void get_peer_ip(int fd, char out[48])
{
    out[0] = '\0';
    struct sockaddr_storage ss;
    socklen_t slen = sizeof(ss);
    if (getpeername(fd, (struct sockaddr *)&ss, &slen) != 0)
        return;
    if (ss.ss_family == AF_INET) {
        inet_ntop(AF_INET, &((struct sockaddr_in *)&ss)->sin_addr, out, 48);
    } else if (ss.ss_family == AF_INET6) {
        struct in6_addr *a6 = &((struct sockaddr_in6 *)&ss)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(a6)) {
            struct in_addr a4;
            memcpy(&a4, a6->s6_addr + 12, 4);
            inet_ntop(AF_INET, &a4, out, 48);
        } else {
            inet_ntop(AF_INET6, a6, out, 48);
        }
    }
}

/* Consumes optional PROXY protocol v1 or v2 header when acceptProxyProtocol is enabled. */
static int consume_proxy_protocol(int fd, char client_ip[48])
{
    static const uint8_t v2_sig[12] = { 0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d,
                                        0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a };
    uint8_t peek[16];
    ssize_t n = recv(fd, peek, sizeof(peek), MSG_PEEK);
    if (n < 6)
        return 0;
    if (n >= 16 && memcmp(peek, v2_sig, 12) == 0) {
        uint8_t hdr[16];
        if (nk_read_full(fd, hdr, 16) != 0)
            return -1;
        uint16_t alen = (uint16_t)((hdr[14] << 8) | hdr[15]);
        if (alen > 512)
            return -1;
        uint8_t abuf[512];
        if (alen > 0 && nk_read_full(fd, abuf, alen) != 0)
            return -1;
        uint8_t fam = hdr[13] & 0xf0u;
        if (fam == 0x10 && alen >= 12)
            inet_ntop(AF_INET, abuf, client_ip, 48);
        else if (fam == 0x20 && alen >= 36)
            inet_ntop(AF_INET6, abuf, client_ip, 48);
        return 0;
    }
    if (memcmp(peek, "PROXY ", 6) == 0) {
        char line[128];
        size_t o = 0;
        while (o + 1 < sizeof(line)) {
            uint8_t c;
            if (nk_read_full(fd, &c, 1) != 0)
                return -1;
            line[o++] = (char)c;
            if (o >= 2 && line[o - 2] == '\r' && line[o - 1] == '\n') {
                line[o - 2] = '\0';
                char proto[16], src[48];
                if (sscanf(line, "PROXY %15s %47s", proto, src) == 2 &&
                    strcmp(proto, "UNKNOWN") != 0)
                    snprintf(client_ip, 48, "%s", src);
                return 0;
            }
        }
        return -1;
    }
    return 0;
}

typedef struct {
    nk_srv_cfg *cfg;
    nk_srv_inbound *inb;
    int client_fd;
    int *active_conns;
} conn_job;

static void *conn_worker(void *arg)
{
    conn_job *job = (conn_job *)arg;
    nk_srv_cfg *cfg = job->cfg;
    nk_srv_inbound *inb = job->inb;
    int fd = job->client_fd;
    int *active = job->active_conns;
    free(job);

    nk_set_nodelay(fd);
    if (inb->tcp_cc && *inb->tcp_cc)
        (void)nk_set_tcp_congestion(fd, inb->tcp_cc);
    nk_set_tcp_notsent_lowat(fd, 131072);

    char cip[48] = { 0 };
    get_peer_ip(fd, cip);
    if (inb->accept_proxy_protocol && consume_proxy_protocol(fd, cip) != 0) {
        close(fd);
        __atomic_sub_fetch(active, 1, __ATOMIC_RELEASE);
        return NULL;
    }

    nk_srv_stream *s = NULL;
    char err[256] = { 0 };
    if (inb->security == NK_SEC_REALITY) {
        int rc = nk_srv_reality_accept(inb->reality_ctx, fd, cfg->handshake_timeout_ms, &s,
                                       err, sizeof(err));
        if (rc <= 0) {
            if (rc < 0)
                NK_LOGD("[%s] %s", inb->tag, err);
            __atomic_sub_fetch(active, 1, __ATOMIC_RELEASE);
            return NULL;
        }
    } else if (inb->security == NK_SEC_TLS) {
        s = inb->ech_ctx
                ? nk_srv_ech_accept(inb->ech_ctx, fd, cfg->handshake_timeout_ms, err, sizeof(err))
                : nk_srv_tls_accept(inb->tls_ctx, fd, cfg->handshake_timeout_ms, err, sizeof(err));
        if (!s) {
            NK_LOGD("[%s] %s", inb->tag, err);
            __atomic_sub_fetch(active, 1, __ATOMIC_RELEASE);
            return NULL;
        }
    } else {
        s = nk_srv_plain_wrap(fd);
        if (!s) {
            __atomic_sub_fetch(active, 1, __ATOMIC_RELEASE);
            return NULL;
        }
    }

    snprintf(s->client_ip, sizeof(s->client_ip), "%s", cip);
    if (inb->protocol == NK_SRV_PROTO_ANYTLS)
        nk_srv_anytls_serve(cfg, inb, s, &g_stop);
    else
        nk_srv_handle_stream(cfg, inb, s, &g_stop);
    nk_srv_stream_close(s);
    __atomic_sub_fetch(active, 1, __ATOMIC_RELEASE);
    return NULL;
}

typedef struct {
    nk_srv_cfg *cfg;
    nk_srv_inbound *inb;
    int *active_conns;
} accept_arg;

static void *accept_loop(void *arg)
{
    accept_arg *aa = (accept_arg *)arg;
    nk_srv_cfg *cfg = aa->cfg;
    nk_srv_inbound *inb = aa->inb;
    int *active = aa->active_conns;

    while (!nk_is_stopped((const int *)&g_stop)) {
        struct pollfd p = { inb->listen_fd, POLLIN, 0 };
        int pr = poll(&p, 1, 500);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pr == 0) {
            if (inb->xhttp_hub)
                nk_srv_xhttp_hub_reap(inb->xhttp_hub, 30000);
            continue;
        }
        int cfd = accept(inb->listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            continue;
        }
        int cur = __atomic_add_fetch(active, 1, __ATOMIC_ACQ_REL);
        if (cur > cfg->max_conns) {
            __atomic_sub_fetch(active, 1, __ATOMIC_RELEASE);
            close(cfd);
            continue;
        }

        conn_job *job = (conn_job *)malloc(sizeof(*job));
        if (!job) {
            __atomic_sub_fetch(active, 1, __ATOMIC_RELEASE);
            close(cfd);
            continue;
        }
        job->cfg = cfg;
        job->inb = inb;
        job->client_fd = cfd;
        job->active_conns = active;

        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&attr, 256 * 1024);
        pthread_t tid;
        if (pthread_create(&tid, &attr, conn_worker, job) != 0) {
            free(job);
            __atomic_sub_fetch(active, 1, __ATOMIC_RELEASE);
            close(cfd);
        }
        pthread_attr_destroy(&attr);
    }
    return NULL;
}

static void *hy2_loop(void *arg)
{
    accept_arg *aa = (accept_arg *)arg;
    nk_srv_hy2_serve(aa->cfg, aa->inb, aa->active_conns, &g_stop);
    return NULL;
}

static void *h3_loop(void *arg)
{
    accept_arg *aa = (accept_arg *)arg;
    nk_srv_h3_serve(aa->cfg, aa->inb, aa->active_conns, &g_stop);
    return NULL;
}

static int inb_has_h3(const nk_srv_inbound *inb)
{
    return inb->protocol == NK_SRV_PROTO_VLESS && inb->network == NK_NET_XHTTP &&
           inb->security == NK_SEC_TLS && nk_alpn_has_h3(inb->alpn);
}

static int inb_is_h3_only(const nk_srv_inbound *inb)
{
    return inb->protocol == NK_SRV_PROTO_VLESS && inb->network == NK_NET_XHTTP &&
           inb->security == NK_SEC_TLS && nk_alpn_is_h3(inb->alpn);
}

static void usage(void)
{
    fprintf(stderr,
            "Usage:\n"
            "  nekoserver [run] -c <config.json|stdin> [-test] [--api-socket <unix-path>]\n"
            "             [--asset-dir <dir>] [--max-conns N] [--tcp-cc <algo>] [-v|-q]\n"
            "  nekoserver keygen | x25519 | vlessenc\n"
            "  nekoserver version\n");
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    nk_log_set_level(NK_LOG_INFO);

    const char *config_path = NULL;
    const char *asset_dir = getenv("XRAY_LOCATION_ASSET");
    const char *api_socket = getenv("NK_API_SOCKET");
    int test_only = 0;
    int max_conns = 0;

    int i = 1;
    if (i < argc) {
        if (!strcmp(argv[i], "keygen") || !strcmp(argv[i], "x25519"))
            return cmd_keygen();
        if (!strcmp(argv[i], "vlessenc"))
            return cmd_vlessenc();
        if (!strcmp(argv[i], "version") || !strcmp(argv[i], "-version") ||
            !strcmp(argv[i], "--version")) {
            printf("nekoserver %s\n", NK_VERSION);
            return 0;
        }
        if (!strcmp(argv[i], "run"))
            i++;
    }

    for (; i < argc; i++) {
        if ((!strcmp(argv[i], "-c") || !strcmp(argv[i], "-config") ||
             !strcmp(argv[i], "--config")) && i + 1 < argc) {
            config_path = argv[++i];
        } else if ((!strcmp(argv[i], "-format") || !strcmp(argv[i], "--format")) && i + 1 < argc) {
            i++; /* ignore -format json for Xray CLI compatibility */
        } else if (!strcmp(argv[i], "--disable-color")) {
            /* ignore */
        } else if (!strcmp(argv[i], "-test") || !strcmp(argv[i], "--test")) {
            test_only = 1;
        } else if (!strcmp(argv[i], "--asset-dir") && i + 1 < argc) {
            asset_dir = argv[++i];
        } else if (!strcmp(argv[i], "--api-socket") && i + 1 < argc) {
            api_socket = argv[++i];
        } else if (!strcmp(argv[i], "--max-conns") && i + 1 < argc) {
            max_conns = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--tcp-cc") && i + 1 < argc) {
            const char *algo = argv[++i];
            if (!nk_tcp_cc_valid(algo)) {
                fprintf(stderr, "nekoserver: invalid --tcp-cc '%s'\n", algo);
                return 2;
            }
            nk_set_default_tcp_cc(algo);
        } else if (!strcmp(argv[i], "-v")) {
            nk_log_set_level(NK_LOG_DEBUG);
        } else if (!strcmp(argv[i], "-q")) {
            nk_log_set_level(NK_LOG_ERROR);
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            usage();
            return 0;
        } else {
            fprintf(stderr, "nekoserver: unknown option '%s'\n", argv[i]);
            usage();
            return 2;
        }
    }

    if (!config_path) {
        usage();
        return 2;
    }

    if (!asset_dir || !*asset_dir) {
        struct stat st;
        if (stat("/usr/local/share/xray", &st) == 0 && S_ISDIR(st.st_mode))
            asset_dir = "/usr/local/share/xray";
    }

    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_srv_cfg *cfg = nk_srv_config_load_file(config_path, asset_dir, &err);
    if (!cfg) {
        fprintf(stderr, "nekoserver: %s\n", err.message[0] ? err.message : "config error");
        return 1;
    }
    if (cfg->ninbounds == 0 && (!api_socket || !*api_socket)) {
        fprintf(stderr, "nekoserver: config has no supported VLESS inbounds\n");
        nk_srv_config_free(cfg);
        return 1;
    }
    if (max_conns > 0)
        cfg->max_conns = max_conns;

    char ierr[256] = { 0 };
    for (size_t k = 0; k < cfg->ninbounds; k++) {
        nk_srv_inbound *inb = &cfg->inbounds[k];
        if (inb->protocol == NK_SRV_PROTO_HY2) {
            inb->hy2_ctx = nk_srv_hy2_ctx_new(inb, ierr, sizeof(ierr));
            if (!inb->hy2_ctx) {
                fprintf(stderr, "nekoserver: [%s] %s\n", inb->tag, ierr);
                nk_srv_config_free(cfg);
                return 1;
            }
            continue;
        }
        if (inb->security == NK_SEC_REALITY) {
            inb->reality_ctx = nk_srv_reality_ctx_new(inb, ierr, sizeof(ierr));
            if (!inb->reality_ctx) {
                fprintf(stderr, "nekoserver: [%s] %s\n", inb->tag, ierr);
                nk_srv_config_free(cfg);
                return 1;
            }
        } else if (inb->security == NK_SEC_TLS) {
            if (!inb_is_h3_only(inb)) {
                if (inb->ech_keys && *inb->ech_keys) {
                    inb->ech_ctx = nk_srv_ech_ctx_new(inb, ierr, sizeof(ierr));
                    if (!inb->ech_ctx) {
                        fprintf(stderr, "nekoserver: [%s] %s\n", inb->tag, ierr);
                        nk_srv_config_free(cfg);
                        return 1;
                    }
                } else {
                    inb->tls_ctx = nk_srv_tls_ctx_new(inb, ierr, sizeof(ierr));
                    if (!inb->tls_ctx) {
                        fprintf(stderr, "nekoserver: [%s] %s\n", inb->tag, ierr);
                        nk_srv_config_free(cfg);
                        return 1;
                    }
                }
            }
            if (inb_has_h3(inb)) {
                inb->hy2_ctx = nk_srv_hy2_ctx_new(inb, ierr, sizeof(ierr));
                if (!inb->hy2_ctx) {
                    fprintf(stderr, "nekoserver: [%s] %s\n", inb->tag, ierr);
                    nk_srv_config_free(cfg);
                    return 1;
                }
            }
        }
        if (inb->network == NK_NET_XHTTP) {
            inb->xhttp_hub = nk_srv_xhttp_hub_new();
            if (!inb->xhttp_hub) {
                fprintf(stderr, "nekoserver: out of memory\n");
                nk_srv_config_free(cfg);
                return 1;
            }
        }
        if (inb->vless_decryption && *inb->vless_decryption) {
            inb->venc = nk_venc_server_new(inb->vless_decryption, ierr, sizeof(ierr));
            if (!inb->venc) {
                fprintf(stderr, "nekoserver: [%s] %s\n", inb->tag, ierr);
                nk_srv_config_free(cfg);
                return 1;
            }
        }
    }

    if (test_only) {
        printf("Configuration OK (%zu inbound%s, %zu outbound%s)\n",
               cfg->ninbounds, cfg->ninbounds == 1 ? "" : "s",
               cfg->noutbounds, cfg->noutbounds == 1 ? "" : "s");
        nk_srv_config_free(cfg);
        return 0;
    }

    for (size_t k = 0; k < cfg->ninbounds; k++) {
        nk_srv_inbound *inb = &cfg->inbounds[k];
        if (inb->protocol == NK_SRV_PROTO_HY2) {
            NK_LOGI("[%s] listening udp %s:%d (hysteria2/quic/tls, %zu client%s)", inb->tag,
                    inb->listen, inb->port, inb->nclients, inb->nclients == 1 ? "" : "s");
            continue;
        }
        if (inb_is_h3_only(inb)) {
            NK_LOGI("[%s] listening udp %s:%d (vless%s/xhttp/h3, %zu client%s)", inb->tag,
                    inb->listen, inb->port, inb->venc ? "+enc" : "", inb->nclients,
                    inb->nclients == 1 ? "" : "s");
            continue;
        }
        inb->listen_fd = nk_tcp_listen(inb->listen, inb->port, ierr, sizeof(ierr));
        if (inb->listen_fd < 0) {
            fprintf(stderr, "nekoserver: [%s] listen %s:%d: %s\n", inb->tag, inb->listen,
                    inb->port, ierr);
            for (size_t j = 0; j < k; j++) {
                if (cfg->inbounds[j].listen_fd >= 0)
                    close(cfg->inbounds[j].listen_fd);
            }
            nk_srv_config_free(cfg);
            return 1;
        }
        if (inb->tcp_cc && *inb->tcp_cc)
            (void)nk_set_tcp_congestion(inb->listen_fd, inb->tcp_cc);
        NK_LOGI("[%s] listening %s:%d (vless%s/%s/%s%s, %zu client%s)", inb->tag, inb->listen,
                inb->port, inb->venc ? "+enc" : "", net_name(inb->network),
                sec_name(inb->security), inb_has_h3(inb) ? "+h3" : "", inb->nclients,
                inb->nclients == 1 ? "" : "s");
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    static int active_conns;
    cfg->active_conns_ptr = &active_conns;
    nk_srv_chain_start_probes(cfg);

    pthread_t api_tid;
    int has_api = 0;
    if (api_socket && *api_socket) {
        if (nk_srv_api_start(cfg, api_socket, &g_stop, &api_tid, ierr, sizeof(ierr)) != 0) {
            fprintf(stderr, "nekoserver: %s\n", ierr);
            for (size_t k = 0; k < cfg->ninbounds; k++)
                close(cfg->inbounds[k].listen_fd);
            nk_srv_config_free(cfg);
            return 1;
        }
        has_api = 1;
    }

    size_t nthreads = 0;
    for (size_t k = 0; k < cfg->ninbounds; k++) {
        nthreads++;
        if (inb_has_h3(&cfg->inbounds[k]) && !inb_is_h3_only(&cfg->inbounds[k]))
            nthreads++;
    }
    pthread_t *threads = nthreads ? (pthread_t *)calloc(nthreads, sizeof(pthread_t)) : NULL;
    accept_arg *args = nthreads ? (accept_arg *)calloc(nthreads, sizeof(accept_arg)) : NULL;

    size_t ti = 0;
    for (size_t k = 0; k < cfg->ninbounds; k++) {
        nk_srv_inbound *inb = &cfg->inbounds[k];
        args[ti].cfg = cfg;
        args[ti].inb = inb;
        args[ti].active_conns = &active_conns;
        void *(*fn)(void *) = inb->protocol == NK_SRV_PROTO_HY2 ? hy2_loop
                            : inb_is_h3_only(inb)               ? h3_loop
                                                                : accept_loop;
        pthread_create(&threads[ti], NULL, fn, &args[ti]);
        ti++;
        if (inb_has_h3(inb) && !inb_is_h3_only(inb)) {
            args[ti].cfg = cfg;
            args[ti].inb = inb;
            args[ti].active_conns = &active_conns;
            pthread_create(&threads[ti], NULL, h3_loop, &args[ti]);
            ti++;
        }
    }
    if (nthreads == 0) {
        while (!nk_is_stopped((const int *)&g_stop))
            usleep(200000);
    } else {
        for (size_t k = 0; k < nthreads; k++)
            pthread_join(threads[k], NULL);
    }

    if (has_api)
        pthread_join(api_tid, NULL);

    for (size_t k = 0; k < cfg->ninbounds; k++) {
        if (cfg->inbounds[k].listen_fd >= 0)
            close(cfg->inbounds[k].listen_fd);
    }
    free(threads);
    free(args);
    /* Acceptors are joined, but detached connection workers can still be
     * draining. They borrow cfg until their final active_conns decrement.
     * If any remain at process exit, leave that storage to the OS. */
    nk_srv_chain_stop_probes(cfg);
    if (__atomic_load_n(&active_conns, __ATOMIC_ACQUIRE) == 0)
        nk_srv_config_free(cfg);
    return 0;
}
