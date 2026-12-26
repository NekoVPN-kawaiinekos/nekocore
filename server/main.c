/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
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
        s = nk_srv_tls_accept(inb->tls_ctx, fd, cfg->handshake_timeout_ms, err, sizeof(err));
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

static void usage(void)
{
    fprintf(stderr,
            "Usage:\n"
            "  nekoserver [run] -c <config.json> [-test] [--asset-dir <dir>] [--max-conns N] [-v|-q]\n"
            "  nekoserver keygen | x25519\n"
            "  nekoserver version\n");
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    nk_log_set_level(NK_LOG_INFO);

    const char *config_path = NULL;
    const char *asset_dir = NULL;
    int test_only = 0;
    int max_conns = 0;

    int i = 1;
    if (i < argc) {
        if (!strcmp(argv[i], "keygen") || !strcmp(argv[i], "x25519"))
            return cmd_keygen();
        if (!strcmp(argv[i], "version") || !strcmp(argv[i], "-version") || !strcmp(argv[i], "--version")) {
            printf("nekoserver %s\n", NK_VERSION);
            return 0;
        }
        if (!strcmp(argv[i], "run"))
            i++;
    }

    for (; i < argc; i++) {
        if ((!strcmp(argv[i], "-c") || !strcmp(argv[i], "--config")) && i + 1 < argc) {
            config_path = argv[++i];
        } else if ((!strcmp(argv[i], "-test") || !strcmp(argv[i], "--test"))) {
            test_only = 1;
        } else if (!strcmp(argv[i], "--asset-dir") && i + 1 < argc) {
            asset_dir = argv[++i];
        } else if (!strcmp(argv[i], "--max-conns") && i + 1 < argc) {
            max_conns = atoi(argv[++i]);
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

    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_srv_cfg *cfg = nk_srv_config_load_file(config_path, asset_dir, &err);
    if (!cfg) {
        fprintf(stderr, "nekoserver: %s\n", err.message[0] ? err.message : "config error");
        return 1;
    }
    if (max_conns > 0)
        cfg->max_conns = max_conns;

    /* Initialize TLS / REALITY contexts & XHTTP session hubs */
    char ierr[256] = { 0 };
    for (size_t k = 0; k < cfg->ninbounds; k++) {
        nk_srv_inbound *inb = &cfg->inbounds[k];
        if (inb->security == NK_SEC_REALITY) {
            inb->reality_ctx = nk_srv_reality_ctx_new(inb, ierr, sizeof(ierr));
            if (!inb->reality_ctx) {
                fprintf(stderr, "nekoserver: [%s] %s\n", inb->tag, ierr);
                nk_srv_config_free(cfg);
                return 1;
            }
        } else if (inb->security == NK_SEC_TLS) {
            inb->tls_ctx = nk_srv_tls_ctx_new(inb, ierr, sizeof(ierr));
            if (!inb->tls_ctx) {
                fprintf(stderr, "nekoserver: [%s] %s\n", inb->tag, ierr);
                nk_srv_config_free(cfg);
                return 1;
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
    }

    if (test_only) {
        printf("Configuration OK (%zu inbound%s)\n", cfg->ninbounds,
               cfg->ninbounds == 1 ? "" : "s");
        nk_srv_config_free(cfg);
        return 0;
    }

    /* Bind listeners */
    for (size_t k = 0; k < cfg->ninbounds; k++) {
        nk_srv_inbound *inb = &cfg->inbounds[k];
        inb->listen_fd = nk_tcp_listen(inb->listen, inb->port, ierr, sizeof(ierr));
        if (inb->listen_fd < 0) {
            fprintf(stderr, "nekoserver: [%s] listen %s:%d: %s\n", inb->tag, inb->listen,
                    inb->port, ierr);
            for (size_t j = 0; j < k; j++)
                close(cfg->inbounds[j].listen_fd);
            nk_srv_config_free(cfg);
            return 1;
        }
        NK_LOGI("[%s] listening %s:%d (vless/%s/%s, %zu client%s)", inb->tag, inb->listen,
                inb->port, net_name(inb->network), sec_name(inb->security), inb->nclients,
                inb->nclients == 1 ? "" : "s");
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    int active_conns = 0;
    pthread_t *threads = (pthread_t *)calloc(cfg->ninbounds, sizeof(pthread_t));
    accept_arg *args = (accept_arg *)calloc(cfg->ninbounds, sizeof(accept_arg));
    if (!threads || !args) {
        free(threads);
        free(args);
        for (size_t k = 0; k < cfg->ninbounds; k++)
            close(cfg->inbounds[k].listen_fd);
        nk_srv_config_free(cfg);
        return 1;
    }

    for (size_t k = 0; k < cfg->ninbounds; k++) {
        args[k].cfg = cfg;
        args[k].inb = &cfg->inbounds[k];
        args[k].active_conns = &active_conns;
        pthread_create(&threads[k], NULL, accept_loop, &args[k]);
    }
    for (size_t k = 0; k < cfg->ninbounds; k++)
        pthread_join(threads[k], NULL);

    for (size_t k = 0; k < cfg->ninbounds; k++)
        close(cfg->inbounds[k].listen_fd);
    free(threads);
    free(args);
    nk_srv_config_free(cfg);
    return 0;
}
