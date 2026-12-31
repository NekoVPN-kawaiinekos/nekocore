/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"
#include "hy2_brutal.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#if defined(__ANDROID__) && !defined(NK_ANDROID_MUSL)
#include <dlfcn.h>
#endif
#ifdef __linux__
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <sys/stat.h>
#endif

static nk_runtime *g_rt;

static void on_signal(int sig)
{
    (void)sig;
    int saved = errno;
    nk_runtime *rt = __atomic_load_n(&g_rt, __ATOMIC_ACQUIRE);
    if (rt)
        nk_runtime_stop(rt);
    errno = saved;
}

static void usage(FILE *out)
{
    fprintf(out,
            "nekocore %s - compact Xray-compatible client core\n"
            "\n"
            "usage:\n"
            "  nekocore run  -c <config> [-test] [-p <profile>] [-t <tag>] [-l host:port]\n"
            "                [--insecure] [--ca <pem>] [--asset-dir <dir>] [--max-conns N]\n"
            "                [--http1] [--tls-fragment] [--tls-record-fragment] [--no-pq]\n"
            "                [--tcp-window-clamp N] [--tcp-cc <algo>] [--quic-cc <algo>]\n"
            "                [--ech <b64|auto|domain[+https://...]>] [--smux] [--smux-padding] [--gid N]\n"
#ifdef __linux__
            "                [--traffic-fd N] (shared proxy payload counters)\n"
#endif
            "                [--tun <ifname>] [--mtu N] [--mark N] [--tun-fd N] [-v|-q]\n"
            "  nekocore run  --tun-socket <abstract-name>  (Android service)\n"
            "  nekocore probe <loopback-port>|--https  (Android latency check, profile on stdin)\n"
            "  nekocore list -c <config>\n"
            "  nekocore ech-keygen [public-name]  (generate ECHConfigList and ECHServerKeys)\n"
            "  nekocore sub  <url> [-o <file>] [-A <user-agent>] [--insecure] [--ca <pem>]\n"
            "  nekocore sub  --android -A <user-agent> --ca <pem> [--connect <ip>] (request on stdin)\n"
            "  nekocore api  --android (request on stdin)\n"
            "  nekocore version\n"
            "\n"
            "The config may be an Xray JSON subscription/profile dump or a\n"
            "base64 subscription with supported share links.\n",
            NK_VERSION);
}

static int cmd_ech_keygen(int argc, char **argv)
{
    const char *public_name = (argc >= 1 && argv[0][0]) ? argv[0] : "cloudflare-ech.com";
    char cfg_b64[1024], keys_b64[1024];
    if (nk_ech_keygen(public_name, 0, cfg_b64, sizeof(cfg_b64),
                      keys_b64, sizeof(keys_b64)) != 0) {
        fprintf(stderr, "nekocore: ech-keygen failed (invalid public name '%s'?)\n", public_name);
        return 1;
    }
    printf("publicName:    %s\n", public_name);
    printf("echConfigList: %s\n", cfg_b64);
    printf("echServerKeys: %s\n", keys_b64);
    return 0;
}

static int cmd_version(void)
{
    printf("nekocore %s\n", NK_VERSION);
    printf("tls backend: %s\n", nk_tls_backend());
    return 0;
}

static int cmd_list(const char *path)
{
    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_config *cfg = nk_config_load_file(path, &err);
    if (!cfg) {
        fprintf(stderr, "nekocore: %s\n", err.message);
        return 1;
    }
    int n = nk_config_profile_count(cfg);
    for (int i = 0; i < n; i++) {
        const char *remark = nk_config_profile_remark(cfg, i);
        printf("[%d] %s%s%s\n", i, remark ? remark : "(unnamed)",
               nk_config_socks_listen(cfg, i) ? "  " : "",
               nk_config_socks_listen(cfg, i) ? nk_config_socks_listen(cfg, i) : "");
        int m = nk_config_outbound_count(cfg, i);
        for (int j = 0; j < m; j++)
            printf("    - %s\n", nk_config_outbound_tag(cfg, i, j));
    }
    nk_config_free(cfg);
    return 0;
}

/* Keep subscription URLs and device identifiers out of argv and logs. */
static int sub_field(char *dst, size_t size)
{
    if (!fgets(dst, (int)size, stdin))
        return -1;
    size_t n = strcspn(dst, "\r\n");
    if (dst[n] != '\n')
        return -1;
    dst[n] = 0;
    return 0;
}

static int cmd_sub(int argc, char **argv)
{
    const char *url = NULL;
    const char *outfile = NULL;
    const char *ua = NULL;
    const char *ca = NULL;
    const char *connect_host = NULL;
    int insecure = 0, mobile = 0;
    char input[1536];
    nk_sub_device device;
    memset(&device, 0, sizeof(device));
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "-o") && i + 1 < argc)
            outfile = argv[++i];
        else if (!strcmp(argv[i], "-A") && i + 1 < argc)
            ua = argv[++i];
        else if (!strcmp(argv[i], "--ca") && i + 1 < argc)
            ca = argv[++i];
        else if (!strcmp(argv[i], "--connect") && i + 1 < argc)
            connect_host = argv[++i];
        else if (!strcmp(argv[i], "--android"))
            mobile = 1;
        else if (!strcmp(argv[i], "--insecure"))
            insecure = 1;
        else if (argv[i][0] == '-') {
            fprintf(stderr, "nekocore: unknown option %s\n", argv[i]);
            return 1;
        } else if (!url) {
            url = argv[i];
        }
    }
    if (mobile) {
        if (url || outfile || insecure || !ca || !ua ||
            sub_field(input, sizeof(input)) || sub_field(device.hwid, sizeof(device.hwid)) ||
            sub_field(device.version, sizeof(device.version)) || sub_field(device.model, sizeof(device.model)))
            return 1;
        if (connect_host && *connect_host)
            snprintf(device.connect_host, sizeof(device.connect_host), "%s", connect_host);
        url = input;
    }
    if (!url) {
        usage(stderr);
        return 1;
    }
    FILE *out = stdout;
    if (outfile) {
        out = fopen(outfile, "wb");
        if (!out) {
            fprintf(stderr, "nekocore: cannot open %s\n", outfile);
            return 1;
        }
    }
    char err[256];
    int rc = nk_fetch_url(url, ua, insecure, ca, mobile ? &device : NULL, out, err, sizeof(err));
    if (out != stdout)
        fclose(out);
    if (rc != 0) {
        fprintf(stderr, "nekocore: %s\n", err);
        return 1;
    }
    return 0;
}

static int cmd_api(int argc, char **argv)
{
    if (argc != 1 || strcmp(argv[0], "--android")) {
        usage(stderr);
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    char path[513], connect_host[256], bearer[1024], method[16];
    if (sub_field(path, sizeof(path)) || sub_field(connect_host, sizeof(connect_host)) ||
        sub_field(bearer, sizeof(bearer)) || sub_field(method, sizeof(method)))
        return 1;
    unsigned char body[65536];
    size_t body_len = 0;
    if (!strcmp(method, "POST")) {
        for (;;) {
            size_t space = sizeof(body) - body_len;
            if (!space)
                return 1;
            size_t got = fread(body + body_len, 1, space, stdin);
            body_len += got;
            if (got < space)
                break;
        }
        if (ferror(stdin))
            return 1;
    }
    char err[256];
    if (nk_fetch_api(path, connect_host[0] ? connect_host : NULL, bearer, method, body, body_len,
                     stdout, err, sizeof(err)) != 0) {
        fprintf(stderr, "nekocore: %s\n", err);
        return 1;
    }
    return 0;
}

#ifdef __linux__
/* Android closes non-stdio fds in ProcessBuilder. Receive the TUN explicitly
 * from the launching app, together with the MTU and one in-memory profile. */
static nk_config *receive_tun(const char *name, nk_run_opts *opts, nk_error *err)
{
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    size_t n = strlen(name);
    if (!n || n >= sizeof(addr.sun_path)) {
        nk_err_set(err, "invalid TUN socket name");
        return NULL;
    }
    memcpy(addr.sun_path + 1, name, n);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    struct ucred peer;
    socklen_t len = sizeof(peer);
    if (fd < 0 || connect(fd, (struct sockaddr *)&addr,
                          offsetof(struct sockaddr_un, sun_path) + 1 + n) != 0 ||
        getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) != 0 ||
        peer.uid != getuid() || peer.pid != getppid()) {
        nk_err_set(err, "cannot connect to launching VPN service");
        goto fail;
    }

    union {
        struct cmsghdr align;
        unsigned char bytes[CMSG_SPACE(sizeof(int))];
    } ancillary;
    unsigned char version;
    struct iovec iov = { &version, 1 };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
                          .msg_control = ancillary.bytes, .msg_controllen = sizeof(ancillary) };
    ssize_t received;
    do {
        received = recvmsg(fd, &msg, 0);
    } while (received < 0 && errno == EINTR);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (received != 1 || (version != 1 && version != 2) || (msg.msg_flags & MSG_CTRUNC) || !cmsg ||
        cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
        cmsg->cmsg_len != CMSG_LEN(sizeof(int))) {
        nk_err_set(err, "missing TUN descriptor");
        goto fail;
    }
    memcpy(&opts->tun_fd, CMSG_DATA(cmsg), sizeof(int));
    uint32_t header[2];
    if (nk_read_full(fd, header, sizeof(header)) < 0 || ntohl(header[0]) < 1280 ||
        ntohl(header[0]) > 1500 || !ntohl(header[1]) || ntohl(header[1]) > 1024 * 1024) {
        nk_err_set(err, "invalid TUN settings");
        goto fail;
    }
    if (version == 2)
        nk_set_protect_socket(fd);
    opts->tun_control = fd;
    opts->tun_mtu = (int)ntohl(header[0]);
    n = ntohl(header[1]);
    char *data = malloc(n + 1);
    if (!data || nk_read_full(fd, data, n) < 0) {
        free(data);
        nk_err_set(err, "cannot read TUN profile");
        goto fail;
    }
    data[n] = '\0';
    nk_config *cfg = nk_config_load_string(data, n, err);
    free(data);
    if (cfg)
        return cfg;
fail:
    if (fd >= 0)
        close(fd);
    if (opts->tun_fd >= 0)
        close(opts->tun_fd);
    return NULL;
}

static int open_tun_device(const char *ifname, char *err, size_t errlen)
{
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) {
        snprintf(err, errlen, "open /dev/net/tun: %s", strerror(errno));
        return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    if (ifname && *ifname)
        snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    if (ioctl(fd, TUNSETIFF, &ifr) != 0) {
        snprintf(err, errlen, "TUNSETIFF %s: %s", ifname ? ifname : "", strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}
#endif

static int parse_int_arg(const char *s, long lo, long hi, int *out)
{
    if (!s || !*s)
        return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || !end || end == s || *end != '\0' || v < lo || v > hi)
        return -1;
    *out = (int)v;
    return 0;
}

static int cmd_run(int argc, char **argv)
{
    const char *config = NULL;
    const char *listen = NULL;
    const char *tag = NULL;
    const char *ca = NULL;
    const char *asset_dir = NULL;
    int profile = -1;
    int insecure = 0;
    int max_conns = 0;
    int http1 = 0;
    int tls_fragment = 0;
    int tls_record_fragment = 0;
    int no_pq = 0;
    int tcp_window_clamp = 0;
    const char *tcp_cc = NULL;
    const char *quic_cc = NULL;
    const char *ech = NULL;
    int smux = 0;
    int smux_padding = 0;
    int test_only = 0;
    int gid = 0;
#ifdef __linux__
    int traffic_fd = -1;
#endif
    int tun_fd = -1;
    int tun_mtu = 0;
    uint32_t fwmark = 0;
    const char *tun_name = NULL;
    const char *tun_socket = NULL;
    int verbose = 0;

    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "-c") && i + 1 < argc)
            config = argv[++i];
        else if (!strcmp(argv[i], "-l") && i + 1 < argc)
            listen = argv[++i];
        else if (!strcmp(argv[i], "-t") && i + 1 < argc)
            tag = argv[++i];
        else if (!strcmp(argv[i], "-p") && i + 1 < argc) {
            if (parse_int_arg(argv[++i], 0, INT32_MAX, &profile) != 0) {
                fprintf(stderr, "nekocore: invalid profile index\n");
                return 1;
            }
        }
        else if (!strcmp(argv[i], "--ca") && i + 1 < argc)
            ca = argv[++i];
        else if (!strcmp(argv[i], "--asset-dir") && i + 1 < argc)
            asset_dir = argv[++i];
        else if (!strcmp(argv[i], "--insecure"))
            insecure = 1;
        else if (!strcmp(argv[i], "--max-conns") && i + 1 < argc) {
            if (parse_int_arg(argv[++i], 1, 65535, &max_conns) != 0) {
                fprintf(stderr, "nekocore: invalid --max-conns\n");
                return 1;
            }
        }
        else if (!strcmp(argv[i], "--http1"))
            http1 = 1;
        else if (!strcmp(argv[i], "--tls-fragment"))
            tls_fragment = 1;
        else if (!strcmp(argv[i], "--tls-record-fragment"))
            tls_record_fragment = 1;
        else if (!strcmp(argv[i], "--no-pq"))
            no_pq = 1;
        else if (!strcmp(argv[i], "--smux"))
            smux = 1;
        else if (!strcmp(argv[i], "--smux-padding")) {
            smux = 1;
            smux_padding = 1;
        }
        else if (!strcmp(argv[i], "--tcp-window-clamp") && i + 1 < argc) {
            if (parse_int_arg(argv[++i], 256, 65535, &tcp_window_clamp) != 0) {
                fprintf(stderr, "nekocore: invalid --tcp-window-clamp\n");
                return 1;
            }
        }
        else if (!strcmp(argv[i], "--tcp-cc") && i + 1 < argc) {
            tcp_cc = argv[++i];
            if (!nk_tcp_cc_valid(tcp_cc)) {
                fprintf(stderr, "nekocore: invalid --tcp-cc\n");
                return 1;
            }
        }
        else if (!strcmp(argv[i], "--quic-cc") && i + 1 < argc) {
            quic_cc = argv[++i];
            if (!nk_quic_cc_valid(quic_cc)) {
                fprintf(stderr, "nekocore: invalid --quic-cc (expected bbr, cubic, reno, brutal, or force-brutal)\n");
                return 1;
            }
        }
        else if (!strcmp(argv[i], "--ech") && i + 1 < argc)
            ech = argv[++i];
        else if (!strcmp(argv[i], "-test") || !strcmp(argv[i], "--test"))
            test_only = 1;
#ifdef __linux__
        else if (!strcmp(argv[i], "--traffic-fd") && i + 1 < argc) {
            if (parse_int_arg(argv[++i], 3, INT32_MAX, &traffic_fd) != 0) {
                fprintf(stderr, "nekocore: invalid --traffic-fd\n");
                return 1;
            }
        }
#endif
        else if (!strcmp(argv[i], "--gid") && i + 1 < argc) {
            if (parse_int_arg(argv[++i], 1, INT32_MAX, &gid) != 0) {
                fprintf(stderr, "nekocore: invalid --gid\n");
                return 1;
            }
        }
        else if (!strcmp(argv[i], "--tun-fd") && i + 1 < argc) {
            if (parse_int_arg(argv[++i], 1, INT32_MAX, &tun_fd) != 0) {
                fprintf(stderr, "nekocore: invalid --tun-fd\n");
                return 1;
            }
        }
        else if (!strcmp(argv[i], "--mtu") && i + 1 < argc) {
            if (parse_int_arg(argv[++i], 1280, 1500, &tun_mtu) != 0) {
                fprintf(stderr, "nekocore: invalid --mtu (must be 1280..1500)\n");
                return 1;
            }
        }
        else if (!strcmp(argv[i], "--mark") && i + 1 < argc) {
            char *end = NULL;
            errno = 0;
            unsigned long v = strtoul(argv[++i], &end, 0);
            if (errno || !end || end == argv[i] || *end != '\0' || v > UINT32_MAX) {
                fprintf(stderr, "nekocore: invalid --mark\n");
                return 1;
            }
            fwmark = (uint32_t)v;
        }
#ifdef __linux__
        else if (!strcmp(argv[i], "--tun") && i + 1 < argc)
            tun_name = argv[++i];
        else if (!strcmp(argv[i], "--tun-socket") && i + 1 < argc)
            tun_socket = argv[++i];
#endif
        else if (!strcmp(argv[i], "-v"))
            verbose++;
        else if (!strcmp(argv[i], "-q"))
            verbose = -1;
        else {
            fprintf(stderr, "nekocore: unknown option %s\n", argv[i]);
            usage(stderr);
            return 1;
        }
    }
    if (tun_socket ? (config || tun_fd >= 0 || tun_name) : !config) {
        usage(stderr);
        return 1;
    }
#ifdef __linux__
    /* Validate inherited descriptors before the runtime opens its own pipes. */
    if (traffic_fd >= 0) {
        struct stat st;
        if (traffic_fd == tun_fd || fstat(traffic_fd, &st) || !S_ISREG(st.st_mode) ||
            st.st_size != sizeof(nk_traffic)) {
            fprintf(stderr, "nekocore: --traffic-fd requires a separate 12-byte file\n");
            return 1;
        }
    }
#endif
    if (!ca) {
        const char *env_ca = getenv("SSL_CERT_FILE");
        if (env_ca && *env_ca)
            ca = env_ca;
    }
    int owned_tun_fd = -1;
#ifdef __linux__
    if (tun_name && !test_only) {
        char terr[256];
        owned_tun_fd = open_tun_device(tun_name, terr, sizeof(terr));
        if (owned_tun_fd < 0) {
            fprintf(stderr, "nekocore: %s\n", terr);
            return 1;
        }
        tun_fd = owned_tun_fd;
    }
#endif
    if (verbose > 0)
        nk_log_set_level(NK_LOG_DEBUG);
    else if (verbose < 0)
        nk_log_set_level(NK_LOG_ERROR);

    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_run_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.profile = profile;
    opts.tag = tag;
    opts.listen = listen;
    opts.insecure = insecure;
    opts.ca_file = ca;
    opts.max_conns = max_conns;
    opts.http1 = http1;
    opts.tls_fragment = tls_fragment;
    opts.tls_record_fragment = tls_record_fragment;
    opts.no_pq = no_pq;
    opts.tcp_window_clamp = tcp_window_clamp;
    opts.tcp_cc = tcp_cc;
    opts.quic_cc = quic_cc;
    opts.ech = ech;
    opts.smux = smux;
    opts.smux_padding = smux_padding;
    opts.gid = gid;
    opts.tun_fd = tun_fd;
    opts.tun_mtu = tun_mtu;
    opts.fwmark = fwmark;
    opts.asset_dir = asset_dir;
    opts.test_only = test_only;

    nk_config *cfg;
#ifdef __linux__
    if (tun_socket)
        cfg = receive_tun(tun_socket, &opts, &err);
    else
#endif
        cfg = nk_config_load_file(config, &err);
    if (!cfg) {
        fprintf(stderr, "nekocore: %s\n", err.message);
        return 1;
    }

    nk_runtime *rt = nk_runtime_new(cfg, &opts, &err);
    if (!rt) {
        fprintf(stderr, "nekocore: %s\n", err.message);
        nk_config_free(cfg);
        return 1;
    }
    if (test_only) {
        printf("nekocore: config ok\n");
        nk_runtime_free(rt);
        nk_config_free(cfg);
        return 0;
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    /* A supervised child must stop even during a blocking network call. */
    if (!tun_socket)
        sigaction(SIGTERM, &sa, NULL);

#ifdef __linux__
    nk_traffic *traffic = MAP_FAILED;
    if (traffic_fd >= 0) {
        traffic = mmap(NULL, sizeof(*traffic), PROT_READ | PROT_WRITE, MAP_SHARED, traffic_fd, 0);
        close(traffic_fd);
        if (traffic != MAP_FAILED)
            nk_runtime_set_traffic(rt, traffic);
        else
            NK_LOGW("proxy counters unavailable");
    }
#endif
    __atomic_store_n(&g_rt, rt, __ATOMIC_RELEASE);
    int rc = nk_runtime_run(rt);
    __atomic_store_n(&g_rt, NULL, __ATOMIC_RELEASE);
    nk_runtime_free(rt);
#ifdef __linux__
    if (traffic != MAP_FAILED)
        munmap(traffic, sizeof(*traffic));
#endif
    nk_config_free(cfg);
    if (owned_tun_fd >= 0)
        close(owned_tun_fd);
    return rc == 0 ? 0 : 1;
}

typedef struct {
    nk_runtime *rt;
    int fd;
} probe_pair_arg;

static void *probe_pair_thread(void *p)
{
    probe_pair_arg *a = (probe_pair_arg *)p;
    nk_probe_tunnel(a->rt, a->fd);
    close(a->fd);
    return NULL;
}

static int probe_https_self(nk_runtime *rt)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return 1;
    probe_pair_arg arg = { rt, sv[1] };
    pthread_t th;
    if (pthread_create(&th, NULL, probe_pair_thread, &arg) != 0) {
        close(sv[0]);
        close(sv[1]);
        return 1;
    }
    nk_tls_cfg tls;
    memset(&tls, 0, sizeof(tls));
    tls.sni = "www.gstatic.com";
    tls.alpn = "http/1.1";
    tls.verify = 1;
    char err[256];
    int ok = 0;
    nk_tls *t = nk_tls_connect(sv[0], &tls, err, sizeof(err));
    if (t) {
        static const char req[] = "GET /generate_204 HTTP/1.1\r\n"
                                  "Host: www.gstatic.com\r\n"
                                  "Connection: close\r\n\r\n";
        if (nk_tls_write(t, req, sizeof(req) - 1) == (ssize_t)(sizeof(req) - 1)) {
            char buf[64];
            size_t got = 0;
            while (got < sizeof(buf) - 1) {
                ssize_t n = nk_tls_read(t, buf + got, sizeof(buf) - 1 - got);
                if (n <= 0)
                    break;
                got += (size_t)n;
                if (memchr(buf, '\n', got))
                    break;
            }
            buf[got] = '\0';
            if (strncmp(buf, "HTTP/1.1 204 ", 13) == 0)
                ok = 1;
        }
        nk_tls_close(t);
    }
    shutdown(sv[0], SHUT_RDWR);
    close(sv[0]);
    nk_runtime_stop(rt);
    pthread_join(th, NULL);
    return ok ? 0 : 1;
}

static int cmd_probe(int argc, char **argv)
{
    if (argc < 1)
        return 1;
    const char *arg = argv[0];
    int self_https = !strcmp(arg, "--https");
    long port = 0;
    if (!self_https) {
        char *end;
        port = strtol(arg, &end, 10);
        if (*end || port < 1 || port > 65535)
            return 1;
    }
    nk_run_opts opts;
    memset(&opts, 0, sizeof(opts));
    opts.profile = -1;
    opts.max_conns = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--tls-fragment"))
            opts.tls_fragment = 1;
        else if (!strcmp(argv[i], "--tls-record-fragment"))
            opts.tls_record_fragment = 1;
        else if (!strcmp(argv[i], "--ech") && i + 1 < argc)
            opts.ech = argv[++i];
        else
            return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    nk_error err = { 0 };
    char *data = NULL;
    size_t n = 0;
    for (;;) {
        if (n >= 1024 * 1024) {
            free(data);
            return 1;
        }
        char *next = realloc(data, n + 4097);
        if (!next) {
            free(data);
            return 1;
        }
        data = next;
        size_t got = fread(data + n, 1, 4096, stdin);
        n += got;
        if (got < 4096)
            break;
    }
    data[n] = 0;
    nk_config *cfg = !ferror(stdin) && n ? nk_config_load_string(data, n, &err) : NULL;
    free(data);
    if (!cfg)
        return 1;
    nk_runtime *rt = nk_runtime_new(cfg, &opts, &err);
    int rc = 1;
    if (rt) {
        if (self_https) {
            rc = probe_https_self(rt);
        } else {
            char reason[128];
            int fd = nk_tcp_connect("127.0.0.1", (int)port, 2000, reason, sizeof(reason));
            if (fd >= 0) {
                nk_probe_tunnel(rt, fd);
                close(fd);
                rc = 0;
            }
        }
        nk_runtime_free(rt);
    }
    nk_config_free(cfg);
    return rc;
}

#if defined(__ANDROID__) && !defined(NK_ANDROID_MUSL)
/* ProcessBuilder starts a new executable, so a binding on the Java process
 * would not follow it. Bind only this child, before DNS or socket creation.
 * The same binary also runs on API 19-22, before the NDK added this API. */
static void bind_android_network(void)
{
    const char *value = getenv("NEKOCORE_ANDROID_NETWORK");
    if (!value || !*value)
        return;
    size_t n = strlen(value);
    if (n > 16 || strspn(value, "0123456789abcdefABCDEF") != n) {
        fprintf(stderr, "nekocore: invalid Android network handle\n");
        return;
    }
    uint64_t handle = strtoull(value, NULL, 16);
    if (!handle)
        return;
    void *lib = dlopen("libandroid.so", RTLD_NOW | RTLD_LOCAL);
    int (*bind_network)(uint64_t) = NULL;
    if (lib)
        bind_network = (int (*)(uint64_t))dlsym(lib, "android_setprocnetwork");
    if (!bind_network)
        fprintf(stderr, "nekocore: Android network binding unavailable\n");
    else if (bind_network(handle) != 0)
        fprintf(stderr, "nekocore: Android network binding failed: %s\n", strerror(errno));
    if (lib)
        dlclose(lib);
}
#endif

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage(stderr);
        return 1;
    }
    const char *cmd = argv[1];
#if defined(__ANDROID__) && !defined(NK_ANDROID_MUSL)
    if (!strcmp(cmd, "run") || !strcmp(cmd, "probe") || !strcmp(cmd, "sub") || !strcmp(cmd, "api"))
        bind_android_network();
#endif
    if (!strcmp(cmd, "run"))
        return cmd_run(argc - 2, argv + 2);
    if (!strcmp(cmd, "probe") && argc >= 3)
        return cmd_probe(argc - 2, argv + 2);
    if (!strcmp(cmd, "sub"))
        return cmd_sub(argc - 2, argv + 2);
    if (!strcmp(cmd, "api"))
        return cmd_api(argc - 2, argv + 2);
    if (!strcmp(cmd, "list")) {
        const char *config = NULL;
        for (int i = 2; i < argc; i++)
            if (!strcmp(argv[i], "-c") && i + 1 < argc)
                config = argv[++i];
        if (!config) {
            usage(stderr);
            return 1;
        }
        return cmd_list(config);
    }
    if (!strcmp(cmd, "ech-keygen"))
        return cmd_ech_keygen(argc - 2, argv + 2);
    if (!strcmp(cmd, "version") || !strcmp(cmd, "--version") || !strcmp(cmd, "-V"))
        return cmd_version();
    if (!strcmp(cmd, "help") || !strcmp(cmd, "--help") || !strcmp(cmd, "-h")) {
        usage(stdout);
        return 0;
    }
    fprintf(stderr, "nekocore: unknown command %s\n", cmd);
    usage(stderr);
    return 1;
}
