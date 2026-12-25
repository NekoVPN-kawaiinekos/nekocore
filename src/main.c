#include "nk_internal.h"

#include <signal.h>
#include <string.h>
#include <unistd.h>
#ifdef __linux__
#include <arpa/inet.h>
#include <sys/un.h>
#endif

static nk_runtime *g_rt;

static void on_signal(int sig)
{
    (void)sig;
    if (g_rt)
        nk_runtime_stop(g_rt);
}

static void usage(FILE *out)
{
    fprintf(out,
            "nekocore %s - compact Xray-compatible client core\n"
            "\n"
            "usage:\n"
            "  nekocore run  -c <config> [-p <profile>] [-t <tag>] [-l host:port]\n"
            "                [--insecure] [--ca <pem>] [--max-conns N] [--http1] [--gid N]\n"
            "                [--tun-fd N] [-v|-q]\n"
            "  nekocore run  --tun-socket <abstract-name>  (Android service)\n"
            "  nekocore probe <loopback-port>  (Android latency check, profile on stdin)\n"
            "  nekocore list -c <config>\n"
            "  nekocore sub  <url> [-o <file>] [-A <user-agent>] [--insecure] [--ca <pem>]\n"
            "  nekocore sub  --android -A <user-agent> --ca <pem> (request on stdin)\n"
            "  nekocore version\n"
            "\n"
            "The config may be an Xray JSON subscription/profile dump or a\n"
            "base64 subscription with supported share links.\n",
            NK_VERSION);
}

static int cmd_version(void)
{
    printf("nekocore %s\n", NK_VERSION);
    printf("tls backend: %s\n", nk_tls_backend());
    printf("built: %s %s\n", __DATE__, __TIME__);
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
    int insecure = 0, mobile = 0;
    char input[1536];
    nk_sub_device device;
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "-o") && i + 1 < argc)
            outfile = argv[++i];
        else if (!strcmp(argv[i], "-A") && i + 1 < argc)
            ua = argv[++i];
        else if (!strcmp(argv[i], "--ca") && i + 1 < argc)
            ca = argv[++i];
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
    ssize_t received = recvmsg(fd, &msg, 0);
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
#endif

static int cmd_run(int argc, char **argv)
{
    const char *config = NULL;
    const char *listen = NULL;
    const char *tag = NULL;
    const char *ca = NULL;
    int profile = -1;
    int insecure = 0;
    int max_conns = 0;
    int http1 = 0;
    int gid = 0;
    int tun_fd = -1;
    const char *tun_socket = NULL;
    int verbose = 0;

    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "-c") && i + 1 < argc)
            config = argv[++i];
        else if (!strcmp(argv[i], "-l") && i + 1 < argc)
            listen = argv[++i];
        else if (!strcmp(argv[i], "-t") && i + 1 < argc)
            tag = argv[++i];
        else if (!strcmp(argv[i], "-p") && i + 1 < argc)
            profile = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--ca") && i + 1 < argc)
            ca = argv[++i];
        else if (!strcmp(argv[i], "--insecure"))
            insecure = 1;
        else if (!strcmp(argv[i], "--max-conns") && i + 1 < argc)
            max_conns = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--http1"))
            http1 = 1;
        else if (!strcmp(argv[i], "--gid") && i + 1 < argc)
            gid = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--tun-fd") && i + 1 < argc) {
            char *end;
            long value = strtol(argv[++i], &end, 10);
            if (*end || value <= 0 || value > INT32_MAX)
                return 1;
            tun_fd = (int)value;
        }
#ifdef __linux__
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
    if (tun_socket ? (config || tun_fd >= 0) : !config) {
        usage(stderr);
        return 1;
    }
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
    opts.gid = gid;
    opts.tun_fd = tun_fd;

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

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    /* A supervised child must stop even during a blocking network call. */
    if (!tun_socket)
        sigaction(SIGTERM, &sa, NULL);

    g_rt = rt;
    int rc = nk_runtime_run(rt);
    g_rt = NULL;
    nk_runtime_free(rt);
    nk_config_free(cfg);
    return rc == 0 ? 0 : 1;
}

static int cmd_probe(const char *arg)
{
    char *end;
    long port = strtol(arg, &end, 10);
    if (*end || port < 1 || port > 65535)
        return 1;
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
    nk_runtime *rt = nk_runtime_new(cfg, NULL, &err);
    char reason[128];
    int fd = rt ? nk_tcp_connect("127.0.0.1", (int)port, 2000, reason, sizeof(reason)) : -1;
    if (fd >= 0) {
        nk_probe_tunnel(rt, fd);
        close(fd);
    }
    if (rt)
        nk_runtime_free(rt);
    nk_config_free(cfg);
    return fd < 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage(stderr);
        return 1;
    }
    const char *cmd = argv[1];
    if (!strcmp(cmd, "run"))
        return cmd_run(argc - 2, argv + 2);
    if (!strcmp(cmd, "probe") && argc == 3)
        return cmd_probe(argv[2]);
    if (!strcmp(cmd, "sub"))
        return cmd_sub(argc - 2, argv + 2);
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
