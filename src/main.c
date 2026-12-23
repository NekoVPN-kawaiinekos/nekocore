#include "nk_internal.h"

#include <signal.h>
#include <string.h>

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
            "  nekocore list -c <config>\n"
            "  nekocore sub  <url> [-o <file>] [-A <user-agent>] [--insecure] [--ca <pem>]\n"
            "  nekocore version\n"
            "\n"
            "The config may be an Xray JSON subscription/profile dump or a\n"
            "base64 subscription with vless:// share links.\n",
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

static int cmd_sub(int argc, char **argv)
{
    const char *url = NULL;
    const char *outfile = NULL;
    const char *ua = NULL;
    const char *ca = NULL;
    int insecure = 0;
    for (int i = 0; i < argc; i++) {
        if (!strcmp(argv[i], "-o") && i + 1 < argc)
            outfile = argv[++i];
        else if (!strcmp(argv[i], "-A") && i + 1 < argc)
            ua = argv[++i];
        else if (!strcmp(argv[i], "--ca") && i + 1 < argc)
            ca = argv[++i];
        else if (!strcmp(argv[i], "--insecure"))
            insecure = 1;
        else if (argv[i][0] == '-') {
            fprintf(stderr, "nekocore: unknown option %s\n", argv[i]);
            return 1;
        } else if (!url) {
            url = argv[i];
        }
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
    int rc = nk_fetch_url(url, ua, insecure, ca, out, err, sizeof(err));
    if (out != stdout)
        fclose(out);
    if (rc != 0) {
        fprintf(stderr, "nekocore: %s\n", err);
        return 1;
    }
    return 0;
}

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
        else if (!strcmp(argv[i], "--tun-fd") && i + 1 < argc)
            tun_fd = atoi(argv[++i]);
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
    if (!config) {
        usage(stderr);
        return 1;
    }
    if (verbose > 0)
        nk_log_set_level(NK_LOG_DEBUG);
    else if (verbose < 0)
        nk_log_set_level(NK_LOG_ERROR);

    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_config *cfg = nk_config_load_file(config, &err);
    if (!cfg) {
        fprintf(stderr, "nekocore: %s\n", err.message);
        return 1;
    }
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
    sigaction(SIGTERM, &sa, NULL);

    g_rt = rt;
    int rc = nk_runtime_run(rt);
    g_rt = NULL;
    nk_runtime_free(rt);
    nk_config_free(cfg);
    return rc == 0 ? 0 : 1;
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
