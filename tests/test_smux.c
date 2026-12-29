/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                        \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

typedef struct {
    int fd;
} fd_ctx;

static ssize_t fd_read(void *ctx, void *buf, size_t len)
{
    int fd = ((fd_ctx *)ctx)->fd;
    ssize_t n;
    do {
        n = recv(fd, buf, len, 0);
    } while (n < 0 && errno == EINTR);
    return n;
}

static int fd_write_all(void *ctx, const void *buf, size_t len)
{
    return nk_write_all(((fd_ctx *)ctx)->fd, buf, len);
}

static void fd_shutdown(void *ctx)
{
    int fd = ((fd_ctx *)ctx)->fd;
    if (fd >= 0)
        shutdown(fd, SHUT_RDWR);
}

static void fd_close(void *ctx)
{
    fd_ctx *c = (fd_ctx *)ctx;
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    free(c);
}

static int fd_poll_read(void *ctx, int timeout_ms)
{
    struct pollfd pf;
    pf.fd = ((fd_ctx *)ctx)->fd;
    pf.events = POLLIN;
    pf.revents = 0;
    int r = poll(&pf, 1, timeout_ms);
    if (r < 0)
        return errno == EINTR ? 0 : -1;
    return r;
}

static nk_smux_io make_fd_io(int fd)
{
    fd_ctx *c = (fd_ctx *)calloc(1, sizeof(*c));
    CHECK(c != NULL);
    c->fd = fd;
    nk_smux_io io;
    io.ctx = c;
    io.read = fd_read;
    io.write_all = fd_write_all;
    io.shutdown = fd_shutdown;
    io.close = fd_close;
    io.poll_read = fd_poll_read;
    return io;
}

static void test_singmux_session_req(void)
{
    for (int pad = 0; pad <= 1; pad++) {
        int sv[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        nk_smux_io wio = make_fd_io(sv[0]);
        nk_smux_io rio = make_fd_io(sv[1]);
        CHECK(nk_singmux_write_session_req(&wio, pad) == 0);
        int proto = -1, got_pad = -1;
        CHECK(nk_singmux_read_session_req(&rio, &proto, &got_pad) == 0);
        CHECK(proto == NK_SINGMUX_PROTO_SMUX);
        CHECK(got_pad == pad);
        wio.close(wio.ctx);
        rio.close(rio.ctx);
    }
}

typedef struct {
    nk_smux_io io;
    int count;
    int ok;
} pad_reader_arg;

static void *pad_reader_thread(void *arg)
{
    pad_reader_arg *a = (pad_reader_arg *)arg;
    for (int i = 0; i < a->count; i++) {
        uint8_t expect[1200];
        size_t len = (size_t)(37 + (i * 43) % 1100);
        for (size_t j = 0; j < len; j++)
            expect[j] = (uint8_t)((i * 19 + j) & 0xffu);
        uint8_t got[1200];
        size_t off = 0;
        while (off < len) {
            ssize_t n = a->io.read(a->io.ctx, got + off, len - off);
            if (n <= 0)
                return NULL;
            off += (size_t)n;
        }
        if (memcmp(got, expect, len) != 0)
            return NULL;
    }
    a->ok = 1;
    return NULL;
}

static void test_singmux_padding_layer(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    nk_singmux_pad *wp = (nk_singmux_pad *)calloc(1, sizeof(*wp));
    nk_singmux_pad *rp = (nk_singmux_pad *)calloc(1, sizeof(*rp));
    nk_singmux_pad_init(wp, make_fd_io(sv[0]), 1);
    nk_singmux_pad_init(rp, make_fd_io(sv[1]), 1);
    nk_smux_io wio = nk_singmux_pad_io(wp);
    nk_smux_io rio = nk_singmux_pad_io(rp);

    /* Cross well past the 16 padded operations into raw passthrough. */
    pad_reader_arg rarg = { rio, 32, 0 };
    pthread_t th;
    CHECK(pthread_create(&th, NULL, pad_reader_thread, &rarg) == 0);
    for (int i = 0; i < 32; i++) {
        uint8_t buf[1200];
        size_t len = (size_t)(37 + (i * 43) % 1100);
        for (size_t j = 0; j < len; j++)
            buf[j] = (uint8_t)((i * 19 + j) & 0xffu);
        CHECK(wio.write_all(wio.ctx, buf, len) == 0);
    }
    pthread_join(th, NULL);
    CHECK(rarg.ok == 1);
    CHECK(wp->wr_ops == 16);
    CHECK(rp->rd_ops == 16);
    wio.close(wio.ctx);
    rio.close(rio.ctx);
}

static void *echo_stream_worker(void *arg)
{
    nk_smux_stream *st = (nk_smux_stream *)arg;
    uint8_t buf[8192];
    char err[64];
    for (;;) {
        ssize_t n = nk_smux_stream_read(st, buf, sizeof(buf));
        if (n <= 0)
            break;
        if (nk_smux_stream_write(st, buf, (size_t)n, err, sizeof(err)) != 0)
            break;
    }
    nk_smux_stream_close(st);
    return NULL;
}

typedef struct {
    nk_smux_session *sess;
    int expected;
    int accepted;
} accept_arg;

static void *server_accept_loop(void *arg)
{
    accept_arg *a = (accept_arg *)arg;
    pthread_t workers[32];
    int n = 0;
    while (n < a->expected) {
        nk_smux_stream *st = nk_smux_session_accept(a->sess, 5000);
        if (!st)
            break;
        CHECK(pthread_create(&workers[n], NULL, echo_stream_worker, st) == 0);
        n++;
    }
    for (int i = 0; i < n; i++)
        pthread_join(workers[i], NULL);
    a->accepted = n;
    return NULL;
}

typedef struct {
    nk_smux_session *sess;
    int idx;
    size_t total;
    int ok;
} bulk_client_arg;

static void *bulk_client_worker(void *arg)
{
    bulk_client_arg *a = (bulk_client_arg *)arg;
    char err[128];
    nk_smux_stream *st = nk_smux_session_open(a->sess, err, sizeof(err));
    if (!st)
        return NULL;
    uint8_t *tx = (uint8_t *)malloc(a->total);
    uint8_t *rx = (uint8_t *)malloc(a->total);
    CHECK(tx && rx);
    for (size_t i = 0; i < a->total; i++)
        tx[i] = (uint8_t)((a->idx * 31 + i) & 0xffu);

    /* Interleave writes and reads to exercise full-duplex flow control & shaper. */
    size_t sent = 0, got = 0;
    while (sent < a->total || got < a->total) {
        if (sent < a->total) {
            size_t chunk = a->total - sent;
            size_t step = (a->idx & 1) ? 512u : 8192u; /* mix interactive & bulk */
            if (chunk > step)
                chunk = step;
            if (nk_smux_stream_write(st, tx + sent, chunk, err, sizeof(err)) != 0)
                goto out;
            sent += chunk;
        }
        while (got < sent) {
            ssize_t n = nk_smux_stream_read(st, rx + got, sent - got);
            if (n <= 0)
                goto out;
            got += (size_t)n;
        }
    }
    if (memcmp(tx, rx, a->total) == 0)
        a->ok = 1;
out:
    free(tx);
    free(rx);
    nk_smux_stream_close(st);
    return NULL;
}

static void test_smux_multiplex_and_flow_control(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    nk_smux_cfg ccfg, scfg;
    memset(&ccfg, 0, sizeof(ccfg));
    memset(&scfg, 0, sizeof(scfg));
    ccfg.is_server = 0;
    ccfg.version = 2;
    ccfg.max_stream_buf = 32768u;
    ccfg.max_recv_buf = 131072u;
    scfg = ccfg;
    scfg.is_server = 1;

    nk_smux_session *cli = nk_smux_session_new(make_fd_io(sv[0]), &ccfg);
    nk_smux_session *srv = nk_smux_session_new(make_fd_io(sv[1]), &scfg);
    CHECK(cli && srv);

    enum { NSTREAMS = 8 };
    accept_arg aarg = { srv, NSTREAMS, 0 };
    pthread_t ath;
    CHECK(pthread_create(&ath, NULL, server_accept_loop, &aarg) == 0);

    bulk_client_arg cargs[NSTREAMS];
    pthread_t cth[NSTREAMS];
    for (int i = 0; i < NSTREAMS; i++) {
        cargs[i].sess = cli;
        cargs[i].idx = i;
        cargs[i].total = 96u * 1024u; /* 3x stream window -> exercises cmdUPD */
        cargs[i].ok = 0;
        CHECK(pthread_create(&cth[i], NULL, bulk_client_worker, &cargs[i]) == 0);
    }
    for (int i = 0; i < NSTREAMS; i++) {
        pthread_join(cth[i], NULL);
        CHECK(cargs[i].ok == 1);
    }
    pthread_join(ath, NULL);
    CHECK(aarg.accepted == NSTREAMS);

    nk_smux_session_wait_close(cli);
    nk_smux_session_wait_close(srv);
}

static void test_singmux_stream_headers(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    nk_smux_cfg ccfg, scfg;
    memset(&ccfg, 0, sizeof(ccfg));
    memset(&scfg, 0, sizeof(scfg));
    ccfg.version = 2;
    scfg.version = 2;
    scfg.is_server = 1;
    nk_smux_session *cli = nk_smux_session_new(make_fd_io(sv[0]), &ccfg);
    nk_smux_session *srv = nk_smux_session_new(make_fd_io(sv[1]), &scfg);
    CHECK(cli && srv);

    char err[128];
    const char *hosts[3] = { "1.2.3.4", "example.com", "2001:db8::1" };
    int ports[3] = { 80, 443, 53 };
    int udps[3] = { 0, 0, 1 };

    for (int i = 0; i < 3; i++) {
        nk_smux_stream *cs = nk_smux_session_open(cli, err, sizeof(err));
        CHECK(cs != NULL);
        uint8_t req[320];
        size_t rlen = nk_singmux_encode_stream_req(req, sizeof(req), udps[i], hosts[i], ports[i]);
        CHECK(rlen > 0);
        CHECK(nk_smux_stream_write(cs, req, rlen, err, sizeof(err)) == 0);

        nk_smux_stream *ss = nk_smux_session_accept(srv, 5000);
        CHECK(ss != NULL);
        int got_udp = -1, got_pa = -1, got_port = 0;
        char got_host[256] = { 0 };
        CHECK(nk_singmux_read_stream_req(ss, &got_udp, &got_pa, got_host, &got_port) == 0);
        CHECK(got_udp == udps[i]);
        CHECK(got_pa == 0);
        CHECK(got_port == ports[i]);
        CHECK(strcmp(got_host, hosts[i]) == 0);

        if (i == 2) {
            /* Verify multi-byte varint error message roundtrip. */
            char long_err[160];
            memset(long_err, 'E', 150);
            long_err[150] = '\0';
            CHECK(nk_singmux_write_stream_resp_err(ss, long_err) == 0);
            err[0] = '\0';
            CHECK(nk_singmux_read_stream_resp(cs, err, sizeof(err)) != 0);
            CHECK(strstr(err, "EEEEEE") != NULL);
        } else {
            uint8_t ok = NK_SINGMUX_STATUS_OK;
            CHECK(nk_smux_stream_write(ss, &ok, 1, err, sizeof(err)) == 0);
            CHECK(nk_singmux_read_stream_resp(cs, err, sizeof(err)) == 0);
        }
        nk_smux_stream_close(cs);
        nk_smux_stream_close(ss);
    }

    nk_smux_session_wait_close(cli);
    nk_smux_session_wait_close(srv);
}

static void test_smux_nop_keepalive(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    nk_smux_cfg ccfg, scfg;
    memset(&ccfg, 0, sizeof(ccfg));
    memset(&scfg, 0, sizeof(scfg));
    ccfg.version = 2;
    ccfg.keepalive_ms = 80;
    ccfg.timeout_ms = 350;
    scfg = ccfg;
    scfg.is_server = 1;

    nk_smux_session *cli = nk_smux_session_new(make_fd_io(sv[0]), &ccfg);
    nk_smux_session *srv = nk_smux_session_new(make_fd_io(sv[1]), &scfg);
    CHECK(cli && srv);

    /* Sleep longer than timeout_ms; NOP keepalives must keep both ends alive. */
    usleep(500 * 1000);
    CHECK(!nk_smux_session_dead(cli));
    CHECK(!nk_smux_session_dead(srv));

    char err[128];
    nk_smux_stream *cs = nk_smux_session_open(cli, err, sizeof(err));
    CHECK(cs != NULL);
    nk_smux_stream *ss = nk_smux_session_accept(srv, 2000);
    CHECK(ss != NULL);
    CHECK(nk_smux_stream_write(cs, "ping", 4, err, sizeof(err)) == 0);
    char buf[8] = { 0 };
    CHECK(nk_smux_stream_read(ss, buf, 4) == 4);
    CHECK(memcmp(buf, "ping", 4) == 0);

    nk_smux_stream_close(cs);
    nk_smux_stream_close(ss);
    nk_smux_session_wait_close(cli);
    nk_smux_session_wait_close(srv);
}

#ifdef NK_TEST_WRAP_PTHREAD_CREATE
static int fail_create;
int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                          void *(*fn)(void *), void *arg)
{
    return fail_create ? EAGAIN : __real_pthread_create(thread, attr, fn, arg);
}

static void count_close(void *ctx)
{
    (*(int *)ctx)++;
}

static void test_reader_start_failure(void)
{
    int closed = 0;
    nk_smux_io io = { .ctx = &closed, .close = count_close };
    fail_create = 1;
    nk_smux_session *s = nk_smux_session_new(io, NULL);
    fail_create = 0;
    CHECK(s == NULL);
    CHECK(closed == 0);
    io.close(io.ctx);
    CHECK(closed == 1);
}
#endif

static pthread_key_t reader_key;

static void on_reader_exit(void *arg)
{
    /* A detached reader can report EOF before thread-local cleanup runs. */
    usleep(20000);
    __atomic_store_n((int *)arg, 1, __ATOMIC_RELEASE);
}

static ssize_t reader_eof(void *ctx, void *buf, size_t len)
{
    CHECK(pthread_setspecific(reader_key, ctx) == 0);
    return 0;
}

static void test_wait_close_joins_reader(void)
{
    int exited = 0;
    CHECK(pthread_key_create(&reader_key, on_reader_exit) == 0);
    nk_smux_io io = { .ctx = &exited, .read = reader_eof };
    nk_smux_session *s = nk_smux_session_new(io, NULL);
    CHECK(s != NULL);
    nk_smux_session_wait_close(s);
    CHECK(__atomic_load_n(&exited, __ATOMIC_ACQUIRE) == 1);
    CHECK(pthread_key_delete(reader_key) == 0);
}

static void test_pool_limit(void)
{
    /* SYN and the request are written before a reply is needed. Leave both
     * loopback connections in the listen backlog while filling the pool. */
    char err[128];
    int fd = nk_tcp_listen("127.0.0.1", 0, err, sizeof(err));
    CHECK(fd >= 0);
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
    nk_outbound ob = { .network = NK_NET_TCP, .security = NK_SEC_NONE,
                       .uuid = "11111111-2222-3333-4444-555555555555",
                       .addr = "127.0.0.1", .port = ntohs(addr.sin_port),
                       .smux_max_conns = 2, .smux_max_streams = 2 };
    nk_smux_pool *p = nk_smux_pool_new(&ob, NULL, 6, 0);
    CHECK(p != NULL);
    nk_smux_stream *active[4];
    for (int i = 0; i < 4; i++) {
        active[i] = nk_smux_pool_open(p, "example.org", 80, 0, err, sizeof(err));
        CHECK(active[i] != NULL);
    }
    CHECK(nk_smux_pool_open(p, "example.org", 80, 0, err, sizeof(err)) == NULL);
    /* The next round-robin slot is full. Reuse space in the other one. */
    nk_smux_stream_close(active[0]);
    active[0] = nk_smux_pool_open(p, "example.org", 80, 0, err, sizeof(err));
    CHECK(active[0] != NULL);
    for (int i = 0; i < 4; i++) {
        CHECK(nk_smux_stream_write(active[i], "ping", 4, err, sizeof(err)) == 0);
        nk_smux_stream_close(active[i]);
    }
    nk_smux_pool_free(p);
    close(fd);
}

static void test_smux_config_parse(void)
{
    const char *json =
        "{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"mx\","
        "\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
        "\"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]},"
        "\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\"},"
        "\"multiplex\":{\"enabled\":true,\"protocol\":\"smux\",\"padding\":true,"
        "\"max_connections\":3,\"max_streams\":24}}]}";
    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_config *cfg = nk_config_load_string(json, strlen(json), &err);
    CHECK(cfg != NULL);
    CHECK(cfg->nprofiles == 1);
    const nk_outbound *ob = &cfg->profiles[0].outbounds[0];
    CHECK(ob->smux_enabled == 1);
    CHECK(ob->smux_padding == 1);
    CHECK(ob->smux_max_conns == 3);
    CHECK(ob->smux_max_streams == 24);
    nk_config_free(cfg);

    const char *legacy =
        "{\"outbounds\":[{\"protocol\":\"vless\","
        "\"settings\":{\"vnext\":[{\"address\":\"127.0.0.1\",\"port\":443,"
        "\"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]},"
        "\"streamSettings\":{\"network\":\"tcp\",\"security\":\"tls\"},"
        "\"mux\":{\"enabled\":true,\"concurrency\":-1,\"xudpConcurrency\":8}}]}";
    cfg = nk_config_load_string(legacy, strlen(legacy), &err);
    CHECK(cfg && cfg->profiles[0].nout == 1);
    CHECK(!cfg->profiles[0].outbounds[0].smux_enabled);
    nk_config_free(cfg);

    const char *uri =
        "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443"
        "?type=tcp&security=tls&sni=example.com&mux=smux&muxpad=1#smux-link";
    cfg = nk_config_load_string(uri, strlen(uri), &err);
    CHECK(cfg != NULL);
    ob = &cfg->profiles[0].outbounds[0];
    CHECK(ob->smux_enabled == 1);
    CHECK(ob->smux_padding == 1);
    nk_config_free(cfg);
}

int main(void)
{
    nk_log_set_level(NK_LOG_WARN);
#ifdef NK_TEST_WRAP_PTHREAD_CREATE
    test_reader_start_failure();
#endif
    test_pool_limit();
    test_wait_close_joins_reader();
    test_singmux_session_req();
    test_singmux_padding_layer();
    test_smux_multiplex_and_flow_control();
    test_singmux_stream_headers();
    test_smux_nop_keepalive();
    test_smux_config_parse();
    printf("test_smux ok\n");
    return 0;
}
