/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "test_anytls: FAILED at %s:%d: %s\n", __FILE__,    \
                    __LINE__, #cond);                                          \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

static void test_md5_vectors(void)
{
    char hex[33];
    nk_md5_hex("", 0, hex);
    CHECK(strcmp(hex, "d41d8cd98f00b204e9800998ecf8427e") == 0);
    nk_md5_hex("abc", 3, hex);
    CHECK(strcmp(hex, "900150983cd24fb0d6963f7d28e17f72") == 0);
    const char *s = "The quick brown fox jumps over the lazy dog";
    nk_md5_hex(s, strlen(s), hex);
    CHECK(strcmp(hex, "9e107d9d372bb6826bd81d3542a419d6") == 0);
}

static void test_padding_scheme(void)
{
    nk_anytls_padding p;
    nk_anytls_padding_default(&p);
    CHECK(p.stop == 8);
    CHECK(p.rules[0].count == 1 && p.rules[0].items[0].min == 30 && p.rules[0].items[0].max == 30);
    CHECK(p.rules[1].count == 1 && p.rules[1].items[0].min == 100 && p.rules[1].items[0].max == 400);
    CHECK(p.rules[2].count == 9);
    CHECK(p.rules[2].items[1].is_check == 1);
    CHECK(strlen(p.md5_hex) == 32);

    const char *custom = "stop=4\n0=16-16\n1=64-128\n2=200-300,c,100-200\n3=50-50\n";
    nk_anytls_padding p2;
    CHECK(nk_anytls_padding_parse(&p2, custom, strlen(custom)) == 0);
    CHECK(p2.stop == 4);
    CHECK(p2.rules[2].count == 3 && p2.rules[2].items[1].is_check == 1);
    CHECK(strcmp(p.md5_hex, p2.md5_hex) != 0);
}

typedef struct {
    int fd;
} sock_io_ctx;

static ssize_t sio_read(void *ctx, void *buf, size_t len)
{
    int fd = ((sock_io_ctx *)ctx)->fd;
    ssize_t n;
    do {
        n = recv(fd, buf, len, 0);
    } while (n < 0 && errno == EINTR);
    return n;
}

static int sio_write(void *ctx, const void *buf, size_t len)
{
    return nk_write_all(((sock_io_ctx *)ctx)->fd, buf, len);
}

static void sio_shutdown(void *ctx)
{
    shutdown(((sock_io_ctx *)ctx)->fd, SHUT_RDWR);
}

static void sio_close(void *ctx)
{
    close(((sock_io_ctx *)ctx)->fd);
    free(ctx);
}

typedef struct {
    int fd;
    const char *custom_scheme;
    int got_padding_update;
    char updated_md5[33];
} loopback_ctx;

static void on_pad_cb(void *user, const char *scheme, size_t len)
{
    loopback_ctx *lc = (loopback_ctx *)user;
    lc->got_padding_update = 1;
    nk_md5_hex(scheme, len, lc->updated_md5);
}

static void *srv_thread(void *arg)
{
    loopback_ctx *lc = (loopback_ctx *)arg;
    /* Read client auth header (32B hash + 2B pad0 len + pad0) */
    uint8_t ah[34];
    CHECK(nk_read_full(lc->fd, ah, 34) == 0);
    uint8_t expect[32];
    CHECK(nk_sha256("neko-secret", 11, expect) == 0);
    CHECK(memcmp(ah, expect, 32) == 0);
    size_t pad0 = ((size_t)ah[32] << 8) | ah[33];
    CHECK(pad0 == 30);
    uint8_t skip[64];
    CHECK(nk_read_full(lc->fd, skip, pad0) == 0);

    sock_io_ctx *sio = (sock_io_ctx *)calloc(1, sizeof(*sio));
    sio->fd = lc->fd;
    nk_anytls_io io = { sio, sio_read, sio_write, sio_shutdown, sio_close };

    nk_anytls_padding sp;
    CHECK(nk_anytls_padding_parse(&sp, lc->custom_scheme, strlen(lc->custom_scheme)) == 0);
    nk_anytls_sess_cfg scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.is_server = 1;
    scfg.padding = &sp;

    nk_anytls_session *srv = nk_anytls_session_new(io, &scfg);
    CHECK(srv != NULL);

    /* Accept 2 streams: stream 1 echoes TCP; stream 2 rejects with SYNACK error */
    for (int k = 0; k < 2; k++) {
        nk_anytls_stream *st = nk_anytls_session_accept(srv, 5000);
        CHECK(st != NULL);
        char host[256] = { 0 };
        int port = 0;
        CHECK(nk_anytls_read_socksaddr(st, host, &port) == 0);
        if (!strcmp(host, "fail.example.com")) {
            CHECK(nk_anytls_stream_send_synack(st, "simulated dial refused") == 0);
        } else {
            CHECK(strcmp(host, "echo.example.com") == 0 && port == 8443);
            CHECK(nk_anytls_stream_send_synack(st, NULL) == 0);
            uint8_t buf[256];
            ssize_t n = nk_anytls_stream_read(st, buf, sizeof(buf));
            CHECK(n > 0);
            char err[128];
            CHECK(nk_anytls_stream_write(st, buf, (size_t)n, err, sizeof(err)) == 0);
        }
        nk_anytls_stream_close(st);
    }

    nk_anytls_session_wait_close(srv);
    return NULL;
}

static void test_loopback_session_and_padding_update(void)
{
    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    loopback_ctx lc;
    memset(&lc, 0, sizeof(lc));
    lc.fd = sv[1];
    lc.custom_scheme = "stop=3\n0=16-16\n1=120-200\n2=250-300,c,100-150";

    pthread_t tid;
    CHECK(pthread_create(&tid, NULL, srv_thread, &lc) == 0);

    sock_io_ctx *cio = (sock_io_ctx *)calloc(1, sizeof(*cio));
    cio->fd = sv[0];
    nk_anytls_io io = { cio, sio_read, sio_write, sio_shutdown, sio_close };

    nk_anytls_sess_cfg ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.is_server = 0;
    CHECK(nk_sha256("neko-secret", 11, ccfg.pw_hash) == 0);
    ccfg.on_padding_update = on_pad_cb;
    ccfg.cb_user = &lc;

    nk_anytls_session *cl = nk_anytls_session_new(io, &ccfg);
    CHECK(cl != NULL);

    /* Stream 1: echo */
    char err[256] = { 0 };
    nk_anytls_stream *s1 = nk_anytls_session_open(cl, err, sizeof(err));
    CHECK(s1 != NULL);
    uint8_t dest[64];
    size_t dlen = nk_anytls_encode_socksaddr(dest, sizeof(dest), "echo.example.com", 8443);
    CHECK(dlen > 0);
    CHECK(nk_anytls_stream_write(s1, dest, dlen, err, sizeof(err)) == 0);
    CHECK(nk_anytls_stream_wait_synack(s1, err, sizeof(err)) == 0);
    const char *msg = "hello over anytls v2!";
    CHECK(nk_anytls_stream_write(s1, msg, strlen(msg), err, sizeof(err)) == 0);
    char reply[64] = { 0 };
    ssize_t rn = nk_anytls_stream_read(s1, reply, sizeof(reply) - 1);
    CHECK(rn == (ssize_t)strlen(msg) && memcmp(reply, msg, (size_t)rn) == 0);
    nk_anytls_stream_close(s1);

    /* Verify server pushed cmdUpdatePaddingScheme + cmdServerSettings v=2 */
    CHECK(nk_anytls_session_peer_version(cl) == 2);
    CHECK(lc.got_padding_update == 1);
    char expect_md5[33];
    nk_md5_hex(lc.custom_scheme, strlen(lc.custom_scheme), expect_md5);
    CHECK(strcmp(lc.updated_md5, expect_md5) == 0);

    /* Stream 2: SYNACK error propagation */
    nk_anytls_stream *s2 = nk_anytls_session_open(cl, err, sizeof(err));
    CHECK(s2 != NULL);
    dlen = nk_anytls_encode_socksaddr(dest, sizeof(dest), "fail.example.com", 443);
    CHECK(nk_anytls_stream_write(s2, dest, dlen, err, sizeof(err)) == 0);
    err[0] = '\0';
    CHECK(nk_anytls_stream_wait_synack(s2, err, sizeof(err)) != 0);
    CHECK(strstr(err, "simulated dial refused") != NULL);
    nk_anytls_stream_close(s2);

    nk_anytls_session_wait_close(cl);
    pthread_join(tid, NULL);
}

static void test_config_and_uri_anytls(void)
{
    nk_error err;
    memset(&err, 0, sizeof(err));

    /* anytls:// URI with ECH */
    const char *uri = "anytls://s3cr3t%21pw@example.com:8443?sni=edge.example.com&alpn=h2&ech=auto#MyAnyTLS\n";
    nk_config *c = nk_config_load_string(uri, strlen(uri), &err);
    CHECK(c != NULL && c->nprofiles == 1 && c->profiles[0].nout == 1);
    nk_outbound *ob = &c->profiles[0].outbounds[0];
    CHECK(ob->network == NK_NET_ANYTLS && ob->security == NK_SEC_TLS);
    CHECK(strcmp(ob->addr, "example.com") == 0 && ob->port == 8443);
    CHECK(strcmp(ob->auth, "s3cr3t!pw") == 0);
    CHECK(strcmp(ob->sni, "edge.example.com") == 0);
    CHECK(strcmp(ob->ech_config, "auto") == 0);
    nk_config_free(c);

    /* sing-box JSON outbound */
    const char *sb =
        "{\"outbounds\":[{\"type\":\"anytls\",\"tag\":\"at\",\"server\":\"10.0.0.1\","
        "\"server_port\":443,\"password\":\"p@ss\",\"idle_session_timeout\":\"45s\","
        "\"min_idle_session\":2,\"tls\":{\"enabled\":true,\"server_name\":\"a.test\","
        "\"ech\":{\"enabled\":true,\"query_server_name\":\"a.test\"}}}]}";
    c = nk_config_load_string(sb, strlen(sb), &err);
    CHECK(c != NULL && c->nprofiles == 1 && c->profiles[0].nout == 1);
    ob = &c->profiles[0].outbounds[0];
    CHECK(ob->network == NK_NET_ANYTLS && ob->port == 443);
    CHECK(strcmp(ob->auth, "p@ss") == 0 && ob->anytls_idle_timeout_s == 45 && ob->anytls_min_idle == 2);
    CHECK(strcmp(ob->sni, "a.test") == 0 && strcmp(ob->ech_config, "a.test") == 0);
    nk_config_free(c);

    const char *defaults[] = {
        "{\"outbounds\":[{\"type\":\"anytls\",\"server\":\"localhost\",\"password\":\"pw\"}]}",
        "{\"outbounds\":[{\"protocol\":\"anytls\",\"settings\":{\"servers\":["
        "{\"address\":\"localhost\",\"password\":\"pw\"}]}}]}"
    };
    for (size_t i = 0; i < 2; ++i) {
        c = nk_config_load_string(defaults[i], strlen(defaults[i]), &err);
        CHECK(c && c->nprofiles && c->profiles[0].nout && c->profiles[0].outbounds[0].port == 443);
        nk_config_free(c);
    }
    const char *invalid = "{\"outbounds\":[{\"type\":\"anytls\",\"server\":\"localhost\","
                          "\"server_port\":0,\"password\":\"pw\"}]}";
    c = nk_config_load_string(invalid, strlen(invalid), &err);
    CHECK(!c || !c->nprofiles || !c->profiles[0].nout);
    nk_config_free(c);
}

int main(void)
{
    test_md5_vectors();
    test_padding_scheme();
    test_loopback_session_and_padding_update();
    test_config_and_uri_anytls();
    printf("test_anytls: OK\n");
    return 0;
}
