/* SPDX-License-Identifier: MPL-2.0 */
#define _POSIX_C_SOURCE 200809L
#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define REQUIRE(cond)                                                                             \
    do {                                                                                          \
        if (!(cond)) {                                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                       \
            exit(1);                                                                              \
        }                                                                                         \
    } while (0)

/* ------------------------------------------------------------------ */
/* 1. Arena alignment and overflow                                    */
/* ------------------------------------------------------------------ */

static void test_arena_security(void)
{
    nk_arena *a = nk_arena_new(64);
    REQUIRE(a != NULL);

    static const size_t sizes[] = {1, 3, 7, 13, 17, 63, 64, 100, 4096, 8192, 16384};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        void *p = nk_arena_alloc(a, sizes[i]);
        REQUIRE(p != NULL);
        REQUIRE(((uintptr_t)p % sizeof(void *)) == 0);
        memset(p, (int)(0xA0u + i), sizes[i]);
    }

    /* Overflow requests must return NULL rather than wrapping. */
    REQUIRE(nk_arena_alloc(a, SIZE_MAX) == NULL);
    REQUIRE(nk_arena_alloc(a, SIZE_MAX - 16) == NULL);
    REQUIRE(nk_arena_calloc(a, SIZE_MAX) == NULL);
    REQUIRE(nk_arena_strndup(a, "abc", SIZE_MAX) == NULL);

    nk_arena_free(a);
}

/* ------------------------------------------------------------------ */
/* 2. Finalmask odd-length chains & exact overhead                    */
/* ------------------------------------------------------------------ */

static void check_mask_chain(const nk_udp_mask_spec *specs, size_t count, size_t expected_overhead)
{
    nk_udpmask *m = nk_udpmask_new(specs, count);
    REQUIRE(m != NULL);
    REQUIRE(nk_udpmask_overhead(m) == expected_overhead);

    static const size_t lens[] = {1, 17, 512};
    uint8_t plain[512];
    uint8_t enc[1024];
    uint8_t dec[1024];
    for (size_t i = 0; i < sizeof(plain); i++)
        plain[i] = (uint8_t)((i * 37u) ^ 0x5Au);

    for (size_t k = 0; k < sizeof(lens) / sizeof(lens[0]); k++) {
        size_t len = lens[k];
        ssize_t elen = nk_udpmask_encode(m, plain, len, enc, sizeof(enc));
        REQUIRE(elen == (ssize_t)(len + expected_overhead));

        ssize_t dlen = nk_udpmask_decode(m, enc, (size_t)elen, dec, sizeof(dec));
        REQUIRE(dlen == (ssize_t)len);
        REQUIRE(memcmp(dec, plain, len) == 0);

        /* Header-only / truncated below overhead must always fail decode. */
        REQUIRE(nk_udpmask_decode(m, enc, expected_overhead, dec, sizeof(dec)) < 0);
        if (count >= 3)
            REQUIRE(nk_udpmask_decode(m, enc, (size_t)elen - 1, dec, sizeof(dec)) < 0);
    }

    nk_udpmask_free(m);
}

static void test_finalmask_security(void)
{
    nk_udp_mask_spec s1[1];
    memset(s1, 0, sizeof(s1));
    s1[0].type = NK_UDP_MASK_SALAMANDER;
    s1[0].password = "hunter2";
    check_mask_chain(s1, 1, 8);

    nk_udp_mask_spec s3[3];
    memset(s3, 0, sizeof(s3));
    s3[0].type = NK_UDP_MASK_SALAMANDER;
    s3[0].password = "secret-psk";
    s3[1].type = NK_UDP_MASK_MKCP_ORIG;
    s3[2].type = NK_UDP_MASK_HEADER_DTLS;
    check_mask_chain(s3, 3, 8 + 6 + 13);

    nk_udp_mask_spec s5[5];
    memset(s5, 0, sizeof(s5));
    s5[0].type = NK_UDP_MASK_SALAMANDER;
    s5[0].password = "chain-five";
    s5[1].type = NK_UDP_MASK_MKCP_ORIG;
    s5[2].type = NK_UDP_MASK_HEADER_SRTP;
    s5[3].type = NK_UDP_MASK_HEADER_UTP;
    s5[4].type = NK_UDP_MASK_HEADER_WECHAT;
    check_mask_chain(s5, 5, 8 + 6 + 4 + 4 + 13);
}

/* ------------------------------------------------------------------ */
/* 3. HTTP/1.1 chunked framing, Content-Length, and drain cap         */
/* ------------------------------------------------------------------ */

static void init_hconn_fd(nk_hconn *c, int fd)
{
    memset(c, 0, sizeof(*c));
    c->fd = fd;
    c->body_left = -1;
}

typedef struct {
    int fd;
    const uint8_t *data;
    size_t len;
    size_t step;
} feed_arg;

static void *feed_thread(void *p)
{
    feed_arg *a = (feed_arg *)p;
    size_t off = 0;
    while (off < a->len) {
        size_t n = a->len - off;
        if (n > a->step)
            n = a->step;
        if (nk_write_all(a->fd, a->data + off, n) != 0)
            break;
        off += n;
    }
    shutdown(a->fd, SHUT_WR);
    return NULL;
}

static void test_http1_security(void)
{
    char err[128];

    /* A CDN may send one or more interim responses. Only final headers
     * belong in the subscription pipe, and 101 still switches protocols. */
    {
        int sv[2];
        REQUIRE(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
        nk_hconn c;
        init_hconn_fd(&c, sv[0]);
        const char wire[] = "HTTP/1.1 103 Early Hints\r\nLink: <a>\r\n\r\n"
                            "HTTP/1.1 100 Continue\r\n\r\n"
                            "HTTP/1.1 204 No Content\r\n\r\n"
                            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
        REQUIRE(!nk_write_all(sv[1], wire, sizeof(wire) - 1));
        FILE *headers = tmpfile();
        REQUIRE(headers && nk_http1_response(&c, headers, err, sizeof(err)) == 204);
        REQUIRE(ftell(headers) == 4);
        fclose(headers);
        REQUIRE(nk_http1_response(&c, NULL, err, sizeof(err)) == 101 && c.hdr_upgrade_ws);
        for (int i = 0; i < 9; i++) {
            const char info[] = "HTTP/1.1 103 Early Hints\r\n\r\n";
            REQUIRE(!nk_write_all(sv[1], info, sizeof(info) - 1));
        }
        REQUIRE(nk_http1_response(&c, NULL, err, sizeof(err)) < 0);
        nk_hconn_close(&c);
        close(sv[1]);
    }

    /* A: Chunked response with CRLF split across tiny 1-byte writes and 2-byte reads */
    {
        int sv[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        const char *raw =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "5\r\nhello\r\n"
            "6\r\n world\r\n"
            "0\r\n"
            "X-Trailer: ok\r\n"
            "\r\n";
        feed_arg fa = {sv[1], (const uint8_t *)raw, strlen(raw), 1};
        pthread_t th;
        REQUIRE(pthread_create(&th, NULL, feed_thread, &fa) == 0);

        nk_hconn c;
        init_hconn_fd(&c, sv[0]);
        REQUIRE(nk_http1_response(&c, NULL, err, sizeof(err)) == 200);
        REQUIRE(c.status == 200);
        REQUIRE(c.chunked == 1);

        char got[64];
        size_t total = 0;
        for (;;) {
            ssize_t n = nk_hconn_read_body(&c, got + total, 2);
            REQUIRE(n >= 0);
            if (n == 0)
                break;
            total += (size_t)n;
            REQUIRE(total < sizeof(got));
        }
        got[total] = '\0';
        REQUIRE(strcmp(got, "hello world") == 0);
        REQUIRE(nk_hconn_drain(&c) == 0);

        nk_hconn_close(&c);
        pthread_join(th, NULL);
        close(sv[1]);
    }

    /* B: Malformed Content-Length with trailing garbage must be rejected */
    {
        int sv[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        const char *bad =
            "HTTP/1.1 200 OK\r\n"
            "Content-Length: 10abc\r\n"
            "\r\n"
            "0123456789";
        REQUIRE(nk_write_all(sv[1], bad, strlen(bad)) == 0);
        shutdown(sv[1], SHUT_WR);

        nk_hconn c;
        init_hconn_fd(&c, sv[0]);
        REQUIRE(nk_http1_response(&c, NULL, err, sizeof(err)) < 0);
        nk_hconn_close(&c);
        close(sv[1]);
    }

    /* C: Oversized unread body (>1 MiB) in nk_hconn_drain must fail closed */
    {
        int sv[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        const char *hdr =
            "HTTP/1.1 200 OK\r\n"
            "Content-Length: 2097152\r\n"
            "\r\n";
        REQUIRE(nk_write_all(sv[1], hdr, strlen(hdr)) == 0);

        nk_hconn c;
        init_hconn_fd(&c, sv[0]);
        REQUIRE(nk_http1_response(&c, NULL, err, sizeof(err)) == 200);
        REQUIRE(nk_hconn_drain(&c) == -1);
        nk_hconn_close(&c);
        close(sv[1]);
    }
}

/* ------------------------------------------------------------------ */
/* 4. WebSocket Accept validation, masking, PING/PONG, continuation   */
/* ------------------------------------------------------------------ */

typedef struct {
    int lfd;
    int bad_accept;
    int saw_client_hello;
    int saw_pong;
    int server_ok;
} ws_srv_arg;

static int recv_exact_fd(int fd, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

static int read_ws_client_frame(int fd, uint8_t *opcode_out, uint8_t *payload, size_t cap,
                                size_t *len_out)
{
    uint8_t h[2];
    if (recv_exact_fd(fd, h, 2) != 0)
        return -1;
    /* Client-to-server frames MUST be masked (RFC 6455 section 5.1). */
    if ((h[1] & 0x80u) == 0)
        return -1;
    size_t plen = (size_t)(h[1] & 0x7fu);
    if (plen == 126) {
        uint8_t ext[2];
        if (recv_exact_fd(fd, ext, 2) != 0)
            return -1;
        plen = ((size_t)ext[0] << 8) | ext[1];
    } else if (plen == 127) {
        return -1;
    }
    uint8_t mask[4];
    if (recv_exact_fd(fd, mask, 4) != 0)
        return -1;
    if (plen > cap)
        return -1;
    if (plen > 0 && recv_exact_fd(fd, payload, plen) != 0)
        return -1;
    for (size_t i = 0; i < plen; i++)
        payload[i] ^= mask[i & 3u];
    *opcode_out = (uint8_t)(h[0] & 0x0fu);
    *len_out = plen;
    return 0;
}

static void *ws_server_thread(void *p)
{
    ws_srv_arg *a = (ws_srv_arg *)p;
    int cfd = accept(a->lfd, NULL, NULL);
    if (cfd < 0)
        return NULL;

    char req[4096];
    size_t rlen = 0;
    while (rlen + 1 < sizeof(req)) {
        ssize_t n = recv(cfd, req + rlen, sizeof(req) - 1 - rlen, 0);
        if (n <= 0)
            break;
        rlen += (size_t)n;
        req[rlen] = '\0';
        if (strstr(req, "\r\n\r\n"))
            break;
    }

    const char *k = strstr(req, "Sec-WebSocket-Key:");
    if (!k) {
        close(cfd);
        return NULL;
    }
    k += strlen("Sec-WebSocket-Key:");
    while (*k == ' ' || *k == '\t')
        k++;
    const char *kend = strstr(k, "\r\n");
    if (!kend || (size_t)(kend - k) > 64) {
        close(cfd);
        return NULL;
    }

    char accept_val[64];
    if (a->bad_accept) {
        snprintf(accept_val, sizeof(accept_val), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    } else {
        char concat[128];
        size_t klen = (size_t)(kend - k);
        memcpy(concat, k, klen);
        static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        memcpy(concat + klen, guid, sizeof(guid) - 1);
        uint8_t sha[20];
        if (nk_sha1(concat, klen + sizeof(guid) - 1, sha) != 0) {
            close(cfd);
            return NULL;
        }
        if (nk_base64_encode_std(sha, sizeof(sha), accept_val, sizeof(accept_val)) <= 0) {
            close(cfd);
            return NULL;
        }
    }

    char resp[512];
    int n = snprintf(resp, sizeof(resp),
                     "HTTP/1.1 101 Switching Protocols\r\n"
                     "Upgrade: websocket\r\n"
                     "Connection: Upgrade\r\n"
                     "Sec-WebSocket-Accept: %s\r\n\r\n",
                     accept_val);
    (void)nk_write_all(cfd, resp, (size_t)n);

    if (a->bad_accept) {
        a->server_ok = 1;
        close(cfd);
        return NULL;
    }

    /* Expect client BINARY frame "hello" */
    uint8_t op = 0, buf[128];
    size_t plen = 0;
    if (read_ws_client_frame(cfd, &op, buf, sizeof(buf), &plen) != 0 || op != 0x02 || plen != 5 ||
        memcmp(buf, "hello", 5) != 0) {
        close(cfd);
        return NULL;
    }
    a->saw_client_hello = 1;

    /* Send VLESS response header [0,0], then PING("ping"), then fragmented BINARY("foo" + "bar") */
    static const uint8_t srv_frames[] = {
        0x82, 0x02, 0x00, 0x00,         /* BINARY FIN=1: VLESS response header */
        0x89, 0x04, 'p', 'i', 'n', 'g', /* PING */
        0x02, 0x03, 'f', 'o', 'o',      /* BINARY FIN=0 */
        0x80, 0x03, 'b', 'a', 'r',      /* CONT FIN=1 */
    };
    if (nk_write_all(cfd, srv_frames, sizeof(srv_frames)) != 0) {
        close(cfd);
        return NULL;
    }

    /* Expect PONG("ping") and then BINARY("ok") */
    int saw_ok = 0;
    for (int i = 0; i < 2; i++) {
        if (read_ws_client_frame(cfd, &op, buf, sizeof(buf), &plen) != 0)
            break;
        if (op == 0x0A && plen == 4 && memcmp(buf, "ping", 4) == 0)
            a->saw_pong = 1;
        else if (op == 0x02 && plen == 2 && memcmp(buf, "ok", 2) == 0)
            saw_ok = 1;
    }

    /* Send invalid reserved opcode 0x03; client MUST reject */
    static const uint8_t bad_frame[] = {0x83, 0x00};
    (void)nk_write_all(cfd, bad_frame, sizeof(bad_frame));
    a->server_ok = (a->saw_client_hello && a->saw_pong && saw_ok);
    close(cfd);
    return NULL;
}

static int listen_loopback(int *port_out)
{
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(lfd >= 0);
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    REQUIRE(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    REQUIRE(listen(lfd, 4) == 0);
    socklen_t slen = sizeof(sa);
    REQUIRE(getsockname(lfd, (struct sockaddr *)&sa, &slen) == 0);
    *port_out = ntohs(sa.sin_port);
    return lfd;
}

static void test_ws_security(void)
{
    char err[128];

    /* A: Wrong Sec-WebSocket-Accept MUST fail nk_ws_open */
    {
        int port = 0;
        int lfd = listen_loopback(&port);
        ws_srv_arg sa;
        memset(&sa, 0, sizeof(sa));
        sa.lfd = lfd;
        sa.bad_accept = 1;
        pthread_t th;
        REQUIRE(pthread_create(&th, NULL, ws_server_thread, &sa) == 0);

        nk_outbound ob;
        memset(&ob, 0, sizeof(ob));
        ob.addr = "127.0.0.1";
        ob.port = port;
        ob.network = NK_NET_WS;
        ob.xp_path = "/ws";
        nk_tls_cfg tls;
        memset(&tls, 0, sizeof(tls));

        nk_ws *w = nk_ws_new(&ob, &tls);
        REQUIRE(w != NULL);
        REQUIRE(nk_ws_open(w, err, sizeof(err)) != 0);
        nk_ws_free(w);
        pthread_join(th, NULL);
        close(lfd);
        REQUIRE(sa.server_ok == 1);
    }

    /* B: Valid WS handshake, masked write, PING->PONG, fragmented continuation, reserved opcode reject */
    {
        int port = 0;
        int lfd = listen_loopback(&port);
        ws_srv_arg sa;
        memset(&sa, 0, sizeof(sa));
        sa.lfd = lfd;
        sa.bad_accept = 0;
        pthread_t th;
        REQUIRE(pthread_create(&th, NULL, ws_server_thread, &sa) == 0);

        nk_outbound ob;
        memset(&ob, 0, sizeof(ob));
        ob.addr = "127.0.0.1";
        ob.port = port;
        ob.network = NK_NET_WS;
        ob.xp_path = "/ws?ed=2048";
        nk_tls_cfg tls;
        memset(&tls, 0, sizeof(tls));

        nk_ws *w = nk_ws_new(&ob, &tls);
        REQUIRE(w != NULL);
        REQUIRE(nk_ws_open(w, err, sizeof(err)) == 0);
        REQUIRE(nk_ws_write(w, "hello", 5, err, sizeof(err)) == 0);
        REQUIRE(nk_ws_begin_down(w, err, sizeof(err)) == 0);

        char got[16];
        size_t total = 0;
        while (total < 6) {
            ssize_t n = nk_ws_read(w, got + total, sizeof(got) - total);
            REQUIRE(n > 0);
            total += (size_t)n;
        }
        got[total] = '\0';
        REQUIRE(strcmp(got, "foobar") == 0);

        /* Trigger queued PONG + client payload */
        REQUIRE(nk_ws_write(w, "ok", 2, err, sizeof(err)) == 0);

        /* Next frame from server has reserved opcode 0x03 -> must error */
        REQUIRE(nk_ws_read(w, got, sizeof(got)) < 0);

        nk_ws_free(w);
        pthread_join(th, NULL);
        close(lfd);
        REQUIRE(sa.server_ok == 1);
    }
}

/* ------------------------------------------------------------------ */
/* 5. XHTTP head bounds and CRLF rejection                            */
/* ------------------------------------------------------------------ */

static void test_xhttp_security(void)
{
    nk_outbound ob;
    memset(&ob, 0, sizeof(ob));
    ob.addr = "example.com";
    ob.port = 443;
    ob.network = NK_NET_XHTTP;
    ob.xp_mode = "stream-one";
    ob.xp_path = "/very/long/xhttp/path/that/exceeds/tiny/buffer";

    nk_xhttp_opts opts;
    nk_xhttp_resolve(&ob, &opts);

    char small[32];
    size_t out_len = 0;
    char err[128];
    REQUIRE(nk_xhttp_build_stream_one_head(&ob, &opts, "example.com", small, sizeof(small),
                                           &out_len, err, sizeof(err)) != 0);

    /* CRLF in host or path must be rejected */
    char big[1024];
    REQUIRE(nk_xhttp_build_stream_one_head(&ob, &opts, "evil.com\r\nX-Inject: 1", big, sizeof(big),
                                           &out_len, err, sizeof(err)) != 0);

    ob.xp_path = "/ok\r\nX-Inject: 1";
    nk_xhttp_resolve(&ob, &opts);
    REQUIRE(nk_xhttp_build_stream_one_head(&ob, &opts, "example.com", big, sizeof(big), &out_len,
                                           err, sizeof(err)) != 0);
}

/* ------------------------------------------------------------------ */
/* 6. SOCKS5 RFC 1929 NUL-byte auth bypass & request validation       */
/* ------------------------------------------------------------------ */

static void test_socks5_security(void)
{
    char err[128];

    /* A: NUL byte inside username must be rejected (no strcmp truncation bypass) */
    {
        int sv[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        const uint8_t wire[] = {
            0x05, 0x01, 0x02,                                     /* greeting: method 2 */
            0x01,                                                 /* RFC 1929 ver */
            11,   'a',  'd',  'm', 'i', 'n', 0x00, 'x', 'y', 'z', '!', '!', /* NUL-embedded user */
            6,    's',  'e',  'c', 'r', 'e', 't'
        };
        REQUIRE(nk_write_all(sv[1], wire, sizeof(wire)) == 0);
        REQUIRE(nk_socks5_greeting(sv[0], "admin", "secret", err, sizeof(err)) != 0);
        close(sv[0]);
        close(sv[1]);
    }

    /* B: Exact valid username/password must succeed */
    {
        int sv[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        const uint8_t wire[] = {
            0x05, 0x01, 0x02,
            0x01, 5, 'a', 'd', 'm', 'i', 'n', 6, 's', 'e', 'c', 'r', 'e', 't'
        };
        REQUIRE(nk_write_all(sv[1], wire, sizeof(wire)) == 0);
        REQUIRE(nk_socks5_greeting(sv[0], "admin", "secret", err, sizeof(err)) == 0);
        close(sv[0]);
        close(sv[1]);
    }

    /* C: Password-only config (user=NULL, pass="onlypass") must reject NO-AUTH */
    {
        int sv[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        const uint8_t wire[] = {0x05, 0x01, 0x00}; /* only offers NO-AUTH */
        REQUIRE(nk_write_all(sv[1], wire, sizeof(wire)) == 0);
        REQUIRE(nk_socks5_greeting(sv[0], NULL, "onlypass", err, sizeof(err)) != 0);
        close(sv[0]);
        close(sv[1]);
    }

    /* D: ATYP=3 domain containing NUL or CRLF must fail */
    {
        int sv[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        const uint8_t wire[] = {0x05, 0x01, 0x00, 0x03, 7, 'a', '.', 'c', '\r', 'o', 'm', 'x', 0x01, 0xBB};
        REQUIRE(nk_write_all(sv[1], wire, sizeof(wire)) == 0);
        int cmd = 0, port = 0;
        char host[256];
        REQUIRE(nk_socks5_request(sv[0], &cmd, host, &port, err, sizeof(err)) != 0);
        close(sv[0]);
        close(sv[1]);
    }

    /* E: CONNECT with port 0 must fail */
    {
        int sv[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        const uint8_t wire[] = {0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x00, 0x00};
        REQUIRE(nk_write_all(sv[1], wire, sizeof(wire)) == 0);
        int cmd = 0, port = 0;
        char host[256];
        REQUIRE(nk_socks5_request(sv[0], &cmd, host, &port, err, sizeof(err)) != 0);
        close(sv[0]);
        close(sv[1]);
    }
}

/* ------------------------------------------------------------------ */
/* 7. TLS empty SNI fail-closed & REALITY truncated ServerHello       */
/* ------------------------------------------------------------------ */

static void test_tls_security(void)
{
    char err[128];

    /* verify=1 with empty SNI must fail immediately before network I/O */
    nk_tls_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.sni = "";
    cfg.verify = 1;
    REQUIRE(nk_tls_connect(-1, &cfg, err, sizeof(err)) == NULL);

    /* REALITY with truncated ServerHello record must fail cleanly */
    {
        int sv[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
        /* Server sends a truncated TLS handshake record and closes */
        static const uint8_t trunc_sh[] = {0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00};
        REQUIRE(nk_write_all(sv[1], trunc_sh, sizeof(trunc_sh)) == 0);
        shutdown(sv[1], SHUT_WR);

        uint8_t pub[32], priv[32];
        REQUIRE(nk_x25519_keypair(pub, priv) == 0);
        nk_tls_cfg rcfg;
        memset(&rcfg, 0, sizeof(rcfg));
        rcfg.sni = "example.com";
        rcfg.reality_pubkey = pub;

        REQUIRE(nk_reality_connect(sv[0], &rcfg, err, sizeof(err)) == NULL);
        close(sv[0]);
        close(sv[1]);
    }
}

/* ------------------------------------------------------------------ */
/* 8. KCP send queue cap and dead-link detection                      */
/* ------------------------------------------------------------------ */

static int dummy_kcp_out(const uint8_t *buf, size_t len, void *user)
{
    (void)buf;
    (void)len;
    (*(int *)user)++;
    return 0;
}

static void test_kcp_security(void)
{
    int tx_count = 0;
    nk_kcp *k = nk_kcp_new(0x11223344u, 0, 128, dummy_kcp_out, &tx_count);
    REQUIRE(k != NULL);

    uint8_t chunk[100];
    memset(chunk, 0x42, sizeof(chunk));
    int hit_cap = 0;
    for (int i = 0; i < 4096; i++) {
        if (nk_kcp_send(k, chunk, sizeof(chunk)) < 0) {
            hit_cap = 1;
            break;
        }
    }
    REQUIRE(hit_cap == 1);
    REQUIRE(nk_kcp_waitsnd(k) <= 2048u);
    nk_kcp_free(k);

    /* Dead-link detection after repeated unanswered retransmissions */
    tx_count = 0;
    k = nk_kcp_new(0x55667788u, 0, 128, dummy_kcp_out, &tx_count);
    REQUIRE(k != NULL);
    REQUIRE(nk_kcp_dead(k) == 0);
    REQUIRE(nk_kcp_send(k, chunk, 32) == 0);
    uint32_t now = 100;
    for (int i = 0; i < 500 && !nk_kcp_dead(k); i++) {
        nk_kcp_update(k, now);
        now += 500;
    }
    REQUIRE(nk_kcp_dead(k) == 1);
    REQUIRE(tx_count >= 20);
    nk_kcp_free(k);
}

/* ------------------------------------------------------------------ */
/* 9. TUN MTU bounds guard                                            */
/* ------------------------------------------------------------------ */

static void test_tun_mtu_guard(void)
{
    nk_outbound ob;
    memset(&ob, 0, sizeof(ob));
    nk_tls_cfg tls;
    memset(&tls, 0, sizeof(tls));
    volatile int stop = 1;
    char err[128];

    REQUIRE(nk_tun_run(-1, 2000, 0, -1, 1, &ob, &tls, 0, NULL, NULL, &stop, err, sizeof(err)) < 0);
    REQUIRE(nk_tun_run(-1, 500, 0, -1, 1, &ob, &tls, 0, NULL, NULL, &stop, err, sizeof(err)) < 0);
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    alarm(30);
    test_arena_security();
    test_finalmask_security();
    test_http1_security();
    test_ws_security();
    test_xhttp_security();
    test_socks5_security();
    test_tls_security();
    test_kcp_security();
    test_tun_mtu_guard();
    printf("test_security: ok\n");
    return 0;
}
