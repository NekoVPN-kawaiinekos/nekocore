/* SPDX-License-Identifier: MPL-2.0 */
/* HTTP/2 responses, connection reuse and duplex flow control on socket pairs. */
#include "nk_internal.h"

#include <poll.h>
#include <pthread.h>
#include <unistd.h>

#define REQUIRE(cond)                                                               \
    do {                                                                            \
        if (!(cond)) {                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            exit(1);                                                                \
        }                                                                           \
    } while (0)

typedef struct {
    nk_hconn stream;
    int result;
} session;

static void *upload(void *arg)
{
    session *s = arg;
    char err[128];
    s->result = nk_h2_send_data(&s->stream, "abcdef", 6, err, sizeof(err));
    return NULL;
}

static void check_frame(int fd, int type, int flags, int stream, const char *data, size_t size)
{
    unsigned char hdr[9], payload[64];
    REQUIRE(size <= sizeof(payload));
    REQUIRE(nk_read_full(fd, hdr, 9) == 0);
    REQUIRE(!hdr[0] && !hdr[1] && hdr[2] == size && hdr[3] == type && hdr[4] == flags);
    REQUIRE(!hdr[5] && !hdr[6] && !hdr[7] && hdr[8] == stream);
    REQUIRE(!nk_read_full(fd, payload, size) && !memcmp(payload, data, size));
}

static void response_status(void)
{
    int pair[2];
    REQUIRE(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    nk_hconn c = {0};
    c.fd = pair[0];
    char err[128];
    REQUIRE(!nk_h2_init(&c, err, sizeof(err)));
    const char request[] = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    const unsigned char replies[] = {
        /* 103 Early Hints (literal, Huffman) with a continuation. */
        0,0,4, 1,0, 0,0,0,1, 0x48,0x82,0x08,0x19,
        0,0,0, 9,4, 0,0,0,1,
        /* PADDED + PRIORITY, table size update, indexed :status 400. */
        0,0,11, 1,0x2d, 0,0,0,1, 1, 0,0,0,0,0, 0x3f,0xe1,0x1f, 0x8c, 0,
        /* A new stream on the same connection must not inherit the error. */
        0,0,1, 1,5, 0,0,0,3, 0x88
    };
    REQUIRE(!nk_write_all(pair[1], replies, sizeof(replies)));
    REQUIRE(!nk_h2_send_head(&c, request, strlen(request), 0, err, sizeof(err)));
    REQUIRE(nk_h2_read_response(&c, err, sizeof(err)) == 400);
    REQUIRE(!nk_h2_send_head(&c, request, strlen(request), 0, err, sizeof(err)));
    REQUIRE(nk_h2_read_response(&c, err, sizeof(err)) == 200);
    REQUIRE(!nk_h2_indexed_status((const uint8_t *)"\x01\x8c", 2, 8));
    REQUIRE(!nk_h2_indexed_status((const uint8_t *)"\x3f\x8c", 2, 0));
    REQUIRE(nk_h2_indexed_status((const uint8_t *)"\x08\x03" "429", 5, 0) == 429);
    REQUIRE(nk_h2_indexed_status((const uint8_t *)"\x18\x82\x6c\x02", 4, 0) == 502);
    REQUIRE(nk_h2_indexed_status((const uint8_t *)"\x48\x83\x6c\x0c\xff", 5, 0) == 503);
    REQUIRE(!nk_h2_indexed_status((const uint8_t *)"\x48\x83\x6c\x0c\xfe", 5, 0));
    REQUIRE(!nk_h2_indexed_status((const uint8_t *)"\x48\x83\x6c\x0c", 4, 0));
    REQUIRE(!nk_h2_indexed_status((const uint8_t *)"\x48\x03" "4x9", 5, 0));
    nk_hconn_close(&c);
    close(pair[1]);
}

static void goaway(unsigned last, unsigned code)
{
    int pair[2];
    REQUIRE(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    nk_hconn c = { .fd = pair[0] };
    char err[128], data[8];
    const char request[] = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    REQUIRE(!nk_h2_init(&c, err, sizeof(err)));
    REQUIRE(!nk_h2_send_head(&c, request, strlen(request), 0, err, sizeof(err)));
    const unsigned char reply[] = {
        0,0,8, 7,0, 0,0,0,0, 0,0,0,last, 0,0,0,code,
        0,0,1, 1,4, 0,0,0,1, 0x88,
        0,0,2, 0,1, 0,0,0,1, 'o','k'
    };
    REQUIRE(!nk_write_all(pair[1], reply, sizeof(reply)));
    int status = nk_h2_read_response(&c, err, sizeof(err));
    if (last == 1 && !code) {
        REQUIRE(status == 200);
        REQUIRE(nk_h2_read_body(&c, data, sizeof(data)) == 2 && !memcmp(data, "ok", 2));
        REQUIRE(nk_h2_read_body(&c, data, sizeof(data)) == 0);
    } else {
        REQUIRE(status < 0);
    }
    REQUIRE(!nk_hconn_reusable(&c));
    REQUIRE(nk_h2_send_head(&c, request, strlen(request), 0, err, sizeof(err)) < 0);
    nk_hconn_close(&c);
    close(pair[1]);
}

static void idle_upload(void)
{
    int pair[2];
    REQUIRE(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    nk_hconn c = { .fd = pair[0] };
    REQUIRE(nk_hconn_reusable(&c));
    const unsigned char ping[] = {0,0,8, 6,0, 0,0,0,0, 1,2,3,4,5,6,7,8};
    REQUIRE(!nk_write_all(pair[1], ping, sizeof(ping)));
#ifdef POLLRDHUP
    REQUIRE(nk_hconn_reusable(&c));
#endif
    check_frame(c.fd, 6, 0, 0, (const char *)ping + 9, 8);

    /* A clean GOAWAY may still be queued when the FIN arrives. */
    const unsigned char goaway[] = {0,0,8, 7,0, 0,0,0,0, 0,0,0,1, 0,0,0,0};
    REQUIRE(!nk_write_all(pair[1], goaway, sizeof(goaway)));
    REQUIRE(!shutdown(pair[1], SHUT_WR));
    REQUIRE(!nk_hconn_reusable(&c));
    check_frame(c.fd, 7, 0, 0, (const char *)goaway + 9, 8);
    REQUIRE(!nk_hconn_reusable(&c));
    nk_hconn_close(&c);
    close(pair[1]);
}

static void duplex(int reset)
{
    session s = {0};
    nk_hconn *c = &s.stream;
    int pair[2];
    REQUIRE(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    int peer = pair[1];
    c->fd = pair[0];
    char err[128], preface[24];
    REQUIRE(!nk_h2_init(c, err, sizeof(err)));
    REQUIRE(!nk_h2_enable_duplex(c));
    REQUIRE(!nk_read_full(peer, preface, sizeof(preface)));
    /* SETTINGS(INITIAL_WINDOW_SIZE = 2 MiB) + connection WINDOW_UPDATE(4 MiB - 65535) */
    const unsigned char want_settings[] = { 0, 4, 0x00, 0x20, 0x00, 0x00 };
    const unsigned char want_conn_wu[] = { 0x00, 0x3f, 0x00, 0x01 };
    check_frame(peer, 4, 0, 0, (const char *)want_settings, sizeof(want_settings));
    check_frame(peer, 8, 0, 0, (const char *)want_conn_wu, sizeof(want_conn_wu));
    c->h2_stream = 1;
    c->h2_peer_stream_window = c->h2_peer_window = 3;
    pthread_t thread;
    REQUIRE(!pthread_create(&thread, NULL, upload, &s));
    check_frame(peer, 0, 0, 1, "abc", 3);
    /* Inbound DATA before credit must be delivered to the reader. A sender
     * that also pumps frames will either lose this byte or close the stream. */
    const unsigned char incoming[] = {
        0,0,8, 6,0, 0,0,0,0, '1','2','3','4','5','6','7','8',
        0,0,3, 0,8, 0,0,0,1, 1,'x',0
    };
    REQUIRE(!nk_write_all(peer, incoming, sizeof(incoming)));
    char buf[10];
    REQUIRE(nk_h2_read_body(c, buf, sizeof(buf)) == 1 && buf[0] == 'x');
    check_frame(peer, 6, 1, 0, "12345678", 8);
    REQUIRE(c->h2_recv_conn_unacked == 3 && c->h2_recv_stream_unacked == 3);
    if (reset) {
        const unsigned char rst[] = {0,0,4, 3,0, 0,0,0,1, 0,0,0,8};
        REQUIRE(!nk_write_all(peer, rst, sizeof(rst)));
        REQUIRE(nk_h2_read_body(c, buf, sizeof(buf)) < 0);
    } else {
        const unsigned char grant[] = {
            0,0,4, 8,0, 0,0,0,0, 0,0,0,3,
            0,0,4, 8,0, 0,0,0,1, 0,0,0,3,
            0,0,1, 0,0, 0,0,0,1, 'y'
        };
        REQUIRE(!nk_write_all(peer, grant, sizeof(grant)));
        REQUIRE(nk_h2_read_body(c, buf, sizeof(buf)) == 1 && buf[0] == 'y');
    }
    REQUIRE(!pthread_join(thread, NULL));
    REQUIRE(reset ? s.result < 0 : s.result == 0);
    nk_hconn_close(c);
    close(peer);
}

int main(void)
{
    alarm(12);
    response_status();
    goaway(1, 0);
    goaway(0, 0);
    goaway(1, 2);
    idle_upload();
    duplex(0);
    duplex(1);
    puts("test_h2 ok");
    return 0;
}
