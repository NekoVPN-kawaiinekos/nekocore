/* SPDX-License-Identifier: MPL-2.0 */
/* Deterministic tests for multiplexed HTTP/2 stream-one (h2mux). */
#include "nk_internal.h"

#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

#define REQUIRE(cond)                                                               \
    do {                                                                            \
        if (!(cond)) {                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            exit(1);                                                                \
        }                                                                           \
    } while (0)

typedef struct {
    int peer_fds[4];
    int dials;
    pthread_mutex_t lock;
} mock_dialer;

static int mock_dial(void *ctx, int *fd, nk_tls **tls, char *err, size_t errlen)
{
    mock_dialer *d = (mock_dialer *)ctx;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) {
        snprintf(err, errlen, "socketpair failed");
        return -1;
    }
    pthread_mutex_lock(&d->lock);
    REQUIRE(d->dials < 4);
    d->peer_fds[d->dials++] = pair[1];
    pthread_mutex_unlock(&d->lock);
    *fd = pair[0];
    *tls = NULL;
    return 0;
}

static uint32_t read_frame(int fd, uint8_t *type, uint8_t *flags, uint32_t *sid,
                           unsigned char *payload, size_t cap)
{
    unsigned char hdr[9];
    REQUIRE(nk_read_full(fd, hdr, 9) == 0);
    uint32_t len = ((uint32_t)hdr[0] << 16) | ((uint32_t)hdr[1] << 8) | hdr[2];
    *type = hdr[3];
    *flags = hdr[4];
    *sid = (((uint32_t)hdr[5] & 0x7F) << 24) | ((uint32_t)hdr[6] << 16) |
           ((uint32_t)hdr[7] << 8) | hdr[8];
    REQUIRE(len <= cap);
    if (len)
        REQUIRE(nk_read_full(fd, payload, len) == 0);
    return len;
}

static void write_frame(int fd, uint8_t type, uint8_t flags, uint32_t sid,
                        const void *payload, uint32_t len)
{
    unsigned char hdr[9];
    hdr[0] = (unsigned char)(len >> 16);
    hdr[1] = (unsigned char)(len >> 8);
    hdr[2] = (unsigned char)len;
    hdr[3] = type;
    hdr[4] = flags;
    hdr[5] = (unsigned char)((sid >> 24) & 0x7F);
    hdr[6] = (unsigned char)(sid >> 16);
    hdr[7] = (unsigned char)(sid >> 8);
    hdr[8] = (unsigned char)sid;
    REQUIRE(nk_write_all(fd, hdr, 9) == 0);
    if (len)
        REQUIRE(nk_write_all(fd, payload, len) == 0);
}

static void expect_preface(int peer)
{
    char preface[24];
    REQUIRE(nk_read_full(peer, preface, 24) == 0);
    REQUIRE(memcmp(preface, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0);
    uint8_t type, flags;
    uint32_t sid;
    unsigned char buf[64];
    uint32_t len = read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 4 && flags == 0 && sid == 0 && len == 6);
    len = read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 8 && flags == 0 && sid == 0 && len == 4);
}

static nk_outbound make_ob(void)
{
    nk_outbound ob;
    memset(&ob, 0, sizeof(ob));
    ob.addr = "127.0.0.1";
    ob.port = 443;
    ob.network = NK_NET_XHTTP;
    ob.security = NK_SEC_REALITY;
    ob.xp_mode = "stream-one";
    ob.xp_path = "/test";
    ob.sni = "example.com";
    return ob;
}

typedef struct {
    nk_h2mux *mux;
    nk_h2mux_stream *stream;
} open_job;

static void *open_worker(void *arg)
{
    open_job *j = (open_job *)arg;
    char err[128];
    j->stream = nk_h2mux_open(j->mux, err, sizeof(err));
    REQUIRE(j->stream != NULL);
    return NULL;
}

/* 1. Concurrent cold-start streams share 1 dial, interleave data, isolate RST. */
static void test_multiplex_and_rst(void)
{
    nk_outbound ob = make_ob();
    mock_dialer d;
    memset(&d, 0, sizeof(d));
    pthread_mutex_init(&d.lock, NULL);

    nk_h2mux *m = nk_h2mux_new_custom(&ob, NULL, 6, mock_dial, &d);
    REQUIRE(m != NULL);

    /* Open 3 streams concurrently on cold start -> must coalesce into 1 dial. */
    pthread_t th[3];
    open_job jobs[3];
    for (int i = 0; i < 3; i++) {
        jobs[i].mux = m;
        jobs[i].stream = NULL;
        REQUIRE(pthread_create(&th[i], NULL, open_worker, &jobs[i]) == 0);
    }
    for (int i = 0; i < 3; i++)
        REQUIRE(pthread_join(th[i], NULL) == 0);
    REQUIRE(d.dials == 1);

    int peer = d.peer_fds[0];
    expect_preface(peer);

    /* Verify 3 HEADERS frames arrived with strictly ascending odd IDs 1, 3, 5. */
    uint8_t type, flags;
    uint32_t sid;
    unsigned char buf[4096];
    for (uint32_t want_sid = 1; want_sid <= 5; want_sid += 2) {
        read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
        REQUIRE(type == 1 && (flags & 0x4) && sid == want_sid);
    }

    /* Send peer SETTINGS + PING, expect both ACKs. */
    unsigned char peer_settings[6] = { 0, 4, 0x00, 0x02, 0x00, 0x00 }; /* 128 KiB */
    write_frame(peer, 4, 0, 0, peer_settings, sizeof(peer_settings));
    write_frame(peer, 6, 0, 0, "12345678", 8);
    read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 4 && flags == 1 && sid == 0);
    uint32_t plen = read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 6 && flags == 1 && sid == 0 && plen == 8 && !memcmp(buf, "12345678", 8));

    /* Find which job got which stream by writing distinct tags and reading them. */
    char err[128];
    nk_h2mux_stream *by_sid[6] = { 0 };
    for (int i = 0; i < 3; i++) {
        char tag[4] = { (char)('A' + i), 0, 0, 0 };
        REQUIRE(nk_h2mux_write(jobs[i].stream, tag, 1, err, sizeof(err)) == 0);
        plen = read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
        REQUIRE(type == 0 && plen == 1 && buf[0] == (unsigned char)('A' + i));
        REQUIRE(sid == 1 || sid == 3 || sid == 5);
        by_sid[sid] = jobs[i].stream;
    }

    /* Send response HEADERS on all 3 streams. */
    unsigned char dummy_hdr[1] = { 0x88 }; /* :status 200 */
    write_frame(peer, 1, 0x4, 1, dummy_hdr, 1);
    write_frame(peer, 1, 0x4, 3, dummy_hdr, 1);
    write_frame(peer, 1, 0x4, 5, dummy_hdr, 1);
    for (uint32_t s = 1; s <= 5; s += 2)
        REQUIRE(nk_h2mux_wait_headers(by_sid[s], err, sizeof(err)) == 0);

    /* Interleaved padded DATA on stream 1 and plain DATA on stream 5. */
    unsigned char padded[4] = { 1, 'X', 'Y', 0 };
    write_frame(peer, 0, 0x8, 1, padded, sizeof(padded));
    write_frame(peer, 0, 0, 5, "hello", 5);

    /* Peer resets stream 3 -> only stream 3 fails. */
    unsigned char rst_err[4] = { 0, 0, 0, 8 };
    write_frame(peer, 3, 0, 3, rst_err, 4);
    char rbuf[32];
    REQUIRE(nk_h2mux_read(by_sid[3], rbuf, sizeof(rbuf)) < 0);
    REQUIRE(nk_h2mux_read(by_sid[1], rbuf, sizeof(rbuf)) == 2 && !memcmp(rbuf, "XY", 2));
    REQUIRE(nk_h2mux_read(by_sid[5], rbuf, sizeof(rbuf)) == 5 && !memcmp(rbuf, "hello", 5));

    /* Local abort + close on stream 5 sends RST_STREAM(CANCEL) without harming stream 1. */
    nk_h2mux_abort(by_sid[5]);
    nk_h2mux_close(by_sid[5]);
    plen = read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 3 && sid == 5 && plen == 4);

    /* Stream 1 still works! Finish it with END_STREAM. */
    write_frame(peer, 0, 0x1, 1, "!", 1);
    REQUIRE(nk_h2mux_read(by_sid[1], rbuf, sizeof(rbuf)) == 1 && rbuf[0] == '!');
    REQUIRE(nk_h2mux_read(by_sid[1], rbuf, sizeof(rbuf)) == 0);

    nk_h2mux_close(by_sid[3]);
    nk_h2mux_close(by_sid[1]);
    /* Closing stream 1 after remote_eof sends clean DATA(END_STREAM). */
    plen = read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 0 && (flags & 0x1) && sid == 1 && plen == 0);

    nk_h2mux_free(m);
    close(peer);
    pthread_mutex_destroy(&d.lock);
}

/* 2. Early close with unread RX bytes credits connection window; GOAWAY drains cleanly. */
static void test_window_credit_and_goaway(void)
{
    nk_outbound ob = make_ob();
    mock_dialer d;
    memset(&d, 0, sizeof(d));
    pthread_mutex_init(&d.lock, NULL);

    /* max_conns=6 -> local_stream_win=64 KiB, conn_wu_thresh=128 KiB */
    nk_h2mux *m = nk_h2mux_new_custom(&ob, NULL, 6, mock_dial, &d);
    REQUIRE(m != NULL);

    char err[128];
    nk_h2mux_stream *s1 = nk_h2mux_open(m, err, sizeof(err));
    nk_h2mux_stream *s3 = nk_h2mux_open(m, err, sizeof(err));
    nk_h2mux_stream *s5 = nk_h2mux_open(m, err, sizeof(err));
    REQUIRE(s1 && s3 && s5 && d.dials == 1);

    int peer1 = d.peer_fds[0];
    expect_preface(peer1);

    uint8_t type, flags;
    uint32_t sid;
    unsigned char buf[4096];
    for (uint32_t w = 1; w <= 5; w += 2) {
        read_frame(peer1, &type, &flags, &sid, buf, sizeof(buf));
        REQUIRE(type == 1 && sid == w);
    }

    /* Send 64 KiB unread to s1, 64 KiB unread to s3 (128 KiB total).
     * Neither is read; closing s1 then s3 must trigger stream-0 WINDOW_UPDATE. */
    unsigned char chunk[16384];
    memset(chunk, 0x5A, sizeof(chunk));
    for (int i = 0; i < 4; i++) {
        write_frame(peer1, 0, 0, 1, chunk, sizeof(chunk));
        write_frame(peer1, 0, 0, 3, chunk, sizeof(chunk));
    }
    /* Send a PING so we know reader has processed all 8 DATA frames. */
    write_frame(peer1, 6, 0, 0, "syncping", 8);
    read_frame(peer1, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 6 && flags == 1 && !memcmp(buf, "syncping", 8));

    nk_h2mux_close(s1);
    nk_h2mux_close(s3);

    /* Expect RST(1), then WINDOW_UPDATE(0, 131072) and RST(3). */
    int got_conn_wu = 0, got_rst1 = 0, got_rst3 = 0;
    for (int i = 0; i < 3; i++) {
        uint32_t len = read_frame(peer1, &type, &flags, &sid, buf, sizeof(buf));
        if (type == 8 && sid == 0 && len == 4) {
            uint32_t inc = ((uint32_t)buf[0] << 24) | ((uint32_t)buf[1] << 16) |
                           ((uint32_t)buf[2] << 8) | buf[3];
            REQUIRE(inc == 131072u);
            got_conn_wu = 1;
        } else if (type == 3 && sid == 1) {
            got_rst1 = 1;
        } else if (type == 3 && sid == 3) {
            got_rst3 = 1;
        } else {
            REQUIRE(!"unexpected frame");
        }
    }
    REQUIRE(got_conn_wu && got_rst1 && got_rst3);

    /* Now test GOAWAY(last_stream_id = 5) while s5 is still open and s7 is opened after. */
    nk_h2mux_stream *s7 = nk_h2mux_open(m, err, sizeof(err));
    REQUIRE(s7 && d.dials == 1);
    read_frame(peer1, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 1 && sid == 7);

    unsigned char goaway[8] = { 0, 0, 0, 5, 0, 0, 0, 0 };
    write_frame(peer1, 7, 0, 0, goaway, sizeof(goaway));

    /* s7 (> 5) must fail immediately. */
    char rbuf[16];
    REQUIRE(nk_h2mux_read(s7, rbuf, sizeof(rbuf)) < 0);
    REQUIRE(nk_h2mux_stream_retryable(s7));
    nk_h2mux_close(s7);

    /* s5 (<= 5) must still receive data cleanly on conn 1. */
    unsigned char ok_hdr[1] = { 0x88 };
    write_frame(peer1, 1, 0x4, 5, ok_hdr, 1);
    write_frame(peer1, 0, 0x1, 5, "drain", 5);
    REQUIRE(nk_h2mux_wait_headers(s5, err, sizeof(err)) == 0);
    REQUIRE(nk_h2mux_read(s5, rbuf, sizeof(rbuf)) == 5 && !memcmp(rbuf, "drain", 5));
    REQUIRE(nk_h2mux_read(s5, rbuf, sizeof(rbuf)) == 0);

    /* Opening a new stream after GOAWAY must dial conn #2 seamlessly! */
    nk_h2mux_stream *s_new = nk_h2mux_open(m, err, sizeof(err));
    REQUIRE(s_new && d.dials == 2);
    int peer2 = d.peer_fds[1];
    expect_preface(peer2);
    read_frame(peer2, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 1 && sid == 1);
    /* A 103 is not a successful final response. The trailing 429 wins. */
    write_frame(peer2, 1, 0x4, 1, "\x48\x82\x08\x19", 4);
    write_frame(peer2, 1, 0x5, 1, "\x48\x83\x68\x4f\xff", 5);
    REQUIRE(nk_h2mux_wait_headers(s_new, err, sizeof(err)) < 0);
    REQUIRE(strstr(err, "HTTP 429") != NULL);

    nk_h2mux_close(s5);
    nk_h2mux_close(s_new);
    nk_h2mux_free(m);
    close(peer1);
    close(peer2);
    pthread_mutex_destroy(&d.lock);
}

static void test_packet_up_streams(void)
{
    mock_dialer d = { .lock = PTHREAD_MUTEX_INITIALIZER };
    nk_outbound ob = { 0 };
    ob.addr = "example.com";
    ob.port = 443;
    ob.xp_path = "/chunk";
    ob.xp_mode = "packet-up";
    ob.security = NK_SEC_TLS;

    nk_h2mux *m = nk_h2mux_new_custom(&ob, NULL, 16, mock_dial, &d);
    REQUIRE(m != NULL);
    REQUIRE(!nk_h2mux_is_stream_one(m));
    REQUIRE(!nk_h2mux_has_pump(m));

    char err[128] = { 0 };
    const char *get_head = "GET /chunk/sess/0 HTTP/1.1\r\nHost: example.com\r\nX-Data-0: Zm9v\r\n\r\n";
    nk_h2mux_stream *u0 =
        nk_h2mux_open_head(m, get_head, strlen(get_head), 0, 1, err, sizeof(err));
    REQUIRE(u0 != NULL && d.dials == 1);

    const char *post_head =
        "POST /chunk/sess/1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n";
    nk_h2mux_stream *u1 =
        nk_h2mux_open_head(m, post_head, strlen(post_head), 1, 1, err, sizeof(err));
    REQUIRE(u1 != NULL && d.dials == 1);
    REQUIRE(nk_h2mux_write_end(u1, "hello", 5, 1, err, sizeof(err)) == 0);

    int peer = d.peer_fds[0];
    expect_preface(peer);

    uint8_t type, flags;
    uint32_t sid;
    unsigned char buf[256];
    /* Stream 1 (GET header upload) must carry END_STREAM on HEADERS. */
    read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 1 && sid == 1 && (flags & 0x5) == 0x5);
    /* Stream 3 (POST body upload) must send HEADERS without END_STREAM, then DATA with END_STREAM. */
    read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 1 && sid == 3 && (flags & 0x5) == 0x4);
    uint32_t dlen = read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 0 && sid == 3 && (flags & 0x1) == 0x1 && dlen == 5 &&
            memcmp(buf, "hello", 5) == 0);

    /* A 103 is pending while the pipeline is being reaped. Synchronize on
     * the PING ack so the reader has seen it before we poll. */
    write_frame(peer, 1, 0x4, 1, "\x48\x82\x08\x19", 4);
    write_frame(peer, 6, 0, 0, "syncping", 8);
    read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 6 && flags == 1 && sid == 0);
    REQUIRE(nk_h2mux_poll_done(u0, 0, err, sizeof(err)) == 0);
    /* A literal 400 status split across padded HEADERS and CONTINUATION
     * must still fail the upload. */
    write_frame(peer, 1, 0x5, 1, "\x88", 1);
    REQUIRE(nk_h2mux_poll_done(u0, 1, err, sizeof(err)) == 1);
    write_frame(peer, 1, 0x9, 3, "\x01\x08\x03" "4\0", 5);
    write_frame(peer, 9, 0x4, 3, "00", 2);
    REQUIRE(nk_h2mux_poll_done(u1, 1, err, sizeof(err)) < 0);
    REQUIRE(strstr(err, "HTTP 400") != NULL);

    /* Closing already half+remote closed streams must NOT emit RST_STREAM or DATA(END_STREAM). */
    nk_h2mux_close(u0);
    nk_h2mux_close(u1);
    nk_h2mux_free(m);
    unsigned char extra[16];
    REQUIRE(read(peer, extra, sizeof(extra)) == 0);
    close(peer);
    pthread_mutex_destroy(&d.lock);
}

/* END_STREAM on HEADERS does not finish the header block. In particular,
 * a blocking upload reap must never return "pending" to a full pipeline. */
static void test_split_upload_response(void)
{
    mock_dialer d = { .lock = PTHREAD_MUTEX_INITIALIZER };
    nk_outbound ob = make_ob();
    ob.xp_mode = "packet-up";
    nk_h2mux *m = nk_h2mux_new_custom(&ob, NULL, 6, mock_dial, &d);
    REQUIRE(m);
    const char head[] = "POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n";
    char err[128];
    nk_h2mux_stream *a = nk_h2mux_open_head(m, head, strlen(head), 0, 1, err, sizeof(err));
    nk_h2mux_stream *b = nk_h2mux_open_head(m, head, strlen(head), 0, 1, err, sizeof(err));
    REQUIRE(a && b && d.dials == 1);
    int peer = d.peer_fds[0];
    expect_preface(peer);
    unsigned char buf[256];
    uint8_t type, flags;
    uint32_t sid;
    for (uint32_t i = 1; i <= 3; i += 2) {
        read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
        REQUIRE(type == 1 && sid == i);
    }
    write_frame(peer, 1, 1, 1, "\x88", 1);
    write_frame(peer, 9, 4, 1, NULL, 0);
    write_frame(peer, 1, 1, 3, "\x88", 1);
    REQUIRE(shutdown(peer, SHUT_WR) == 0);
    REQUIRE(nk_h2mux_poll_done(a, 1, err, sizeof(err)) == 1);
    REQUIRE(nk_h2mux_poll_done(b, 1, err, sizeof(err)) < 0);
    REQUIRE(strstr(err, "incomplete header block"));
    nk_h2mux_close(a);
    nk_h2mux_close(b);
    nk_h2mux_free(m);
    close(peer);
    pthread_mutex_destroy(&d.lock);
}

static void *begin_download(void *arg)
{
    char err[128];
    REQUIRE(nk_xhttp_begin_down(arg, err, sizeof(err)) == 0);
    return NULL;
}

static void test_download_recovery(void)
{
    mock_dialer d = { .lock = PTHREAD_MUTEX_INITIALIZER };
    nk_outbound ob = make_ob();
    ob.xp_mode = "packet-up";
    nk_h2mux *m = nk_h2mux_new_custom(&ob, NULL, 6, mock_dial, &d);
    REQUIRE(m);
    nk_tls_cfg tls = { .h2mux = m };
    nk_xhttp *x = nk_xhttp_new(&ob, &tls, 1);
    char err[128] = { 0 };
    REQUIRE(x && nk_xhttp_open_down(x, err, sizeof(err)) == 0);
    REQUIRE(d.dials == 1);
    int peer = d.peer_fds[0];
    expect_preface(peer);
    uint8_t type, flags;
    uint32_t sid;
    unsigned char head[8192], buf[8192];
    uint32_t n = read_frame(peer, &type, &flags, &sid, head, sizeof(head));
    REQUIRE(type == 1 && sid == 1 && flags == 5);

    /* The peer explicitly refused the very first stream. Only the download
     * request is repeated, with the original session identifier. */
    write_frame(peer, 3, 0, 1, "\0\0\0\7", 4);
    pthread_t worker;
    REQUIRE(pthread_create(&worker, NULL, begin_download, x) == 0);
    REQUIRE(read_frame(peer, &type, &flags, &sid, buf, sizeof(buf)) == n);
    REQUIRE(type == 1 && sid == 3 && flags == 5 && !memcmp(head, buf, n));
    write_frame(peer, 1, 4, 3, "\x88", 1);
    write_frame(peer, 0, 1, 3, "\0\0ok", 4);
    pthread_join(worker, NULL);
    REQUIRE(nk_xhttp_read(x, buf, sizeof(buf)) == 2 && !memcmp(buf, "ok", 2));
    nk_xhttp_free(x);

    /* CANCEL affects only stream 5. The same connection serves the next
     * request and a partial VLESS header must not be replayed. */
    const char get[] = "GET /down HTTP/1.1\r\nHost: example.com\r\n\r\n";
    nk_h2mux_stream *s = nk_h2mux_open_head(m, get, strlen(get), 0, 0, err, sizeof(err));
    REQUIRE(s && d.dials == 1);
    read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 1 && sid == 5);
    write_frame(peer, 3, 0, 5, "\0\0\0\x08", 4);
    REQUIRE(nk_h2mux_begin_down(s, err, sizeof(err)) < 0);
    REQUIRE(strstr(err, "RST_STREAM code=8") && !nk_h2mux_stream_retryable(s));
    nk_h2mux_close(s);

    s = nk_h2mux_open_head(m, get, strlen(get), 0, 0, err, sizeof(err));
    REQUIRE(s && d.dials == 1);
    read_frame(peer, &type, &flags, &sid, buf, sizeof(buf));
    REQUIRE(type == 1 && sid == 7);
    write_frame(peer, 1, 4, 7, "\x88", 1);
    write_frame(peer, 0, 1, 7, "\0", 1);
    REQUIRE(nk_h2mux_begin_down(s, err, sizeof(err)) < 0);
    REQUIRE(strstr(err, "1/2") && strstr(err, "END_STREAM") && !nk_h2mux_stream_retryable(s));
    nk_h2mux_close(s);
    nk_h2mux_free(m);
    close(peer);
    pthread_mutex_destroy(&d.lock);
}

#ifdef NK_TEST_WRAP_PTHREAD_JOIN
static unsigned joins;
int __real_pthread_join(pthread_t thread, void **result);
int __wrap_pthread_join(pthread_t thread, void **result)
{
    int rc = __real_pthread_join(thread, result);
    if (!rc)
        __atomic_add_fetch(&joins, 1, __ATOMIC_RELAXED);
    return rc;
}
#endif

static void test_stop_joins_readers(void)
{
    mock_dialer d = { .lock = PTHREAD_MUTEX_INITIALIZER };
    nk_outbound ob = make_ob();
    ob.xmux_max_conns = 3;
    nk_h2mux *m = nk_h2mux_new_custom(&ob, NULL, 6, mock_dial, &d);
    REQUIRE(m);
    nk_h2mux_stream *streams[3];
    char err[128];
    for (int i = 0; i < 3; i++) {
        streams[i] = nk_h2mux_open(m, err, sizeof(err));
        REQUIRE(streams[i] && d.dials == i + 1);
        expect_preface(d.peer_fds[i]);
    }
    /* No pump or client workers here. Every join belongs to a reader. */
#ifdef NK_TEST_WRAP_PTHREAD_JOIN
    __atomic_store_n(&joins, 0, __ATOMIC_RELAXED);
#endif
    nk_h2mux_stop(m);
    for (int i = 0; i < 3; i++)
        nk_h2mux_close(streams[i]);
    nk_h2mux_free(m);
#ifdef NK_TEST_WRAP_PTHREAD_JOIN
    REQUIRE(__atomic_load_n(&joins, __ATOMIC_RELAXED) == 3);
#endif
    for (int i = 0; i < 3; i++)
        close(d.peer_fds[i]);
    pthread_mutex_destroy(&d.lock);
}

static void test_encrypted_stream_uses_link(void)
{
    nk_outbound ob = { .addr = "example.com", .port = 443, .xp_mode = "stream-one" };
    nk_tls_cfg tls = { 0 };
    REQUIRE(setenv("NEKOCORE_H2_LOOP", "1", 1) == 0);
    nk_h2mux *m = nk_h2mux_new(&ob, &tls, 16);
    REQUIRE(m && nk_h2mux_has_pump(m));
    nk_h2mux_free(m);
    /* Construction only checks whether a VLESS encryption context is present. */
    tls.venc = (nk_venc_client *)&ob;
    m = nk_h2mux_new(&ob, &tls, 16);
    REQUIRE(m && !nk_h2mux_has_pump(m));
    nk_h2mux_free(m);
}

int main(void)
{
    alarm(15);
    test_multiplex_and_rst();
    test_window_credit_and_goaway();
    test_packet_up_streams();
    test_split_upload_response();
    test_download_recovery();
    test_stop_joins_readers();
    test_encrypted_stream_uses_link();
    puts("test_h2mux ok");
    return 0;
}
