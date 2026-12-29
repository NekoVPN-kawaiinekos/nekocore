/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int fail;
#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            fail = 1;                                                          \
        }                                                                      \
    } while (0)

/* Mock outer TLS layer over a socketpair using XOR(0x5A) so any byte written
 * via outer TLS differs from raw direct bytes written to raw_fd. That lets us
 * verify that CommandPaddingDirect genuinely switches BOTH sides to raw_fd
 * without double encryption or corruption! */
typedef struct {
    int fd;
    int close_notify_suppressed;
    size_t tls_writes;
    size_t tls_reads;
} mock_tls;

static ssize_t mock_tls_read(void *ctx, void *buf, size_t len)
{
    mock_tls *m = (mock_tls *)ctx;
    uint8_t *p = (uint8_t *)buf;
    /* Read exact 5B mock-record framing: [0xEE][len_hi][len_lo][payload] so
     * outer TLS never reads past a CommandPaddingDirect record into raw bytes. */
    uint8_t hdr[3];
    if (nk_read_full(m->fd, hdr, 3) != 0)
        return 0;
    if (hdr[0] != 0xEE)
        return -1;
    size_t rlen = ((size_t)hdr[1] << 8) | hdr[2];
    if (rlen > len)
        return -1;
    if (rlen && nk_read_full(m->fd, p, rlen) != 0)
        return -1;
    for (size_t i = 0; i < rlen; i++)
        p[i] ^= 0x5Au;
    m->tls_reads++;
    return (ssize_t)rlen;
}

static ssize_t mock_tls_write(void *ctx, const void *buf, size_t len)
{
    mock_tls *m = (mock_tls *)ctx;
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        size_t n = len - off;
        if (n > 16000)
            n = 16000;
        uint8_t out[3 + 16000];
        out[0] = 0xEE;
        out[1] = (uint8_t)(n >> 8);
        out[2] = (uint8_t)(n & 0xffu);
        for (size_t i = 0; i < n; i++)
            out[3 + i] = (uint8_t)(p[off + i] ^ 0x5Au);
        if (nk_write_all(m->fd, out, 3 + n) != 0)
            return -1;
        off += n;
    }
    m->tls_writes++;
    return (ssize_t)len;
}

static void mock_suppress_cn(void *ctx)
{
    mock_tls *m = (mock_tls *)ctx;
    m->close_notify_suppressed = 1;
}

static void test_vless_vision_header(void)
{
    uint8_t uuid[16];
    CHECK(nk_uuid_parse("7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e", uuid) == 0);
    uint8_t hdr[320];

    /* TCP Vision header: version(1) + uuid(16) + addon_len(1=18) + 0a 10 "xtls-rprx-vision" + cmd(1) + port(2) + atype(1) + ipv4(4) */
    size_t n = nk_vless_build_request_flow(hdr, sizeof(hdr), uuid, 1, "1.2.3.4", 443,
                                           "xtls-rprx-vision-udp443");
    CHECK(n == 1 + 16 + 1 + 18 + 1 + 2 + 1 + 4);
    CHECK(hdr[0] == 0);
    CHECK(memcmp(hdr + 1, uuid, 16) == 0);
    CHECK(hdr[17] == 18);
    CHECK(hdr[18] == 0x0a && hdr[19] == 16);
    CHECK(memcmp(hdr + 20, "xtls-rprx-vision", 16) == 0);
    CHECK(hdr[36] == 1); /* TCP */
    CHECK(hdr[37] == 0x01 && hdr[38] == 0xbb); /* 443 */

    /* XUDP (MUX cmd=3) Vision header: omits port & address! */
    size_t mn = nk_vless_build_request_flow(hdr, sizeof(hdr), uuid, 3, "8.8.8.8", 53,
                                            "xtls-rprx-vision");
    CHECK(mn == 1 + 16 + 1 + 18 + 1);
    CHECK(hdr[36] == 3);

    CHECK(nk_vision_is_flow("xtls-rprx-vision") == 1);
    CHECK(nk_vision_is_flow("xtls-rprx-vision-udp443") == 2);
    CHECK(nk_vision_is_flow("xtls-rprx-direct") == 0);
    CHECK(nk_vision_is_flow("") == 0);
    CHECK(nk_vision_is_flow(NULL) == 0);
}

static void test_filter_tls13_and_ccm8_guard(void)
{
    uint8_t uuid[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    nk_vision_state st;
    nk_vision_init(&st, uuid, 0);

    /* Synthetic ClientHello */
    uint8_t ch[64] = { 0x16, 0x03, 0x01, 0x00, 0x3b, 0x01 };
    nk_vision_filter_tls(&st, ch, sizeof(ch));
    CHECK(st.is_tls == 1);
    CHECK(st.enable_xtls == 0);

    /* Synthetic TLS 1.3 ServerHello with AES-128-GCM (0x1301) + supported_versions 0x0304 */
    uint8_t sh[96];
    memset(sh, 0, sizeof(sh));
    sh[0] = 0x16; sh[1] = 0x03; sh[2] = 0x03;
    sh[3] = 0x00; sh[4] = (uint8_t)(sizeof(sh) - 5);
    sh[5] = 0x02; /* ServerHello */
    sh[43] = 32;  /* session_id len */
    sh[44 + 32] = 0x13;
    sh[45 + 32] = 0x01; /* TLS_AES_128_GCM_SHA256 */
    /* supported_versions extension: 00 2b 00 02 03 04 */
    uint8_t sv[6] = { 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04 };
    memcpy(sh + 44 + 32 + 4, sv, 6);
    nk_vision_filter_tls(&st, sh, sizeof(sh));
    CHECK(st.is_tls12_or_above == 1);
    CHECK(st.cipher == 0x1301);
    CHECK(st.enable_xtls == 1);
    nk_vision_destroy(&st);

    /* Same ServerHello but cipher 0x1305 (TLS_AES_128_CCM_8_SHA256) must NOT enable XTLS */
    nk_vision_init(&st, uuid, 0);
    nk_vision_filter_tls(&st, ch, sizeof(ch));
    sh[44 + 32] = 0x13;
    sh[45 + 32] = 0x05;
    nk_vision_filter_tls(&st, sh, sizeof(sh));
    CHECK(st.cipher == 0x1305);
    CHECK(st.enable_xtls == 0);
    nk_vision_destroy(&st);
}

static void test_vision_direct_splice_roundtrip(void)
{
    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);

    uint8_t uuid[16] = { 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2 };
    mock_tls c_tls = { sp[0], 0, 0, 0 };
    mock_tls s_tls = { sp[1], 0, 0, 0 };
    nk_vision_io c_io = { sp[0], mock_tls_read, mock_tls_write, mock_suppress_cn, NULL, &c_tls };
    nk_vision_io s_io = { sp[1], mock_tls_read, mock_tls_write, mock_suppress_cn, NULL, &s_tls };

    nk_vision_state c_st, s_st;
    nk_vision_init(&c_st, uuid, 0);
    nk_vision_init(&s_st, uuid, 1);

    char err[128] = { 0 };
    uint8_t rbuf[16384];

    /* 1. Client -> Server: TLS 1.3 ClientHello (padded over outer TLS) */
    uint8_t ch[80] = { 0x16, 0x03, 0x01, 0x00, 75, 0x01 };
    for (size_t i = 6; i < sizeof(ch); i++)
        ch[i] = (uint8_t)i;
    CHECK(nk_vision_write(&c_st, &c_io, NULL, 0, ch, sizeof(ch), err, sizeof(err)) == 0);
    CHECK(c_st.writer_direct == 0);

    ssize_t rn = nk_vision_read(&s_st, &s_io, rbuf, sizeof(rbuf));
    CHECK(rn == (ssize_t)sizeof(ch) && memcmp(rbuf, ch, sizeof(ch)) == 0);
    CHECK(s_st.is_tls == 1 && s_st.reader_direct == 0);

    /* 2. Server -> Client: ServerHello (TLS 1.3) + CCS + EncryptedExtensions(0x17 0x03 0x03) */
    uint8_t sflight[140];
    memset(sflight, 0, sizeof(sflight));
    /* Record 1: ServerHello (90 bytes: 5 hdr + 85 body) */
    sflight[0] = 0x16; sflight[1] = 0x03; sflight[2] = 0x03; sflight[3] = 0x00; sflight[4] = 85;
    sflight[5] = 0x02;
    sflight[43] = 32;
    sflight[44 + 32] = 0x13; sflight[45 + 32] = 0x03; /* ChaCha20-Poly1305 */
    uint8_t sv[6] = { 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04 };
    memcpy(sflight + 44 + 32 + 4, sv, 6);
    /* Record 2: CCS (6 bytes at offset 90) */
    sflight[90] = 0x14; sflight[91] = 0x03; sflight[92] = 0x03;
    sflight[93] = 0x00; sflight[94] = 0x01; sflight[95] = 0x01;
    /* Record 3: AppData (44 bytes at offset 96: 5 hdr + 39 body) */
    sflight[96] = 0x17; sflight[97] = 0x03; sflight[98] = 0x03;
    sflight[99] = 0x00; sflight[100] = 39;
    for (size_t i = 101; i < 140; i++)
        sflight[i] = (uint8_t)(i ^ 0x33);

    CHECK(nk_vision_write(&s_st, &s_io, NULL, 0, sflight, sizeof(sflight), err, sizeof(err)) == 0);
    /* Server must have enabled XTLS and switched writer to direct mode! */
    CHECK(s_st.enable_xtls == 1);
    CHECK(s_st.writer_direct == 1);
    CHECK(s_tls.close_notify_suppressed == 1);

    /* Client reads all 140 bytes across the Vision blocks and switches reader to direct! */
    size_t got = 0;
    while (got < sizeof(sflight)) {
        rn = nk_vision_read(&c_st, &c_io, rbuf + got, sizeof(sflight) - got);
        CHECK(rn > 0);
        if (rn <= 0)
            break;
        got += (size_t)rn;
    }
    CHECK(got == sizeof(sflight) && memcmp(rbuf, sflight, sizeof(sflight)) == 0);
    CHECK(c_st.enable_xtls == 1);
    CHECK(c_st.reader_direct == 1);
    CHECK(c_tls.close_notify_suppressed == 1);

    /* 3. Server -> Client post-direct payload: must bypass mock_tls completely! */
    size_t s_writes_before = s_tls.tls_writes;
    size_t c_reads_before = c_tls.tls_reads;
    uint8_t bulk[2000];
    for (size_t i = 0; i < sizeof(bulk); i++)
        bulk[i] = (uint8_t)((i * 7 + 13) & 0xffu);
    CHECK(nk_vision_write(&s_st, &s_io, NULL, 0, bulk, sizeof(bulk), err, sizeof(err)) == 0);
    got = 0;
    while (got < sizeof(bulk)) {
        rn = nk_vision_read(&c_st, &c_io, rbuf + got, sizeof(bulk) - got);
        CHECK(rn > 0);
        if (rn <= 0)
            break;
        got += (size_t)rn;
    }
    CHECK(got == sizeof(bulk) && memcmp(rbuf, bulk, sizeof(bulk)) == 0);
    CHECK(s_tls.tls_writes == s_writes_before); /* ZERO outer TLS writes! */
    CHECK(c_tls.tls_reads == c_reads_before);   /* ZERO outer TLS reads! */

    /* 4. Client -> Server: CCS + AppData -> triggers uplink direct splice too! */
    uint8_t cflight[30];
    cflight[0] = 0x14; cflight[1] = 0x03; cflight[2] = 0x03;
    cflight[3] = 0x00; cflight[4] = 0x01; cflight[5] = 0x01;
    cflight[6] = 0x17; cflight[7] = 0x03; cflight[8] = 0x03;
    cflight[9] = 0x00; cflight[10] = 19;
    for (size_t i = 11; i < 30; i++)
        cflight[i] = (uint8_t)(i + 50);
    CHECK(nk_vision_write(&c_st, &c_io, NULL, 0, cflight, sizeof(cflight), err, sizeof(err)) == 0);
    CHECK(c_st.writer_direct == 1);

    got = 0;
    while (got < sizeof(cflight)) {
        rn = nk_vision_read(&s_st, &s_io, rbuf + got, sizeof(cflight) - got);
        CHECK(rn > 0);
        if (rn <= 0)
            break;
        got += (size_t)rn;
    }
    CHECK(got == sizeof(cflight) && memcmp(rbuf, cflight, sizeof(cflight)) == 0);
    CHECK(s_st.reader_direct == 1);

    /* Post-direct client -> server data bypasses outer TLS */
    size_t c_writes_before = c_tls.tls_writes;
    size_t s_reads_before = s_tls.tls_reads;
    CHECK(nk_vision_write(&c_st, &c_io, NULL, 0, bulk, sizeof(bulk), err, sizeof(err)) == 0);
    got = 0;
    while (got < sizeof(bulk)) {
        rn = nk_vision_read(&s_st, &s_io, rbuf + got, sizeof(bulk) - got);
        CHECK(rn > 0);
        if (rn <= 0)
            break;
        got += (size_t)rn;
    }
    CHECK(got == sizeof(bulk) && memcmp(rbuf, bulk, sizeof(bulk)) == 0);
    CHECK(c_tls.tls_writes == c_writes_before);
    CHECK(s_tls.tls_reads == s_reads_before);

    nk_vision_destroy(&c_st);
    nk_vision_destroy(&s_st);
    close(sp[0]);
    close(sp[1]);
}

static void test_vision_nontls_ends_padding(void)
{
    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    uint8_t uuid[16] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 9, 8, 7, 6, 5, 4 };
    mock_tls c_tls = { sp[0], 0, 0, 0 };
    mock_tls s_tls = { sp[1], 0, 0, 0 };
    nk_vision_io c_io = { sp[0], mock_tls_read, mock_tls_write, mock_suppress_cn, NULL, &c_tls };
    nk_vision_io s_io = { sp[1], mock_tls_read, mock_tls_write, mock_suppress_cn, NULL, &s_tls };

    nk_vision_state c_st, s_st;
    nk_vision_init(&c_st, uuid, 0);
    nk_vision_init(&s_st, uuid, 1);

    char err[128] = { 0 };
    uint8_t rbuf[512];
    /* Send 10 plain HTTP packets -> after 8 packets filter_left reaches 0 -> CommandPaddingEnd! */
    for (int i = 0; i < 10; i++) {
        char msg[32];
        int mlen = snprintf(msg, sizeof(msg), "GET /%d HTTP/1.1\r\n", i);
        CHECK(nk_vision_write(&c_st, &c_io, NULL, 0, (const uint8_t *)msg, (size_t)mlen, err,
                              sizeof(err)) == 0);
        ssize_t n = nk_vision_read(&s_st, &s_io, rbuf, sizeof(rbuf));
        CHECK(n == mlen && memcmp(rbuf, msg, (size_t)mlen) == 0);
    }
    CHECK(c_st.writer_plain == 1 && c_st.writer_direct == 0);
    CHECK(s_st.reader_plain == 1 && s_st.reader_direct == 0);

    nk_vision_destroy(&c_st);
    nk_vision_destroy(&s_st);
    close(sp[0]);
    close(sp[1]);
}

static void test_xudp_encoding(void)
{
    uint8_t gid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t out[256];
    const uint8_t payload[5] = { 'h', 'e', 'l', 'l', 'o' };

    size_t n1 = nk_xudp_encode_packet(out, sizeof(out), 1, gid, "8.8.8.8", 53, payload, 5);
    /* meta: sid(2)+status(1)+opt(1)+net(1)+port(2)+atype(1)+ipv4(4)+gid(8) = 20 */
    CHECK(n1 == 2 + 20 + 2 + 5);
    CHECK(out[0] == 0 && out[1] == 20);
    CHECK(out[4] == 1 && out[5] == 1 && out[6] == 2); /* New, Data, UDP */
    CHECK(out[7] == 0 && out[8] == 53 && out[9] == 1);
    CHECK(memcmp(out + 14, gid, 8) == 0);
    CHECK(out[22] == 0 && out[23] == 5);
    CHECK(memcmp(out + 24, payload, 5) == 0);

    size_t n2 = nk_xudp_encode_packet(out, sizeof(out), 0, gid, "8.8.8.8", 53, payload, 5);
    CHECK(n2 == 2 + 4 + 2 + 5);
    CHECK(out[0] == 0 && out[1] == 4);
    CHECK(out[4] == 2 && out[5] == 1); /* Keep, Data */
    CHECK(out[6] == 0 && out[7] == 5);
    CHECK(memcmp(out + 8, payload, 5) == 0);
}

int main(void)
{
    test_vless_vision_header();
    test_filter_tls13_and_ccm8_guard();
    test_vision_direct_splice_roundtrip();
    test_vision_nontls_ends_padding();
    test_xudp_encoding();
    if (fail)
        return 1;
    printf("test_vision ok\n");
    return 0;
}
