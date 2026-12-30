/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static int failures;
#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            failures++;                                                          \
        }                                                                        \
    } while (0)

/* ================================================================== */
/* Mock dnstt / noizdns server (UDP DNS TXT + KCP + Noise NK + smux)  */
/* ================================================================== */

typedef struct {
    int udp_fd;
    int port;
    int enc_mode;
    const char *domain;
    uint8_t priv[32];
    uint8_t pub[32];
    volatile int stop;
    pthread_t thread;

    nk_kcp *kcp;
    nk_noise_nk noise;
    int noise_ready;
    uint8_t noise_rx[16384];
    size_t noise_rx_len;
    uint8_t smux_rx[16384];
    size_t smux_rx_len;

    uint8_t out_pkts[64][512];
    size_t out_lens[64];
    int out_head, out_tail;
} mock_dns_server;

static int srv_kcp_out(const uint8_t *buf, size_t len, void *user)
{
    mock_dns_server *s = (mock_dns_server *)user;
    int next = (s->out_tail + 1) % 64;
    if (next == s->out_head || len > 512)
        return 0;
    memcpy(s->out_pkts[s->out_tail], buf, len);
    s->out_lens[s->out_tail] = len;
    s->out_tail = next;
    return 0;
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int srv_send_smux(mock_dns_server *s, uint8_t cmd, uint32_t sid, const uint8_t *data,
                         uint16_t len)
{
    uint8_t plain[8 + 4096];
    plain[0] = 2;
    plain[1] = cmd;
    plain[2] = (uint8_t)(len & 0xffu);
    plain[3] = (uint8_t)(len >> 8);
    plain[4] = (uint8_t)(sid & 0xffu);
    plain[5] = (uint8_t)((sid >> 8) & 0xffu);
    plain[6] = (uint8_t)((sid >> 16) & 0xffu);
    plain[7] = (uint8_t)((sid >> 24) & 0xffu);
    if (len)
        memcpy(plain + 8, data, len);
    uint8_t frame[2 + 8 + 4096 + 16];
    size_t clen = 0;
    if (nk_noise_nk_encrypt(&s->noise, plain, 8u + len, frame + 2, &clen) != 0)
        return -1;
    frame[0] = (uint8_t)(clen >> 8);
    frame[1] = (uint8_t)(clen & 0xffu);
    return nk_kcp_send(s->kcp, frame, 2 + clen);
}

static void srv_pump(mock_dns_server *s, uint32_t clk)
{
    nk_kcp_update(s->kcp, clk);
    uint8_t tmp[4096];
    for (;;) {
        ssize_t n = nk_kcp_recv(s->kcp, tmp, sizeof(tmp));
        if (n <= 0)
            break;
        if (s->noise_rx_len + (size_t)n <= sizeof(s->noise_rx)) {
            memcpy(s->noise_rx + s->noise_rx_len, tmp, (size_t)n);
            s->noise_rx_len += (size_t)n;
        }
    }
    while (s->noise_rx_len >= 2) {
        uint16_t mlen = ((uint16_t)s->noise_rx[0] << 8) | s->noise_rx[1];
        if (s->noise_rx_len < 2u + mlen)
            break;
        if (!s->noise_ready) {
            uint8_t msg2[50];
            msg2[0] = 0;
            msg2[1] = 48;
            if (mlen == 48 && nk_noise_nk_server_handshake(&s->noise, s->noise_rx + 2, msg2 + 2) == 0) {
                s->noise_ready = 1;
                nk_kcp_send(s->kcp, msg2, 50);
            }
        } else {
            uint8_t plain[4160];
            size_t plen = 0;
            if (nk_noise_nk_decrypt(&s->noise, s->noise_rx + 2, mlen, plain, &plen) == 0) {
                if (s->smux_rx_len + plen <= sizeof(s->smux_rx)) {
                    memcpy(s->smux_rx + s->smux_rx_len, plain, plen);
                    s->smux_rx_len += plen;
                }
            }
        }
        size_t tot = 2u + mlen;
        memmove(s->noise_rx, s->noise_rx + tot, s->noise_rx_len - tot);
        s->noise_rx_len -= tot;
    }
    while (s->smux_rx_len >= 8) {
        uint8_t cmd = s->smux_rx[1];
        uint16_t flen = (uint16_t)s->smux_rx[2] | ((uint16_t)s->smux_rx[3] << 8);
        uint32_t sid = (uint32_t)s->smux_rx[4] | ((uint32_t)s->smux_rx[5] << 8) |
                       ((uint32_t)s->smux_rx[6] << 16) | ((uint32_t)s->smux_rx[7] << 24);
        if (s->smux_rx_len < 8u + flen)
            break;
        if (cmd == 2 && flen > 0) /* PSH -> echo back verbatim */
            srv_send_smux(s, 2, sid, s->smux_rx + 8, flen);
        size_t tot = 8u + flen;
        memmove(s->smux_rx, s->smux_rx + tot, s->smux_rx_len - tot);
        s->smux_rx_len -= tot;
    }
    nk_kcp_flush(s->kcp);
}

static size_t build_txt_reply(const uint8_t *query, size_t qlen, mock_dns_server *s, uint8_t *out,
                              size_t cap)
{
    if (qlen < 12 || cap < 512)
        return 0;
    size_t o = 0;
    out[o++] = query[0];
    out[o++] = query[1];
    out[o++] = 0x81;
    out[o++] = 0x80;
    out[o++] = 0;
    out[o++] = 0; /* QDCOUNT=0 */
    out[o++] = 0;
    out[o++] = 1; /* ANCOUNT=1 */
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 0;

    /* Answer: root name, TXT (16), IN (1), TTL=60 */
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 16;
    out[o++] = 0;
    out[o++] = 1;
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 60;

    uint8_t txt_raw[2048];
    size_t tlen = 0;
    while (s->out_head != s->out_tail) {
        size_t plen = s->out_lens[s->out_head];
        if (tlen + 2 + plen > 1000)
            break;
        txt_raw[tlen++] = (uint8_t)(plen >> 8);
        txt_raw[tlen++] = (uint8_t)(plen & 0xffu);
        memcpy(txt_raw + tlen, s->out_pkts[s->out_head], plen);
        tlen += plen;
        s->out_head = (s->out_head + 1) % 64;
    }

    /* Encode txt_raw into <=255-byte TXT character-strings */
    size_t rdlen_pos = o;
    o += 2;
    size_t rstart = o;
    for (size_t pos = 0; pos < tlen;) {
        size_t chunk = tlen - pos > 255 ? 255 : tlen - pos;
        out[o++] = (uint8_t)chunk;
        memcpy(out + o, txt_raw + pos, chunk);
        o += chunk;
        pos += chunk;
    }
    size_t rdlen = o - rstart;
    out[rdlen_pos] = (uint8_t)(rdlen >> 8);
    out[rdlen_pos + 1] = (uint8_t)(rdlen & 0xffu);
    return o;
}

static void *mock_server_main(void *arg)
{
    mock_dns_server *s = (mock_dns_server *)arg;
    uint64_t t0 = now_ms();
    size_t dom_labels = 1;
    for (const char *p = s->domain; *p; p++)
        if (*p == '.')
            dom_labels++;

    while (!s->stop) {
        struct pollfd pfd = { s->udp_fd, POLLIN, 0 };
        int rc = poll(&pfd, 1, 15);
        uint32_t clk = (uint32_t)(now_ms() - t0);
        if (rc > 0 && (pfd.revents & POLLIN)) {
            uint8_t q[1024];
            struct sockaddr_in from;
            socklen_t flen = sizeof(from);
            ssize_t n = recvfrom(s->udp_fd, q, sizeof(q), 0, (struct sockaddr *)&from, &flen);
            if (n > 12) {
                /* Extract QNAME labels before tunnel domain */
                char labels[16][64];
                size_t nlab = 0;
                size_t pos = 12;
                while (pos < (size_t)n && nlab < 16) {
                    uint8_t l = q[pos++];
                    if (l == 0)
                        break;
                    if (pos + l > (size_t)n || l >= 64)
                        break;
                    memcpy(labels[nlab], q + pos, l);
                    labels[nlab][l] = '\0';
                    nlab++;
                    pos += l;
                }
                if (nlab > dom_labels) {
                    char joined[512];
                    size_t jlen = 0;
                    for (size_t i = 0; i < nlab - dom_labels; i++) {
                        size_t ll = strlen(labels[i]);
                        if (jlen + ll >= sizeof(joined))
                            break;
                        memcpy(joined + jlen, labels[i], ll);
                        jlen += ll;
                    }
                    joined[jlen] = '\0';
                    uint8_t raw[300];
                    ssize_t rlen = s->enc_mode == NK_DNSTT_ENC_BASE36
                                       ? nk_dnstt_decode_base36(joined, raw, sizeof(raw))
                                       : nk_dnstt_decode_base32(joined, raw, sizeof(raw));
                    /* raw: [8B ClientID][prefix: 0xe0 + pad][if pad==0: 1B len + kcp_pkt] */
                    if (rlen >= 9 && raw[8] >= 224) {
                        uint8_t pad = (uint8_t)(raw[8] - 224);
                        if (pad == 0 && rlen >= 10) {
                            uint8_t klen = raw[9];
                            if ((size_t)rlen >= 10u + klen && klen > 0)
                                nk_kcp_input(s->kcp, raw + 10, klen);
                        }
                    }
                }
                srv_pump(s, clk);
                uint8_t reply[2048];
                size_t rlen = build_txt_reply(q, (size_t)n, s, reply, sizeof(reply));
                if (rlen > 0)
                    (void)sendto(s->udp_fd, reply, rlen, 0, (struct sockaddr *)&from, flen);
            }
        } else {
            srv_pump(s, clk);
        }
    }
    return NULL;
}

static void run_e2e_mode(int enc_mode, const char *mode_name)
{
    mock_dns_server srv;
    memset(&srv, 0, sizeof(srv));
    srv.enc_mode = enc_mode;
    srv.domain = "t.example.com";
    CHECK(nk_x25519_keypair(srv.pub, srv.priv) == 0);
    nk_noise_nk_init_server(&srv.noise, srv.priv);

    srv.udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(srv.udp_fd >= 0);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(srv.udp_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    socklen_t alen = sizeof(addr);
    CHECK(getsockname(srv.udp_fd, (struct sockaddr *)&addr, &alen) == 0);
    srv.port = ntohs(addr.sin_port);

    size_t mtu = nk_dnstt_effective_mtu(srv.domain, enc_mode, 0);
    srv.kcp = nk_kcp_new(0, 1, (uint32_t)mtu, srv_kcp_out, &srv);
    CHECK(srv.kcp != NULL);
    CHECK(pthread_create(&srv.thread, NULL, mock_server_main, &srv) == 0);

    char pubhex[65];
    static const char hx[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        pubhex[i * 2] = hx[srv.pub[i] >> 4];
        pubhex[i * 2 + 1] = hx[srv.pub[i] & 0x0fu];
    }
    pubhex[64] = '\0';

    char res[64];
    snprintf(res, sizeof(res), "127.0.0.1:%d", srv.port);

    nk_outbound ob;
    memset(&ob, 0, sizeof(ob));
    ob.tag = (char *)mode_name;
    ob.network = NK_NET_DNSTT;
    ob.dnstt_domain = (char *)srv.domain;
    ob.dnstt_pubkey = pubhex;
    ob.dnstt_resolver = res;
    ob.dnstt_enc = enc_mode;
    ob.dnstt_raw = 1;

    nk_dnstt *client = nk_dnstt_new(&ob, NULL, 0);
    CHECK(client != NULL);
    if (client) {
        int fd = nk_dnstt_open(client, "echo.local", 80);
        CHECK(fd >= 0);
        if (fd >= 0) {
            /* Send 1500 bytes (> 15 KCP DNS segments!) and verify exact echo */
            uint8_t msg[1500], got[1500];
            for (size_t i = 0; i < sizeof(msg); i++)
                msg[i] = (uint8_t)((i * 37u + 13u) & 0xffu);
            CHECK(nk_write_all(fd, msg, sizeof(msg)) == 0);
            struct timeval tv = { 8, 0 };
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            CHECK(nk_read_full(fd, got, sizeof(got)) == 0);
            CHECK(memcmp(msg, got, sizeof(msg)) == 0);
            close(fd);
        }
        nk_dnstt_free(client);
    }

    srv.stop = 1;
    pthread_join(srv.thread, NULL);
    close(srv.udp_fd);
    nk_kcp_free(srv.kcp);
    nk_noise_nk_free(&srv.noise);
}

int main(void)
{
    alarm(25);

    /* 1. RFC 7693 BLAKE2s-256 vectors */
    {
        /* BLAKE2s-256("") = 69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9 */
        static const uint8_t want_empty[32] = {
            0x69, 0x21, 0x7a, 0x30, 0x79, 0x90, 0x80, 0x94, 0xe1, 0x11, 0x21, 0xd0, 0x42, 0x35,
            0x4a, 0x7c, 0x1f, 0x55, 0xb6, 0x48, 0x2c, 0xa1, 0xa5, 0x1e, 0x1b, 0x25, 0x0d, 0xfd,
            0x1e, 0xd0, 0xee, 0xf9
        };
        /* BLAKE2s-256("abc") = 508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982 */
        static const uint8_t want_abc[32] = {
            0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2, 0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb,
            0x45, 0x2f, 0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29, 0x4d, 0x99, 0x9b, 0x4c,
            0x86, 0x67, 0x59, 0x82
        };
        uint8_t d[32];
        nk_blake2s256("", 0, d);
        CHECK(memcmp(d, want_empty, 32) == 0);
        nk_blake2s256("abc", 3, d);
        CHECK(memcmp(d, want_abc, 32) == 0);
    }

    /* 2. Base32 & Base36 encoding/decoding */
    {
        const uint8_t src[] = "hello dnstt & noizdns!";
        char b32[128], b36[128];
        uint8_t dec[128];
        CHECK(nk_dnstt_encode_base32(src, 0, b32, 0) == 0);
        CHECK(nk_dnstt_encode_base32(src, sizeof(src) - 1, b32, sizeof(b32)) > 0);
        CHECK(nk_dnstt_decode_base32(b32, dec, sizeof(dec)) == (ssize_t)(sizeof(src) - 1));
        CHECK(memcmp(dec, src, sizeof(src) - 1) == 0);
        CHECK(nk_dnstt_encode_base36(src, sizeof(src) - 1, b36, sizeof(b36)) > 0);
        CHECK(nk_dnstt_decode_base36(b36, dec, sizeof(dec)) == (ssize_t)(sizeof(src) - 1));
        CHECK(memcmp(dec, src, sizeof(src) - 1) == 0);
    }

    /* 3. Noise_NK_25519_ChaChaPoly_BLAKE2s handshake + transport */
    {
        uint8_t pub[32], priv[32];
        CHECK(nk_x25519_keypair(pub, priv) == 0);
        nk_noise_nk cli, srv;
        nk_noise_nk_init_client(&cli, pub);
        nk_noise_nk_init_server(&srv, priv);
        uint8_t m1[48], m2[48];
        CHECK(nk_noise_nk_write_msg1(&cli, m1) == 0);
        CHECK(nk_noise_nk_server_handshake(&srv, m1, m2) == 0);
        CHECK(nk_noise_nk_read_msg2(&cli, m2) == 0);
        uint8_t ct[128], pt[128];
        size_t clen = 0, plen = 0;
        const char *msg = "hello noise nk";
        CHECK(nk_noise_nk_encrypt(&cli, (const uint8_t *)msg, strlen(msg), ct, &clen) == 0);
        CHECK(nk_noise_nk_decrypt(&srv, ct, clen, pt, &plen) == 0);
        CHECK(plen == strlen(msg) && memcmp(pt, msg, plen) == 0);
        ct[0] ^= 1;
        CHECK(nk_noise_nk_decrypt(&srv, ct, clen, pt, &plen) != 0);
        /* Failed decrypt must not advance rx_nonce: next valid packet must still decrypt */
        CHECK(nk_noise_nk_encrypt(&cli, (const uint8_t *)"second", 6, ct, &clen) == 0);
        CHECK(nk_noise_nk_decrypt(&srv, ct, clen, pt, &plen) == 0);
        CHECK(plen == 6 && memcmp(pt, "second", 6) == 0);
        nk_noise_nk_free(&cli);
        nk_noise_nk_free(&srv);
    }

    /* 4. Config parsing (JSON + dnstt:// + noizdns:// + vless://?type=dnstt|noizdns) */
    {
        const char *links =
            "dnstt://de5dcc01dbef40ef3b9f12fd884724db78d0f78fce2ef53265df73db2e3e9925@8.8.8.8:53?domain=t.example.com#D1\n"
            "noizdns://de5dcc01dbef40ef3b9f12fd884724db78d0f78fce2ef53265df73db2e3e9925@1.1.1.1:53?domain=n.example.com#N1\n"
            "vless://7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e@8.8.8.8:53?type=noizdns&domain=v.example.com&pubkey=de5dcc01dbef40ef3b9f12fd884724db78d0f78fce2ef53265df73db2e3e9925#V1\n";
        nk_error err;
        memset(&err, 0, sizeof(err));
        nk_config *cfg = nk_config_load_string(links, strlen(links), &err);
        CHECK(cfg != NULL && nk_config_outbound_count(cfg, 0) == 3);
        if (cfg && nk_config_outbound_count(cfg, 0) == 3) {
            CHECK(cfg->profiles[0].outbounds[0].network == NK_NET_DNSTT &&
                  cfg->profiles[0].outbounds[0].dnstt_enc == NK_DNSTT_ENC_BASE32);
            CHECK(cfg->profiles[0].outbounds[1].network == NK_NET_DNSTT &&
                  cfg->profiles[0].outbounds[1].dnstt_enc == NK_DNSTT_ENC_BASE36);
            CHECK(cfg->profiles[0].outbounds[2].network == NK_NET_DNSTT &&
                  cfg->profiles[0].outbounds[2].uuid != NULL &&
                  cfg->profiles[0].outbounds[2].dnstt_enc == NK_DNSTT_ENC_BASE36);
            nk_config_free(cfg);
        }
    }

    /* 5. Full E2E loopback UDP DNS tunnel test: DNSTT (Base32) and NoizDNS (Base36) */
    run_e2e_mode(NK_DNSTT_ENC_BASE32, "dnstt");
    run_e2e_mode(NK_DNSTT_ENC_BASE36, "noizdns");

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    printf("test_dnstt ok\n");
    return 0;
}
