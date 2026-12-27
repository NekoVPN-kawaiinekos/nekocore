/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            abort();                                                              \
        }                                                                         \
    } while (0)

/* Build a minimal valid TLS ClientHello record with an SNI extension. */
static size_t build_client_hello(uint8_t *out, size_t cap, const char *sni)
{
    size_t slen = strlen(sni);
    size_t sni_ext_body = 2 + 1 + 2 + slen;
    size_t exts_len = 4 + sni_ext_body;
    /* handshake body: ver(2) + rand(32) + sid(1) + cs(2+2) + cm(1+1) + exts(2+exts_len) */
    size_t hs_body = 2 + 32 + 1 + 4 + 2 + 2 + exts_len;
    size_t total = 5 + 4 + hs_body;
    CHECK(total <= cap);

    size_t o = 0;
    out[o++] = 22;
    out[o++] = 0x03;
    out[o++] = 0x01;
    out[o++] = (uint8_t)((4 + hs_body) >> 8);
    out[o++] = (uint8_t)((4 + hs_body) & 0xff);

    out[o++] = 1; /* ClientHello */
    out[o++] = (uint8_t)(hs_body >> 16);
    out[o++] = (uint8_t)(hs_body >> 8);
    out[o++] = (uint8_t)(hs_body & 0xff);

    out[o++] = 0x03;
    out[o++] = 0x03; /* TLS 1.2 legacy version */
    memset(out + o, 0x42, 32);
    o += 32;
    out[o++] = 0; /* session_id len */
    out[o++] = 0;
    out[o++] = 2;
    out[o++] = 0x13;
    out[o++] = 0x01; /* TLS_AES_128_GCM_SHA256 */
    out[o++] = 1;
    out[o++] = 0; /* compression null */

    out[o++] = (uint8_t)(exts_len >> 8);
    out[o++] = (uint8_t)(exts_len & 0xff);
    /* SNI extension (0x0000) */
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = (uint8_t)(sni_ext_body >> 8);
    out[o++] = (uint8_t)(sni_ext_body & 0xff);
    size_t list_len = 1 + 2 + slen;
    out[o++] = (uint8_t)(list_len >> 8);
    out[o++] = (uint8_t)(list_len & 0xff);
    out[o++] = 0; /* host_name */
    out[o++] = (uint8_t)(slen >> 8);
    out[o++] = (uint8_t)(slen & 0xff);
    memcpy(out + o, sni, slen);
    o += slen;
    CHECK(o == total);
    return o;
}

static void test_sni_tls_fragment(void)
{
    uint8_t ch[256];
    const char *host = "api.example.com";
    size_t chlen = build_client_hello(ch, sizeof(ch), host);

    size_t soff = 0, slen = 0;
    CHECK(nk_tls_find_sni(ch, chlen, &soff, &slen) == 1);
    CHECK(slen == strlen(host));
    CHECK(memcmp(ch + soff, host, slen) == 0);

    /* Record-level SNI fragmentation over socketpair */
    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    nk_tcp_frag_spec spec;
    memset(&spec, 0, sizeof(spec));
    spec.enabled = 1;
    spec.sni_split_record = 1;
    nk_tcp_frag_state st;
    memset(&st, 0, sizeof(st));
    CHECK(nk_tcp_frag_write(sp[0], &st, &spec, ch, chlen) == (ssize_t)chlen);
    shutdown(sp[0], SHUT_WR);

    uint8_t wire[512];
    size_t wlen = 0;
    for (;;) {
        ssize_t n = recv(sp[1], wire + wlen, sizeof(wire) - wlen, 0);
        if (n <= 0)
            break;
        wlen += (size_t)n;
    }
    close(sp[0]);
    close(sp[1]);

    /* Verify multiple valid TLS handshake records that reassemble to exact ClientHello body */
    uint8_t reasm[256];
    size_t rlen = 0, pos = 0;
    int nrecs = 0;
    while (pos < wlen) {
        CHECK(pos + 5 <= wlen);
        CHECK(wire[pos] == 22 && wire[pos + 1] == 0x03 && wire[pos + 2] == 0x01);
        size_t flen = ((size_t)wire[pos + 3] << 8) | wire[pos + 4];
        CHECK(flen > 0 && pos + 5 + flen <= wlen);
        memcpy(reasm + rlen, wire + pos + 5, flen);
        rlen += flen;
        pos += 5 + flen;
        nrecs++;
    }
    CHECK(nrecs >= 2);
    CHECK(rlen == chlen - 5);
    CHECK(memcmp(reasm, ch + 5, rlen) == 0);
    /* Verify the full SNI string does NOT appear intact inside any single TLS record */
    CHECK(memmem(wire, wlen, host, strlen(host)) == NULL);

    /* Packet-level SNI fragmentation over loopback TCP */
    int lfd = nk_tcp_listen("127.0.0.1", 0, (char[128]){ 0 }, 128);
    CHECK(lfd >= 0);
    struct sockaddr_in sa;
    socklen_t salen = sizeof(sa);
    CHECK(getsockname(lfd, (struct sockaddr *)&sa, &salen) == 0);
    int cfd = nk_tcp_connect("127.0.0.1", ntohs(sa.sin_port), 2000, (char[128]){ 0 }, 128);
    CHECK(cfd >= 0);
    int afd = accept(lfd, NULL, NULL);
    CHECK(afd >= 0);

    memset(&spec, 0, sizeof(spec));
    spec.enabled = 1;
    spec.sni_split_packet = 1;
    spec.fallback_delay_ms = 5;
    memset(&st, 0, sizeof(st));
    CHECK(nk_tcp_frag_write(cfd, &st, &spec, ch, chlen) == (ssize_t)chlen);
    shutdown(cfd, SHUT_WR);

    wlen = 0;
    for (;;) {
        ssize_t n = recv(afd, wire + wlen, sizeof(wire) - wlen, 0);
        if (n <= 0)
            break;
        wlen += (size_t)n;
    }
    CHECK(wlen == chlen && memcmp(wire, ch, chlen) == 0);
    close(afd);
    close(cfd);
    close(lfd);
}

static void test_wg_configs(void)
{
    /* 1. sing-box-extended JSON endpoint with full AWG v1/v1.5/v2/v3 */
    static const char sb_json[] =
        "{"
        "  \"endpoints\": [{"
        "    \"type\": \"wireguard\","
        "    \"tag\": \"awg-ep\","
        "    \"mtu\": 1408,"
        "    \"address\": [\"10.0.0.2/32\", \"fd00::2/128\"],"
        "    \"private_key\": \"QGg8AFRn6qKfTB7cT3FWH1WGx3np+OKzlNuQUrqIBmI=\","
        "    \"peers\": [{"
        "      \"address\": \"1.2.3.4\","
        "      \"port\": 51820,"
        "      \"public_key\": \"3nk7jdnkcL95Fc/z+GCiH7jOovEKhFkLIGPT+U/uLEQ=\","
        "      \"persistent_keepalive_interval\": 25"
        "    }],"
        "    \"amnezia\": {"
        "      \"jc\": 5, \"jmin\": 50, \"jmax\": 500,"
        "      \"s1\": 17, \"s2\": 29, \"s3\": 17, \"s4\": 29,"
        "      \"h1\": \"1000-2000\", \"h2\": 3000, \"h3\": \"4000-4100\", \"h4\": 5000,"
        "      \"i1\": \"<b 0xc700000001><r 8>\","
        "      \"header_protection_key\": \"QGg8AFRn6qKfTB7cT3FWH1WGx3np+OKzlNuQUrqIBmI=\","
        "      \"content_padding_addition\": \"5-31\","
        "      \"random_trailers\": true"
        "    }"
        "  }]"
        "}";
    nk_error err = { 0 };
    nk_config *cfg = nk_config_load_string(sb_json, sizeof(sb_json) - 1, &err);
    CHECK(cfg != NULL && cfg->nprofiles == 1 && cfg->profiles[0].nout == 1);
    const nk_outbound *ob = &cfg->profiles[0].outbounds[0];
    CHECK(ob->network == NK_NET_WG);
    CHECK(strcmp(ob->addr, "1.2.3.4") == 0 && ob->port == 51820);
    CHECK(ob->wg_mtu == 1408 && ob->wg_keepalive == 25);
    CHECK(ob->wg_local_v4 && strcmp(ob->wg_local_v4, "10.0.0.2/32") == 0);
    CHECK(ob->wg_local_v6 && strcmp(ob->wg_local_v6, "fd00::2/128") == 0);
    CHECK(ob->awg.jc == 5 && ob->awg.s1 == 17 && ob->awg.s4 == 29);
    CHECK(ob->awg.h1.lo == 1000 && ob->awg.h1.hi == 2000);
    CHECK(ob->awg.h2.lo == 3000 && ob->awg.h2.hi == 3000);
    CHECK(ob->awg.i_spec[0] != NULL && ob->awg.header_protection_key != NULL);
    CHECK(ob->awg.content_pad.lo == 5 && ob->awg.content_pad.hi == 31);
    CHECK(ob->awg.random_trailers == 1);
    nk_config_free(cfg);

    /* 2. Xray WireGuard JSON outbound + direct TLS fragment */
    static const char xr_json[] =
        "{"
        "  \"outbounds\": ["
        "    {\"protocol\": \"wireguard\", \"tag\": \"warp\","
        "     \"settings\": {"
        "       \"secretKey\": \"QGg8AFRn6qKfTB7cT3FWH1WGx3np+OKzlNuQUrqIBmI=\","
        "       \"address\": [\"172.16.0.2/32\"],"
        "       \"reserved\": [12, 34, 56],"
        "       \"mtu\": 1280,"
        "       \"peers\": [{\"publicKey\": \"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=\", \"endpoint\": \"162.159.192.1:2408\"}]"
        "     }},"
        "    {\"protocol\": \"freedom\", \"tag\": \"direct\", \"tls_fragment\": true, \"tls_fragment_fallback_delay\": \"250ms\"}"
        "  ]"
        "}";
    cfg = nk_config_load_string(xr_json, sizeof(xr_json) - 1, &err);
    CHECK(cfg != NULL && cfg->nprofiles == 1 && cfg->profiles[0].nout == 1);
    ob = &cfg->profiles[0].outbounds[0];
    CHECK(ob->network == NK_NET_WG && ob->port == 2408 && ob->wg_has_reserved == 1);
    CHECK(ob->wg_reserved[0] == 12 && ob->wg_reserved[1] == 34 && ob->wg_reserved[2] == 56);
    CHECK(cfg->profiles[0].direct_frag.enabled == 1);
    CHECK(cfg->profiles[0].direct_frag.sni_split_packet == 1);
    CHECK(cfg->profiles[0].direct_frag.fallback_delay_ms == 250);
    nk_config_free(cfg);

    /* 3. Native AmneziaWG .conf INI file */
    static const char ini[] =
        "[Interface]\n"
        "PrivateKey = QGg8AFRn6qKfTB7cT3FWH1WGx3np+OKzlNuQUrqIBmI=\n"
        "Address = 10.8.1.2/32\n"
        "DNS = 1.1.1.1\n"
        "MTU = 1360\n"
        "Jc = 4\nJmin = 40\nJmax = 70\n"
        "S1 = 15\nS2 = 25\n"
        "H1 = 12345\nH2 = 23456\nH3 = 34567\nH4 = 45678\n"
        "I1 = <b 0xdeadbeef><t>\n"
        "[Peer]\n"
        "PublicKey = 3nk7jdnkcL95Fc/z+GCiH7jOovEKhFkLIGPT+U/uLEQ=\n"
        "Endpoint = 9.8.7.6:443\n"
        "PersistentKeepalive = 20\n";
    cfg = nk_config_load_string(ini, sizeof(ini) - 1, &err);
    CHECK(cfg != NULL && cfg->nprofiles == 1 && cfg->profiles[0].nout == 1);
    ob = &cfg->profiles[0].outbounds[0];
    CHECK(ob->network == NK_NET_WG && strcmp(ob->addr, "9.8.7.6") == 0 && ob->port == 443);
    CHECK(ob->wg_mtu == 1360 && ob->wg_keepalive == 20 && strcmp(ob->wg_dns, "1.1.1.1") == 0);
    CHECK(ob->awg.jc == 4 && ob->awg.s1 == 15 && ob->awg.h1.lo == 12345 && ob->awg.i_spec[0] != NULL);
    nk_config_free(cfg);

    /* 4. awg:// share link */
    static const char uri[] =
        "awg://QGg8AFRn6qKfTB7cT3FWH1WGx3np%2BOKzlNuQUrqIBmI%3D@5.6.7.8:51820"
        "?publickey=3nk7jdnkcL95Fc%2Fz%2BGCiH7jOovEKhFkLIGPT%2BU%2FuLEQ%3D"
        "&address=10.9.0.2/32&jc=3&jmin=10&jmax=50&s1=10&s2=20&h1=111&h4=444#MyAWG";
    cfg = nk_config_load_string(uri, sizeof(uri) - 1, &err);
    CHECK(cfg != NULL && cfg->nprofiles == 1 && cfg->profiles[0].nout == 1);
    ob = &cfg->profiles[0].outbounds[0];
    CHECK(ob->network == NK_NET_WG && strcmp(ob->addr, "5.6.7.8") == 0 && ob->port == 51820);
    CHECK(ob->awg.jc == 3 && ob->awg.s1 == 10 && ob->awg.h4.lo == 444);
    CHECK(strcmp(cfg->profiles[0].remark, "MyAWG") == 0);
    nk_config_free(cfg);
}

int main(void)
{
    int rc = nk_wg_test_self_check();
    CHECK(rc == 0);
    test_wg_configs();
    test_sni_tls_fragment();
    printf("test_wg ok\n");
    return 0;
}
