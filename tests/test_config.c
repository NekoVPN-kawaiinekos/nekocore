/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef NK_HY2
#include "hy2_wire.h"
#endif

static int failures;

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

/* Measure the value as Xray does, independently of the generator's table. */
static size_t tokenish_bytes(const char *token)
{
    size_t bits = 0;
    for (; *token && *token != ' ' && *token != '\r'; token++) {
        char ch = *token;
        CHECK((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9'));
        bits += strchr("012aceiost", ch) ? 5 : strchr("3456789bdfghlmnpruA", ch) ? 6
                                             : strchr("XZ", ch) ? 8 : 7;
    }
    return (bits + 7) / 8;
}

static void check_packet_up(void)
{
    nk_outbound ob = {0};
    ob.addr = "example.com";
    ob.xp_mode = "packet-up";
    ob.up_method = "GET";
    ob.up_placement = "header";
    ob.pad_method = "tokenish";
    ob.pad_obfs = 1;
    nk_xhttp_opts o;
    nk_xhttp_resolve(&ob, &o);
    CHECK(o.post_size == 4096);
    ob.sc_max_post = 24576;
    ob.up_chunk = 4096;
    nk_xhttp_resolve(&ob, &o);
    CHECK(o.post_size == 24576);
    ob.sc_max_post = 1024;
    nk_xhttp_resolve(&ob, &o);
    CHECK(o.post_size == 1024);

    const int targets[] = {1, 100, 1000, 2047};
    for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        o.pad_from = o.pad_to = targets[i];
        char head[4096] = {0}, err[128];
        size_t len = 0;
        CHECK(nk_xhttp_build_stream_one_head(&ob, &o, o.host, head, sizeof(head), &len,
                                            err, sizeof(err)) == 0);
        const char *value = strstr(head, "?x_padding=");
        CHECK(value && tokenish_bytes(value + strlen("?x_padding=")) == (size_t)targets[i]);
    }
}

#if defined(__linux__) && defined(TCP_CONGESTION)
static int runtime_cc(nk_config *cfg, const char *cc, char name[32])
{
    nk_error err = {0};
    nk_run_opts opts = { .tcp_cc = cc };
    nk_runtime *rt = nk_runtime_new(cfg, &opts, &err);
    if (!rt)
        return -1;
    int fd = nk_tcp_listen("127.0.0.1", 0, err.message, sizeof(err.message));
    socklen_t len = 32;
    int rc = fd < 0 ? -1 : getsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, name, &len);
    if (fd >= 0)
        close(fd);
    nk_runtime_free(rt);
    return rc;
}

static void check_runtime_cc_reset(void)
{
    const char *link = "vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?type=tcp";
    nk_error err = {0};
    nk_config *cfg = nk_config_load_string(link, strlen(link), &err);
    CHECK(cfg != NULL);
    if (!cfg)
        return;
    char baseline[32] = {0}, changed[32] = {0}, restored[32] = {0};
    CHECK(runtime_cc(cfg, "auto", baseline) == 0);
    const char *other = !strcmp(baseline, "reno") ? "cubic" : "reno";
    CHECK(runtime_cc(cfg, other, changed) == 0);
    CHECK(runtime_cc(cfg, NULL, restored) == 0);
    CHECK(!strcmp(baseline, restored));
    nk_config_free(cfg);
}
#endif

int main(void)
{
#if defined(__linux__) && defined(TCP_CONGESTION)
    check_runtime_cc_reset();
#endif
    check_packet_up();
    const char *json =
        "[{\"remarks\":\"test profile\","
        "\"inbounds\":[{\"port\":10808,\"listen\":\"127.0.0.1\",\"protocol\":\"socks\"},"
        "{\"port\":10809,\"protocol\":\"http\",\"settings\":{"
        "\"accounts\":[{\"user\":\"alice\",\"pass\":\"test\"}]}}],"
        "\"outbounds\":["
        "{\"tag\":\"tls-out\",\"protocol\":\"vless\","
        "\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
        "\"users\":[{\"id\":\"7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e\",\"flow\":\"\"}]}]},"
        "\"streamSettings\":{\"network\":\"xhttp\",\"security\":\"tls\","
        "\"tlsSettings\":{\"serverName\":\"cdn.example.com\",\"alpn\":[\"h2\"],\"maxVersion\":\"1.2\"},"
        "\"xhttpSettings\":{\"mode\":\"packet-up\",\"host\":\"cdn.example.com\","
        "\"path\":\"/video/chunk/\",\"scMaxEachPostBytes\":\"800-1500\","
        "\"headers\":{\"User-Agent\":\"test\"}}}}]}]";
    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_config *cfg = nk_config_load_string(json, strlen(json), &err);
    CHECK(cfg != NULL);
    if (cfg) {
        CHECK(nk_config_profile_count(cfg) == 1);
        CHECK(nk_config_outbound_count(cfg, 0) == 1);
        const char *tag = nk_config_outbound_tag(cfg, 0, 0);
        CHECK(tag && !strcmp(tag, "tls-out"));
        const char *listen = nk_config_socks_listen(cfg, 0);
        CHECK(listen && !strcmp(listen, "127.0.0.1:10808"));
        nk_profile *p = &cfg->profiles[0];
        CHECK(p->outbounds[0].tls_max12 == 1);
        CHECK(p->ninbounds == 2);
        if (p->ninbounds == 2) {
            CHECK(p->inbounds[1].user && !strcmp(p->inbounds[1].user, "alice"));
            CHECK(p->inbounds[1].pass && !strcmp(p->inbounds[1].pass, "test"));
        }
        nk_config_free(cfg);
    }

    /* base64 subscription with one vless link */
    const char *link =
        "dmxlc3M6Ly83Y2ZkNmY3MS0wMWNiLTQ5M2ItYjdmNi1mNGFhM2YxNWYzOWVAMS4yLjMuNDo0"
        "NDM/ZW5jcnlwdGlvbj1ub25lJnR5cGU9eGh0dHAmcGF0aD0lMkZ0ZXN0JnNlY3VyaXR5PXRs"
        "cyZzbmk9Y2RuLmV4YW1wbGUuY29tI3dlbGNvbWU=";
    memset(&err, 0, sizeof(err));
    nk_config *lcfg = nk_config_load_string(link, strlen(link), &err);
    CHECK(lcfg != NULL);
    if (lcfg) {
        CHECK(nk_config_profile_count(lcfg) == 1);
        CHECK(nk_config_outbound_count(lcfg, 0) == 1);
        const char *tag = nk_config_outbound_tag(lcfg, 0, 0);
        CHECK(tag && !strcmp(tag, "link-0"));
        nk_config_free(lcfg);
    }

#ifdef NK_HY2
    const uint8_t tcp[] = {0, 0x40, 2, 'o', 'k', 0x40, 1, 'x', 'a', 'b'};
    for (size_t i = 0; i < 8; ++i)
        CHECK(!hy2_tcp_reply(tcp, i));
    CHECK(hy2_tcp_reply(tcp, sizeof(tcp)) == 8);
    CHECK(hy2_tcp_reply((const uint8_t *)"\x01", 1) < 0);
    CHECK(hy2_tcp_reply((const uint8_t *)"\0\x48\x01", 3) < 0);
    CHECK(hy2_get_address((const uint8_t *)"\x40\x02x", 3) < 0);
    uint8_t request[HY2_AUTH_CAP];
    CHECK(hy2_tcp_request(request, "a:1") == 72);
    CHECK(request[0] == 0x44 && request[1] == 1 && request[2] == 3);
    char password[1026];
    memset(password, 'a', sizeof(password));
    password[1025] = 0;
    CHECK(!hy2_auth_request(request, password, 0));
    password[1024] = 0;
    size_t written = hy2_auth_request(request, password, 12500000ULL);
    CHECK(written > 1024 && written < sizeof(request));
    uint8_t reply[] = {1, 15, 0, 0, 0x27, 0, ':','s','t','a','t','u','s', 3, '2','3','3'};
    int udp, remote_auto = 0;
    uint64_t remote_rx = 0;
    for (size_t i = 0; i < sizeof(reply); ++i)
        CHECK(!hy2_auth_reply(reply, i, &udp, &remote_rx, &remote_auto));
    CHECK(hy2_auth_reply(reply, sizeof(reply), &udp, &remote_rx, &remote_auto) == 1 && !udp &&
          remote_rx == 0 && !remote_auto);
    reply[16] = '4';
    CHECK(hy2_auth_reply(reply, sizeof(reply), &udp, &remote_rx, &remote_auto) < 0);
    /* Verify hysteria-cc-rx decimal and "auto" reply parsing */
    uint8_t reply_rx[] = {
        1, 39, 0, 0,
        0x27, 0, ':','s','t','a','t','u','s', 3, '2','3','3',
        0x37, 7, 'h','y','s','t','e','r','i','a','-','c','c','-','r','x', 7, '2','5','0','0','0','0','0'
    };
    CHECK(hy2_auth_reply(reply_rx, sizeof(reply_rx), &udp, &remote_rx, &remote_auto) == 1 &&
          remote_rx == 2500000ULL && !remote_auto);
    uint8_t reply_auto[] = {
        1, 36, 0, 0,
        0x27, 0, ':','s','t','a','t','u','s', 3, '2','3','3',
        0x37, 7, 'h','y','s','t','e','r','i','a','-','c','c','-','r','x', 4, 'a','u','t','o'
    };
    CHECK(hy2_auth_reply(reply_auto, sizeof(reply_auto), &udp, &remote_rx, &remote_auto) == 1 &&
          remote_rx == 0 && remote_auto == 1);
#endif
    const char *hy2 =
        "hy2://p+ass%3Aword@[::1]:8443/?sni=host.test&up=50mbps&down=100mbps&congestion=brutal#Test\n"
        "hysteria2://test@localhost?upmbps=20&downmbps=40&congestion=force-brutal\n"
        "hy2://bad%00pass@localhost\n"
        "hy2://bad@localhost:443,444\n"
        "hy2://bad@localhost?obfs=salamander\n"
        "hy2://bad@localhost?pinSHA256=invalid\n"
        "hy2://bad@localhost?insecure=1\n"
        "hy2://bad@localhost?congestion=force-brutal\n"
        "hy2://bad@localhost?up=100kbps\n";
    lcfg = nk_config_load_string(hy2, strlen(hy2), &err);
    CHECK(lcfg != NULL);
    if (lcfg) {
#ifdef NK_HY2
        CHECK(nk_config_outbound_count(lcfg, 0) == 2);
        if (nk_config_outbound_count(lcfg, 0) == 2) {
            nk_outbound *out = lcfg->profiles[0].outbounds;
            CHECK(out->network == NK_NET_HY2 && out->security == NK_SEC_TLS);
            CHECK(!strcmp(out->auth, "p+ass:word") && !strcmp(out->sni, "host.test"));
            CHECK(!strcmp(out->addr, "::1") && out->port == 8443);
            CHECK(out->hy2_up_bps == 6250000ULL && out->hy2_down_bps == 12500000ULL);
            CHECK(out->hy2_congestion && !strcmp(out->hy2_congestion, "brutal"));
            CHECK(out[1].port == 443);
            CHECK(out[1].hy2_up_bps == 2500000ULL && out[1].hy2_down_bps == 5000000ULL);
            CHECK(out[1].hy2_congestion && !strcmp(out[1].hy2_congestion, "force-brutal"));
        }
#else
        CHECK(nk_config_outbound_count(lcfg, 0) == 0);
#endif
        nk_config_free(lcfg);
    }

    const char *hy2_json =
        "{\"outbounds\":[{\"tag\":\"hy2-brutal\",\"protocol\":\"hysteria\","
        "\"settings\":{\"address\":\"1.2.3.4\",\"port\":443,\"version\":2},"
        "\"streamSettings\":{\"network\":\"hysteria\",\"security\":\"tls\","
        "\"hysteriaSettings\":{\"version\":2,\"auth\":\"secret\"},"
        "\"finalmask\":{\"quicParams\":{\"congestion\":\"brutal\",\"brutalUp\":\"40 mbps\","
        "\"brutalDown\":\"80 mbps\",\"brutalDisableLossCompensation\":true}},"
        "\"tlsSettings\":{\"serverName\":\"hy2.example.com\"}}}]}";
    lcfg = nk_config_load_string(hy2_json, strlen(hy2_json), &err);
#ifdef NK_HY2
    CHECK(lcfg != NULL);
    if (lcfg) {
        CHECK(nk_config_outbound_count(lcfg, 0) == 1);
        nk_outbound *out = lcfg->profiles[0].outbounds;
        CHECK(out->hy2_up_bps == 5000000ULL && out->hy2_down_bps == 10000000ULL);
        CHECK(out->hy2_brutal_no_loss_comp == 1);
        CHECK(out->hy2_congestion && !strcmp(out->hy2_congestion, "brutal"));
        nk_config_free(lcfg);
    }
#else
    if (lcfg)
        nk_config_free(lcfg);
#endif

    char host[256];
    int port;
    CHECK(nk_parse_hostport("[2001:db8::1]:8443", host, &port, 443) == 0);
    CHECK(!strcmp(host, "2001:db8::1") && port == 8443);
    CHECK(nk_parse_hostport("::1", host, &port, 8080) == 0);
    CHECK(!strcmp(host, "::1") && port == 8080);
    CHECK(nk_parse_hostport("[::1]", host, &port, 443) == 0 && port == 443);
    CHECK(nk_parse_hostport("[::1]x:777", host, &port, 80) < 0);
    CHECK(nk_parse_hostport("[::1]:65536", host, &port, 80) < 0);
    CHECK(nk_parse_hostport("[invalid]", host, &port, 80) < 0);
    CHECK(nk_parse_hostport("localhost:81", host, &port, 80) == 0 && port == 81);

    /* XHTTP extended methods, outer+extra header merge, xmux, downloadSettings,
     * tokenish/query padding, merged Cookie header */
    const char *xjson =
        "{\"outbounds\":[{\"tag\":\"x1\",\"protocol\":\"vless\","
        "\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
        "\"users\":[{\"id\":\"7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e\",\"flow\":\"\"}]}]},"
        "\"streamSettings\":{\"network\":\"xhttp\",\"security\":\"tls\","
        "\"tlsSettings\":{\"serverName\":\"cdn.example.com\",\"alpn\":[\"h2\"],\"maxVersion\":\"1.2\"},"
        "\"xhttpSettings\":{\"mode\":\"auto\",\"host\":\"cdn.example.com\",\"path\":\"/api/v1\","
        "\"headers\":{\"X-Outer\":\"one\",\"User-Agent\":\"outer-ua\",\"Cookie\":\"a=1\"},"
        "\"uplinkHTTPMethod\":\"PUT\",\"downlinkHTTPMethod\":\"PATCH\","
        "\"scMinPostsIntervalMs\":\"5-15\",\"sessionPlacement\":\"header\",\"sessionKey\":\"X-Sid\","
        "\"xPaddingMethod\":\"tokenish\",\"xPaddingObfsMode\":true,"
        "\"xPaddingPlacement\":\"query\",\"xPaddingKey\":\"_dc\",\"xPaddingBytes\":\"16-16\","
        "\"extra\":{\"headers\":{\"User-Agent\":\"inner-ua\",\"X-Inner\":\"two\",\"Cookie\":\"b=2\"},"
        "\"xmux\":{\"hKeepAlivePeriod\":15,\"hMaxRequestTimes\":\"400-800\",\"hMaxReusableSecs\":\"60-120\"},"
        "\"downloadSettings\":{\"address\":\"5.6.7.8\",\"port\":8443,\"network\":\"xhttp\",\"security\":\"tls\","
        "\"sockopt\":{\"tls_fragment\":\"record\"},"
        "\"tlsSettings\":{\"serverName\":\"dl.example.com\",\"alpn\":[\"h2\"]},"
        "\"xhttpSettings\":{\"host\":\"dl.example.com\",\"path\":\"/dl\",\"headers\":{\"X-Dl\":\"ok\"}}}}}}}]}";
    memset(&err, 0, sizeof(err));
    nk_config *xcfg = nk_config_load_string(xjson, strlen(xjson), &err);
    CHECK(xcfg != NULL);
    if (xcfg) {
        CHECK(nk_config_outbound_count(xcfg, 0) == 1);
        nk_outbound *ob = &xcfg->profiles[0].outbounds[0];
        CHECK(ob->up_method && !strcmp(ob->up_method, "PUT"));
        CHECK(ob->down_method && !strcmp(ob->down_method, "PATCH"));
        CHECK(ob->sc_min_ms == 5 && ob->sc_min_ms_to == 15);
        CHECK(ob->xmux_keepalive_sec == 15);
        CHECK(ob->xmux_max_req_from == 400 && ob->xmux_max_req_to == 800);
        CHECK(ob->xmux_max_sec_from == 60 && ob->xmux_max_sec_to == 120);
        CHECK(ob->sess_placement && !strcmp(ob->sess_placement, "header"));
        CHECK(ob->sess_key && !strcmp(ob->sess_key, "X-Sid"));
        CHECK(ob->nheaders == 4);
        int saw_outer = 0, saw_inner = 0, saw_ua_inner = 0, saw_cookie_inner = 0;
        for (size_t i = 0; i < ob->nheaders; i++) {
            if (!strcmp(ob->headers[i].key, "X-Outer") && !strcmp(ob->headers[i].value, "one"))
                saw_outer = 1;
            if (!strcmp(ob->headers[i].key, "X-Inner") && !strcmp(ob->headers[i].value, "two"))
                saw_inner = 1;
            if (!strcasecmp(ob->headers[i].key, "User-Agent") &&
                !strcmp(ob->headers[i].value, "inner-ua"))
                saw_ua_inner = 1;
            if (!strcasecmp(ob->headers[i].key, "Cookie") && !strcmp(ob->headers[i].value, "b=2"))
                saw_cookie_inner = 1;
        }
        CHECK(saw_outer && saw_inner && saw_ua_inner && saw_cookie_inner);
        CHECK(ob->separate_download == 1 && ob->dl_ob != NULL);
        if (ob->dl_ob) {
            CHECK(!strcmp(ob->dl_ob->addr, "5.6.7.8") && ob->dl_ob->port == 8443);
            CHECK(ob->dl_ob->security == NK_SEC_TLS && ob->dl_ob->sni &&
                  !strcmp(ob->dl_ob->sni, "dl.example.com"));
            CHECK(ob->dl_ob->xp_path && !strcmp(ob->dl_ob->xp_path, "/dl"));
            CHECK(ob->dl_ob->tcp_frag.enabled && ob->dl_ob->tcp_frag.sni_split_record &&
                  !ob->dl_ob->tcp_frag.sni_split_packet && !ob->tcp_frag.enabled);
            CHECK(ob->dl_ob->nheaders == 1 && !strcmp(ob->dl_ob->headers[0].key, "X-Dl"));
        }
        nk_xhttp_opts opts;
        nk_xhttp_resolve(ob, &opts);
        CHECK(opts.mode == NK_MODE_STREAM_UP);
        CHECK(!strcmp(opts.method, "PUT"));
        CHECK(!strcmp(opts.down_method, "PATCH"));
        CHECK(opts.min_interval_ms == 5 && opts.min_interval_to == 15);
        char headbuf[4096], herr[128];
        size_t hlen = 0;
        CHECK(nk_xhttp_build_stream_one_head(ob, &opts, opts.host, headbuf, sizeof(headbuf), &hlen,
                                             herr, sizeof(herr)) == 0);
        headbuf[hlen < sizeof(headbuf) ? hlen : sizeof(headbuf) - 1] = '\0';
        CHECK(strncmp(headbuf, "PUT /api/v1/?_dc=", 17) == 0);
        CHECK(tokenish_bytes(headbuf + 17) == 16);
        CHECK(strstr(headbuf, "XXXXXXXXXXXXXXXX") == NULL);
        CHECK(strstr(headbuf, "X-Outer: one\r\n") != NULL);
        CHECK(strstr(headbuf, "X-Inner: two\r\n") != NULL);
        CHECK(strstr(headbuf, "User-Agent: inner-ua\r\n") != NULL);
        CHECK(strstr(headbuf, "Cookie: b=2\r\n") != NULL);
        nk_config_free(xcfg);
    }

    /* DELETE method defaults to header data placement; cookie padding merges with custom Cookie */
    const char *djson =
        "{\"outbounds\":[{\"tag\":\"x2\",\"protocol\":\"vless\","
        "\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
        "\"users\":[{\"id\":\"7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e\",\"flow\":\"\"}]}]},"
        "\"streamSettings\":{\"network\":\"xhttp\",\"security\":\"tls\","
        "\"tlsSettings\":{\"serverName\":\"cdn.example.com\"},"
        "\"xhttpSettings\":{\"mode\":\"packet-up\",\"uplinkHTTPMethod\":\"DELETE\","
        "\"xPaddingObfsMode\":true,\"xPaddingPlacement\":\"cookie\",\"xPaddingKey\":\"_p\","
        "\"xPaddingBytes\":\"8-8\",\"headers\":{\"Cookie\":\"sid=abc\"}}}}]}";
    memset(&err, 0, sizeof(err));
    nk_config *dcfg = nk_config_load_string(djson, strlen(djson), &err);
    CHECK(dcfg != NULL);
    if (dcfg) {
        nk_outbound *ob = &dcfg->profiles[0].outbounds[0];
        nk_xhttp_opts opts;
        nk_xhttp_resolve(ob, &opts);
        CHECK(opts.mode == NK_MODE_PACKET_UP);
        CHECK(!strcmp(opts.method, "DELETE"));
        CHECK(opts.data_in_header == 1 && !opts.data_in_cookie && !opts.data_in_query);
        char headbuf[4096], herr[128];
        size_t hlen = 0;
        CHECK(nk_xhttp_build_stream_one_head(ob, &opts, opts.host, headbuf, sizeof(headbuf), &hlen,
                                             herr, sizeof(herr)) == 0);
        headbuf[hlen < sizeof(headbuf) ? hlen : sizeof(headbuf) - 1] = '\0';
        const char *c1 = strstr(headbuf, "Cookie: ");
        CHECK(c1 != NULL && strstr(c1 + 8, "Cookie: ") == NULL);
        CHECK(strstr(headbuf, "Cookie: sid=abc; _p=XXXXXXXX\r\n") != NULL);
        nk_config_free(dcfg);
    }

    /* Invalid HTTP method (CRLF injection) must be ignored and default to POST */
    const char *bad_method =
        "{\"outbounds\":[{\"tag\":\"bad\",\"protocol\":\"vless\","
        "\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
        "\"users\":[{\"id\":\"7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e\",\"flow\":\"\"}]}]},"
        "\"streamSettings\":{\"network\":\"xhttp\",\"security\":\"tls\","
        "\"xhttpSettings\":{\"uplinkHTTPMethod\":\"POST\\r\\nX-Bad: 1\"}}}]}";
    memset(&err, 0, sizeof(err));
    nk_config *bcfg = nk_config_load_string(bad_method, strlen(bad_method), &err);
    CHECK(bcfg != NULL && nk_config_outbound_count(bcfg, 0) == 1);
    if (bcfg) {
        nk_outbound *ob = &bcfg->profiles[0].outbounds[0];
        nk_xhttp_opts opts;
        nk_xhttp_resolve(ob, &opts);
        CHECK(ob->up_method == NULL && !strcmp(opts.method, "POST"));
        nk_config_free(bcfg);
    }

    /* RFC 7693 BLAKE2b-256 test vectors */
    {
        static const uint8_t want_empty[32] = {
            0x0e, 0x57, 0x51, 0xc0, 0x26, 0xe5, 0x43, 0xb2, 0xe8, 0xab, 0x2e, 0xb0, 0x60, 0x99,
            0xda, 0xa1, 0xd1, 0xe5, 0xdf, 0x47, 0x77, 0x8f, 0x77, 0x87, 0xfa, 0xab, 0x45, 0xcd,
            0xf1, 0x2f, 0xe3, 0xa8
        };
        static const uint8_t want_abc[32] = {
            0xbd, 0xdd, 0x81, 0x3c, 0x63, 0x42, 0x39, 0x72, 0x31, 0x71, 0xef, 0x3f, 0xee, 0x98,
            0x57, 0x9b, 0x94, 0x96, 0x4e, 0x3b, 0xb1, 0xcb, 0x3e, 0x42, 0x72, 0x62, 0xc8, 0xc0,
            0x68, 0xd5, 0x23, 0x19
        };
        uint8_t digest[32];
        nk_blake2b256("", 0, digest);
        CHECK(memcmp(digest, want_empty, 32) == 0);
        nk_blake2b256("abc", 3, digest);
        CHECK(memcmp(digest, want_abc, 32) == 0);
    }

    /* Chained UDP finalmask roundtrip: salamander + mkcp-original + mkcp-aes128gcm + headers */
    {
        nk_udp_mask_spec specs[8];
        memset(specs, 0, sizeof(specs));
        specs[0].type = NK_UDP_MASK_SALAMANDER;
        specs[0].password = (char *)"salamander-secret";
        specs[1].type = NK_UDP_MASK_MKCP_ORIG;
        specs[2].type = NK_UDP_MASK_MKCP_AES128GCM;
        specs[2].password = (char *)"gcm-seed";
        specs[3].type = NK_UDP_MASK_HEADER_DNS;
        specs[3].domain = (char *)"dns.example.com";
        specs[4].type = NK_UDP_MASK_HEADER_DTLS;
        specs[5].type = NK_UDP_MASK_HEADER_SRTP;
        specs[6].type = NK_UDP_MASK_HEADER_UTP;
        specs[7].type = NK_UDP_MASK_HEADER_WG;

        nk_udpmask *m = nk_udpmask_new(specs, 8);
        CHECK(m != NULL);
        if (m) {
            const uint8_t plain[] = "hello QUIC finalmask world!";
            uint8_t wire[512], dec[512];
            ssize_t wlen = nk_udpmask_encode(m, plain, sizeof(plain), wire, sizeof(wire));
            CHECK(wlen > (ssize_t)sizeof(plain));
            CHECK((size_t)wlen == sizeof(plain) + nk_udpmask_overhead(m));
            ssize_t dlen = nk_udpmask_decode(m, wire, (size_t)wlen, dec, sizeof(dec));
            CHECK(dlen == (ssize_t)sizeof(plain) && memcmp(dec, plain, sizeof(plain)) == 0);
            wire[wlen - 1] ^= 0xff;
            CHECK(nk_udpmask_decode(m, wire, (size_t)wlen, dec, sizeof(dec)) < 0);
            nk_udpmask_free(m);
        }
        nk_udp_mask_spec bad_sal = { 0 };
        bad_sal.type = NK_UDP_MASK_SALAMANDER;
        bad_sal.password = (char *)"123";
        CHECK(nk_udpmask_new(&bad_sal, 1) == NULL);
    }

    /* TCP fragment finalmask (tlshello) */
    {
        int pair[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
        uint8_t hello[5 + 30];
        hello[0] = 22;
        hello[1] = 3;
        hello[2] = 1;
        hello[3] = 0;
        hello[4] = 30;
        for (int i = 0; i < 30; i++)
            hello[5 + i] = (uint8_t)(i + 1);
        nk_tcp_frag_spec fspec = { 0 };
        fspec.enabled = 1;
        fspec.tlshello = 1;
        fspec.len_from = 7;
        fspec.len_to = 7;
        nk_tcp_frag_state fst = { 0 };
        CHECK(nk_tcp_frag_write(pair[0], &fst, &fspec, hello, sizeof(hello)) ==
              (ssize_t)sizeof(hello));
        close(pair[0]);
        uint8_t reasm[64];
        size_t rpos = 0;
        int records = 0;
        for (;;) {
            uint8_t rh[5];
            if (nk_read_full(pair[1], rh, 5) != 0)
                break;
            CHECK(rh[0] == 22 && rh[1] == 3 && rh[2] == 1);
            size_t rl = ((size_t)rh[3] << 8) | rh[4];
            CHECK(rl > 0 && rpos + rl <= sizeof(reasm));
            CHECK(nk_read_full(pair[1], reasm + rpos, rl) == 0);
            rpos += rl;
            records++;
        }
        close(pair[1]);
        CHECK(records == 5 && rpos == 30 && memcmp(reasm, hello + 5, 30) == 0);
    }

    /* WS, HTTPUpgrade, gRPC, and TCP fragment config parsing */
    {
        const char *transports =
            "{\"outbounds\":["
            "{\"tag\":\"ws-out\",\"protocol\":\"vless\","
            "\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
            "\"users\":[{\"id\":\"7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e\"}]}]},"
            "\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\","
            "\"tlsSettings\":{\"serverName\":\"ws.example.com\"},"
            "\"wsSettings\":{\"path\":\"/ws?ed=2048\",\"host\":\"\",\"headers\":{\"Host\":\"cdn.ws.test\",\"X-Test\":\"1\"}},"
            "\"finalmask\":{\"tcp\":[{\"type\":\"fragment\",\"settings\":{\"packets\":\"tlshello\",\"length\":\"10-20\",\"delay\":\"0-0\"}}]}}},"
            "{\"tag\":\"hu-out\",\"protocol\":\"vless\","
            "\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
            "\"users\":[{\"id\":\"7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e\"}]}]},"
            "\"streamSettings\":{\"network\":\"httpupgrade\",\"security\":\"tls\","
            "\"httpupgradeSettings\":{\"path\":\"/up\",\"host\":\"hu.example.com\"}}},"
            "{\"tag\":\"grpc-out\",\"protocol\":\"vless\","
            "\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
            "\"users\":[{\"id\":\"7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e\"}]}]},"
            "\"streamSettings\":{\"network\":\"grpc\",\"security\":\"tls\","
            "\"grpcSettings\":{\"serviceName\":\"mygun\",\"authority\":\"g.example.com\",\"multiMode\":true}}}"
            "]}";
        memset(&err, 0, sizeof(err));
        nk_config *tcfg = nk_config_load_string(transports, strlen(transports), &err);
        CHECK(tcfg != NULL && nk_config_outbound_count(tcfg, 0) == 3);
        if (tcfg && nk_config_outbound_count(tcfg, 0) == 3) {
            nk_outbound *ws = &tcfg->profiles[0].outbounds[0];
            nk_outbound *hu = &tcfg->profiles[0].outbounds[1];
            nk_outbound *gr = &tcfg->profiles[0].outbounds[2];
            CHECK(ws->network == NK_NET_WS && !strcmp(ws->xp_host, "cdn.ws.test") &&
                  !strcmp(ws->xp_path, "/ws?ed=2048"));
            CHECK(ws->tcp_frag.enabled && ws->tcp_frag.tlshello && ws->tcp_frag.len_from == 10 &&
                  ws->tcp_frag.len_to == 20);
            CHECK(hu->network == NK_NET_HTTPUPGRADE && !strcmp(hu->xp_host, "hu.example.com") &&
                  !strcmp(hu->xp_path, "/up"));
            CHECK(gr->network == NK_NET_GRPC && !strcmp(gr->grpc_service, "mygun") &&
                  !strcmp(gr->grpc_authority, "g.example.com") && gr->grpc_multi == 1);
            nk_config_free(tcfg);
        }
    }

    /* Share links for ws, httpupgrade, grpc */
    {
        const char *vlinks =
            "vless://7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e@1.2.3.4:443?type=ws&security=tls&host=ws.test&path=%2Fchat#WS\n"
            "vless://7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e@1.2.3.4:443?type=httpupgrade&security=tls&host=hu.test&path=%2Fup#HU\n"
            "vless://7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e@1.2.3.4:443?type=grpc&security=tls&serviceName=svc&mode=multi#GRPC\n";
        memset(&err, 0, sizeof(err));
        nk_config *vcfg = nk_config_load_string(vlinks, strlen(vlinks), &err);
        CHECK(vcfg != NULL && nk_config_outbound_count(vcfg, 0) == 3);
        if (vcfg && nk_config_outbound_count(vcfg, 0) == 3) {
            CHECK(vcfg->profiles[0].outbounds[0].network == NK_NET_WS);
            CHECK(vcfg->profiles[0].outbounds[1].network == NK_NET_HTTPUPGRADE);
            CHECK(vcfg->profiles[0].outbounds[2].network == NK_NET_GRPC &&
                  vcfg->profiles[0].outbounds[2].grpc_multi == 1 &&
                  !strcmp(vcfg->profiles[0].outbounds[2].grpc_service, "svc"));
            nk_config_free(vcfg);
        }
    }

#ifdef NK_HY2
    /* Hysteria 2 Salamander obfs & finalmask.udp parsing */
    {
        const char *hsal =
            "hy2://pass@1.2.3.4:443/?obfs=salamander&obfs-password=mysecret&sni=hy.test#Sal\n"
            "hy2://pass@1.2.3.4:443/?obfs=salamander&obfs-password=123#TooShort\n";
        memset(&err, 0, sizeof(err));
        nk_config *hcfg = nk_config_load_string(hsal, strlen(hsal), &err);
        CHECK(hcfg != NULL && nk_config_outbound_count(hcfg, 0) == 1);
        if (hcfg && nk_config_outbound_count(hcfg, 0) == 1) {
            nk_outbound *ob = &hcfg->profiles[0].outbounds[0];
            CHECK(ob->nudp_masks == 1 && ob->udp_masks[0].type == NK_UDP_MASK_SALAMANDER &&
                  !strcmp(ob->udp_masks[0].password, "mysecret"));
            nk_config_free(hcfg);
        }
        const char *hjson =
            "{\"outbounds\":[{\"tag\":\"hy-fm\",\"protocol\":\"hysteria\","
            "\"settings\":{\"version\":2,\"address\":\"1.2.3.4\",\"port\":443},"
            "\"streamSettings\":{\"network\":\"hysteria\",\"security\":\"tls\","
            "\"hysteriaSettings\":{\"version\":2,\"auth\":\"secret\"},"
            "\"tlsSettings\":{\"serverName\":\"hy.test\"},"
            "\"finalmask\":{\"udp\":["
            "{\"type\":\"salamander\",\"settings\":{\"password\":\"salamander-pw\"}},"
            "{\"type\":\"mkcp-legacy\",\"settings\":{\"header\":\"dns\",\"value\":\"cdn.test\"}},"
            "{\"type\":\"noise\",\"settings\":{\"noise\":[{\"rand\":\"16-32\",\"delay\":\"0-0\"}]}}"
            "]}}}]}";
        memset(&err, 0, sizeof(err));
        nk_config *jcfg = nk_config_load_string(hjson, strlen(hjson), &err);
        CHECK(jcfg != NULL && nk_config_outbound_count(jcfg, 0) == 1);
        if (jcfg && nk_config_outbound_count(jcfg, 0) == 1) {
            nk_outbound *ob = &jcfg->profiles[0].outbounds[0];
            CHECK(ob->nudp_masks == 3 && ob->udp_masks[0].type == NK_UDP_MASK_SALAMANDER &&
                  ob->udp_masks[1].type == NK_UDP_MASK_HEADER_DNS &&
                  ob->udp_masks[2].type == NK_UDP_MASK_NOISE && ob->udp_masks[2].nnoise == 1);
            nk_config_free(jcfg);
        }
    }
#endif

    /* Reject unknown transports and unsupported wire formats even in a mixed list. */
    {
#define LINK_BASE "vless://11111111-1111-4111-8111-111111111111@localhost:443?"
#define LINK_TCP LINK_BASE "type="
        const char *links =
            LINK_TCP "bogus&security=none\n"
            LINK_TCP "tcp&security=xtls\n"
            LINK_TCP "tcp&security=tls&flow=xtls-rprx-direct\n"
            LINK_TCP "tcp&security=none&flow=xtls-rprx-vision\n"
            LINK_TCP "xhttp&security=tls&flow=xtls-rprx-vision\n"
            LINK_TCP "tcp&security=tls&encryption=unknown\n"
            LINK_TCP "raw&headerType=http\n"
            LINK_TCP "raw&security=tls&sni=localhost&alpn=h2%2Chttp%2F1.1\n"
            LINK_TCP "tcp&headerType=none&security=none\n"
            LINK_TCP "splithttp&path=%2Fedge\n"
            LINK_TCP "websocket&security=tls\n"
            LINK_TCP "tcp&security=tls&flow=xtls-rprx-vision&sni=localhost\n"
            LINK_TCP "tcp&security=reality&flow=xtls-rprx-vision-udp443&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
            LINK_BASE "security=tls&flow=xtls-rprx-vision&headerType=http\n"
            LINK_BASE "security=none&flow=xtls-rprx-vision\n"
            LINK_BASE "security=tls&flow=xtls-rprx-vision\n"
            LINK_BASE "security=tls&path=%2Flegacy\n";
#undef LINK_TCP
#undef LINK_BASE
        nk_config *c = nk_config_load_string(links, strlen(links), &err);
        CHECK(c && nk_config_outbound_count(c, 0) == 8);
        if (c && nk_config_outbound_count(c, 0) == 8) {
            nk_outbound *out = c->profiles[0].outbounds;
            CHECK(out[0].network == NK_NET_TCP && out[0].security == NK_SEC_TLS &&
                  out[0].alpn && !strcmp(out[0].alpn, "h2,http/1.1"));
            CHECK(out[1].network == NK_NET_TCP && out[1].security == NK_SEC_NONE);
            CHECK(out[2].network == NK_NET_XHTTP && !strcmp(out[2].xp_path, "/edge"));
            CHECK(out[3].network == NK_NET_WS);
            CHECK(out[4].network == NK_NET_TCP && out[4].security == NK_SEC_TLS &&
                  out[4].flow && !strcmp(out[4].flow, "xtls-rprx-vision"));
            CHECK(out[5].network == NK_NET_TCP && out[5].security == NK_SEC_REALITY &&
                  out[5].flow && !strcmp(out[5].flow, "xtls-rprx-vision-udp443"));
            CHECK(out[6].network == NK_NET_TCP && nk_vision_is_flow(out[6].flow));
            CHECK(out[7].network == NK_NET_XHTTP && !strcmp(out[7].xp_path, "/legacy"));
        }
        nk_config_free(c);
    }

    {
        const char *streams[] = {
            "{\"network\":\"raw\",\"security\":\"tls\","
                "\"sockopt\":{\"tls_fragment\":\"segment\",\"tls_fragment_fallback_delay\":\"9999999999999999m\"}}",
            "{\"network\":\"splithttp\",\"splithttpSettings\":{\"path\":\"/edge\"}}",
            "{\"network\":\"tcp\",\"rawSettings\":{\"header\":{\"type\":\"http\"}}}",
            "{\"network\":\"raw\",\"tcpSettings\":{\"header\":{\"type\":12}}}",
            "{\"network\":\"tcp\",\"security\":\"unknown\"}",
            "{\"network\":\"unknown\"}",
            "{\"network\":\"xhttp\",\"xhttpSettings\":{\"downloadSettings\":{\"port\":70000}}}",
            "{\"network\":\"xhttp\",\"xhttpSettings\":{\"downloadSettings\":{\"network\":\"ws\"}}}",
        };
        for (size_t i = 0; i < sizeof(streams) / sizeof(*streams); i++) {
            char text[512];
            int n = snprintf(text, sizeof(text),
                "{\"outbounds\":[{\"protocol\":\"vless\",\"settings\":{\"vnext\":[{"
                "\"address\":\"localhost\",\"users\":[{\"id\":\"11111111-1111-4111-8111-111111111111\"}]}]},"
                "\"streamSettings\":%s}]}", streams[i]);
            CHECK(n > 0 && (size_t)n < sizeof(text));
            nk_config *c = nk_config_load_string(text, strlen(text), &err);
            CHECK(c && nk_config_outbound_count(c, 0) == (i < 2));
            if (c && nk_config_outbound_count(c, 0)) {
                nk_outbound *out = c->profiles[0].outbounds;
                if (i == 0) {
                    CHECK(out->network == NK_NET_TCP && out->tcp_frag.sni_split_packet &&
                          out->tcp_frag.fallback_delay_ms == 500);
                } else if (i == 1) {
                    CHECK(out->network == NK_NET_XHTTP && !strcmp(out->xp_path, "/edge"));
                }
            }
            nk_config_free(c);
        }
    }

    /* Regression checks: type confusion, missing fields, CRLF, NULL err, port bounds */
    {
        const char *bad_outs = "{\"outbounds\":{\"a\":1}}";
        nk_config *c = nk_config_load_string(bad_outs, strlen(bad_outs), NULL);
        CHECK(c != NULL && nk_config_outbound_count(c, 0) == 0);
        nk_config_free(c);

        CHECK(nk_config_load_string(NULL, 0, &err) == NULL);
        CHECK(nk_config_load_string("not-a-valid-config!!!", 21, NULL) == NULL);

        const char *bad_links =
            "vless://@1.2.3.4:443?type=xhttp#NoUUID\n"
            "vless://7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e@:443?type=xhttp#NoHost\n"
            "vless://7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e@1.2.3.4:443?type=xhttp&host=bad%0d%0aX:1#CRLF\n";
        c = nk_config_load_string(bad_links, strlen(bad_links), &err);
        CHECK(c != NULL && nk_config_outbound_count(c, 0) == 0);
        nk_config_free(c);

        const char *bad_port =
            "{\"inbounds\":[{\"port\":70000,\"protocol\":\"socks\"}],"
            "\"outbounds\":[{\"tag\":\"bad\",\"protocol\":\"vless\","
            "\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":70000,"
            "\"users\":[{\"id\":\"7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e\"}]}]}}]}";
        c = nk_config_load_string(bad_port, strlen(bad_port), &err);
        CHECK(c != NULL && c->profiles[0].ninbounds == 0 && nk_config_outbound_count(c, 0) == 0);
        nk_config_free(c);
    }

    /* Congestion control config parsing and socket helpers */
    {
        CHECK(nk_tcp_cc_valid("auto") == 1);
        CHECK(nk_tcp_cc_valid("bbr") == 1);
        CHECK(nk_tcp_cc_valid("bbr2") == 1);
        CHECK(nk_tcp_cc_valid("cubic") == 1);
        CHECK(nk_tcp_cc_valid("reno") == 1);
        CHECK(nk_tcp_cc_valid("default") == 1);
        CHECK(nk_tcp_cc_valid("") == 0);
        CHECK(nk_tcp_cc_valid(NULL) == 0);
        CHECK(nk_tcp_cc_valid("bad algo") == 0);
        CHECK(nk_tcp_cc_valid("this_name_is_too_long_16") == 0);

        const char *cc_json =
            "{\"outbounds\":[{\"tag\":\"v-cc\",\"protocol\":\"vless\","
            "\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
            "\"users\":[{\"id\":\"7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e\"}]}]},"
            "\"streamSettings\":{\"network\":\"tcp\",\"security\":\"none\","
            "\"sockopt\":{\"tcpCongestion\":\"bbr\"}}}]}";
        nk_config *c = nk_config_load_string(cc_json, strlen(cc_json), &err);
        CHECK(c != NULL && nk_config_outbound_count(c, 0) == 1);
        if (c && nk_config_outbound_count(c, 0) == 1) {
            CHECK(c->profiles[0].outbounds[0].tcp_cc &&
                  !strcmp(c->profiles[0].outbounds[0].tcp_cc, "bbr"));
        }
        nk_config_free(c);

#ifdef NK_HY2
        const char *hy_cc =
            "hy2://pass@1.2.3.4:443/?sni=hy.test&congestion=cubic#HyCubic\n";
        c = nk_config_load_string(hy_cc, strlen(hy_cc), &err);
        CHECK(c != NULL && nk_config_outbound_count(c, 0) == 1);
        if (c && nk_config_outbound_count(c, 0) == 1) {
            CHECK(c->profiles[0].outbounds[0].hy2_congestion &&
                  !strcmp(c->profiles[0].outbounds[0].hy2_congestion, "cubic"));
        }
        nk_config_free(c);

        const char *hy_json_cc =
            "{\"outbounds\":[{\"tag\":\"hy-cc\",\"protocol\":\"hysteria\","
            "\"settings\":{\"version\":2,\"address\":\"1.2.3.4\",\"port\":443,\"ports\":\"25000-25010\"},"
            "\"streamSettings\":{\"network\":\"hysteria\",\"security\":\"tls\","
            "\"hysteriaSettings\":{\"version\":2,\"auth\":\"secret\",\"hopInterval\":\"1m\"},"
            "\"tlsSettings\":{\"serverName\":\"hy.test\"},"
            "\"finalmask\":{\"quicParams\":{\"congestion\":\"reno\"}}}}]}";
        c = nk_config_load_string(hy_json_cc, strlen(hy_json_cc), &err);
        CHECK(c != NULL && nk_config_outbound_count(c, 0) == 1);
        if (c && nk_config_outbound_count(c, 0) == 1) {
            nk_outbound *ob = &c->profiles[0].outbounds[0];
            CHECK(ob->hy2_congestion && !strcmp(ob->hy2_congestion, "reno"));
            CHECK(ob->nhy2_ports == 1 && ob->hy2_ports[0].from == 25000 &&
                  ob->hy2_ports[0].to == 25010 && ob->hy2_hop_interval_s == 60);
        }
        nk_config_free(c);

        const char *hy_mport =
            "hy2://pass@1.2.3.4:443/?sni=hy.test&mport=20000-20010,20050,30000-30005&hopInterval=15s#Hop\n"
            "hy2://pass@1.2.3.4:443/?sni=hy.test&mport=30000-20000#BadOrder\n"
            "hy2://pass@1.2.3.4:443/?sni=hy.test&mport=0-10#BadZero\n"
            "hy2://pass@1.2.3.4:443/?sni=hy.test&mport=abc#BadText\n";
        c = nk_config_load_string(hy_mport, strlen(hy_mport), &err);
        CHECK(c != NULL && nk_config_outbound_count(c, 0) == 1);
        if (c && nk_config_outbound_count(c, 0) == 1) {
            nk_outbound *ob = &c->profiles[0].outbounds[0];
            CHECK(ob->nhy2_ports == 3 &&
                  ob->hy2_ports[0].from == 20000 && ob->hy2_ports[0].to == 20010 &&
                  ob->hy2_ports[1].from == 20050 && ob->hy2_ports[1].to == 20050 &&
                  ob->hy2_ports[2].from == 30000 && ob->hy2_ports[2].to == 30005 &&
                  ob->hy2_hop_interval_s == 15);
        }
        nk_config_free(c);
#endif

        int s = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(s >= 0);
        if (s >= 0) {
            CHECK(nk_set_tcp_congestion(-1, "bad name") == -1);
            CHECK(nk_set_tcp_congestion(s, "default") == 0);
            CHECK(nk_set_tcp_congestion(s, "system") == 0);
            CHECK(nk_set_tcp_congestion(s, "auto") == 0);
            CHECK(nk_set_tcp_congestion(s, "bad name") == -1);
            nk_set_tcp_notsent_lowat(s, 32768);
#if defined(__linux__) && defined(TCP_CONGESTION)
            if (nk_set_tcp_congestion(s, "reno") == 0) {
                char got[32] = { 0 };
                socklen_t gl = sizeof(got);
                CHECK(getsockopt(s, IPPROTO_TCP, TCP_CONGESTION, got, &gl) == 0 &&
                      !strcmp(got, "reno"));
            }
            if (nk_set_tcp_congestion(s, "cubic") == 0) {
                char got[32] = { 0 };
                socklen_t gl = sizeof(got);
                CHECK(getsockopt(s, IPPROTO_TCP, TCP_CONGESTION, got, &gl) == 0 &&
                      !strcmp(got, "cubic"));
            }
#endif
            close(s);
        }
    }

    /* VLESS Encryption (mlkem768x25519plus) JSON + share link parsing */
    {
        char xdec[160], xenc[160], mdec[256], menc[2048];
        CHECK(nk_venc_keygen(xdec, sizeof(xdec), xenc, sizeof(xenc),
                             mdec, sizeof(mdec), menc, sizeof(menc)) == 0);
        char jbuf[4096];
        snprintf(jbuf, sizeof(jbuf),
                 "{\"outbounds\":[{\"tag\":\"venc\",\"protocol\":\"vless\","
                 "\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
                 "\"users\":[{\"id\":\"7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e\","
                 "\"encryption\":\"%s\"}]}]},"
                 "\"streamSettings\":{\"network\":\"tcp\",\"security\":\"none\"}}]}",
                 menc);
        nk_config *c = nk_config_load_string(jbuf, strlen(jbuf), &err);
        CHECK(c != NULL && nk_config_outbound_count(c, 0) == 1);
        if (c && nk_config_outbound_count(c, 0) == 1) {
            CHECK(c->profiles[0].outbounds[0].vless_encryption &&
                  !strcmp(c->profiles[0].outbounds[0].vless_encryption, menc));
        }
        nk_config_free(c);

        char ubuf[512];
        snprintf(ubuf, sizeof(ubuf),
                 "vless://7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e@1.2.3.4:443"
                 "?type=tcp&security=none&encryption=%s#VEnc\n",
                 xenc);
        c = nk_config_load_string(ubuf, strlen(ubuf), &err);
        CHECK(c != NULL && nk_config_outbound_count(c, 0) == 1);
        if (c && nk_config_outbound_count(c, 0) == 1) {
            CHECK(c->profiles[0].outbounds[0].vless_encryption &&
                  !strcmp(c->profiles[0].outbounds[0].vless_encryption, xenc));
        }
        nk_config_free(c);

        /* Bad encryption link must be skipped (0 outbounds) */
        const char *bad_enc =
            "vless://7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e@1.2.3.4:443"
            "?type=tcp&security=none&encryption=mlkem768x25519plus.invalid.0rtt.xxxx#Bad\n";
        c = nk_config_load_string(bad_enc, strlen(bad_enc), &err);
        CHECK(!c || nk_config_outbound_count(c, 0) == 0);
        nk_config_free(c);
    }

    /* XHTTP over HTTP/3 (alpn: ["h3"] + finalmask.udp + finalmask.quicParams) */
    {
        const char *xhttp_h3_json =
            "{\"outbounds\":[{\"tag\":\"xh3\",\"protocol\":\"vless\","
            "\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
            "\"users\":[{\"id\":\"7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e\"}]}]},"
            "\"streamSettings\":{\"network\":\"xhttp\",\"security\":\"tls\","
            "\"xhttpSettings\":{\"path\":\"/h3\",\"mode\":\"stream-one\"},"
            "\"tlsSettings\":{\"serverName\":\"h3.test\",\"alpn\":[\"h3\"]},"
            "\"finalmask\":{\"udp\":[{\"type\":\"header-dtls\"}],"
            "\"quicParams\":{\"congestion\":\"force-brutal\",\"brutalUp\":\"12 mbps\"}}}}]}";
        nk_config *c = nk_config_load_string(xhttp_h3_json, strlen(xhttp_h3_json), &err);
        CHECK(c != NULL && nk_config_outbound_count(c, 0) == 1);
        if (c && nk_config_outbound_count(c, 0) == 1) {
            nk_outbound *ob = &c->profiles[0].outbounds[0];
            CHECK(ob->network == NK_NET_XHTTP && ob->security == NK_SEC_TLS);
            CHECK(ob->alpn && !strcmp(ob->alpn, "h3"));
            CHECK(ob->nudp_masks == 1 && ob->udp_masks[0].type == NK_UDP_MASK_HEADER_DTLS);
            CHECK(ob->hy2_congestion && !strcmp(ob->hy2_congestion, "force-brutal"));
            CHECK(ob->hy2_up_bps == 1500000ULL);
        }
        nk_config_free(c);
    }

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    printf("test_config ok\n");
    return 0;
}
