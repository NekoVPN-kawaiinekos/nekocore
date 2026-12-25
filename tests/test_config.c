#include "nk_internal.h"
#ifdef NK_HY2
#include "hy2_wire.h"
#endif

static int failures;

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

int main(void)
{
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
        "\"tlsSettings\":{\"serverName\":\"cdn.example.com\",\"alpn\":[\"h2\"]},"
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
    CHECK(!hy2_auth_request(request, password));
    password[1024] = 0;
    size_t written = hy2_auth_request(request, password);
    CHECK(written > 1024 && written < sizeof(request));
    uint8_t reply[] = {1, 15, 0, 0, 0x27, 0, ':','s','t','a','t','u','s', 3, '2','3','3'};
    int udp;
    for (size_t i = 0; i < sizeof(reply); ++i)
        CHECK(!hy2_auth_reply(reply, i, &udp));
    CHECK(hy2_auth_reply(reply, sizeof(reply), &udp) == 1 && !udp);
    reply[16] = '4';
    CHECK(hy2_auth_reply(reply, sizeof(reply), &udp) < 0);
#endif
    const char *hy2 =
        "hy2://p+ass%3Aword@[::1]:8443/?sni=host.test#Test\n"
        "hysteria2://test@localhost\n"
        "hy2://bad%00pass@localhost\n"
        "hy2://bad@localhost:443,444\n"
        "hy2://bad@localhost?obfs=salamander\n"
        "hy2://bad@localhost?pinSHA256=invalid\n"
        "hy2://bad@localhost?insecure=1\n";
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
            CHECK(out[1].port == 443);
        }
#else
        CHECK(nk_config_outbound_count(lcfg, 0) == 0);
#endif
        nk_config_free(lcfg);
    }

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

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    printf("test_config ok\n");
    return 0;
}
