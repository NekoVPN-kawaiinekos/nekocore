#include "nk_internal.h"

static int failures;

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

int main(void)
{
    const char *json =
        "[{\"remarks\":\"test profile\","
        "\"inbounds\":[{\"port\":10808,\"listen\":\"127.0.0.1\",\"protocol\":\"socks\"}],"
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

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    printf("test_config ok\n");
    return 0;
}
