/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"
#include <arpa/inet.h>

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void hex_to_bytes(const char *hex, uint8_t *out, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        int hi = hex[i * 2] <= '9' ? hex[i * 2] - '0' : (hex[i * 2] | 32) - 'a' + 10;
        int lo = hex[i * 2 + 1] <= '9' ? hex[i * 2 + 1] - '0' : (hex[i * 2 + 1] | 32) - 'a' + 10;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
}

static void test_ed25519_rfc8032(void)
{
    /* RFC 8032 Section 7.1 Test Vector 1 (empty message) */
    uint8_t seed1[32], want_pub1[32], want_sig1[64], pub1[32], sig1[64];
    hex_to_bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed1, 32);
    hex_to_bytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", want_pub1, 32);
    hex_to_bytes("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                 "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
                 want_sig1, 64);

    nk_srv_ed25519_pubkey(pub1, seed1);
    assert(memcmp(pub1, want_pub1, 32) == 0);
    nk_srv_ed25519_sign(sig1, (const uint8_t *)"", 0, seed1, pub1);
    assert(memcmp(sig1, want_sig1, 64) == 0);

    /* RFC 8032 Section 7.1 Test Vector 2 (1-byte message 0x72) */
    uint8_t seed2[32], want_pub2[32], want_sig2[64], pub2[32], sig2[64];
    hex_to_bytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", seed2, 32);
    hex_to_bytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", want_pub2, 32);
    hex_to_bytes("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                 "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
                 want_sig2, 64);

    uint8_t msg2[1] = { 0x72 };
    nk_srv_ed25519_pubkey(pub2, seed2);
    assert(memcmp(pub2, want_pub2, 32) == 0);
    nk_srv_ed25519_sign(sig2, msg2, 1, seed2, pub2);
    assert(memcmp(sig2, want_sig2, 64) == 0);

    printf("  ed25519 RFC 8032 vectors: OK\n");
}

static void test_reality_cert_and_session(void)
{
    uint8_t srv_pub[32], srv_priv[32], cli_pub[32], cli_priv[32];
    assert(nk_x25519_keypair(srv_pub, srv_priv) == 0);
    assert(nk_x25519_keypair(cli_pub, cli_priv) == 0);

    uint8_t ch[128];
    memset(ch, 0, sizeof(ch));
    ch[0] = 1;
    ch[3] = 124;
    ch[4] = 0x03;
    ch[5] = 0x03;
    nk_rand_bytes(ch + 6, 32); /* client_random */
    ch[38] = 32;               /* session_id len */
    /* session_id [39..70] starts zeroed for AAD */

    uint8_t shared[32], prk[32], auth_key[32];
    assert(nk_x25519_shared(shared, cli_priv, srv_pub) == 0);
    assert(nk_hkdf_extract_sha256(ch + 6, 20, shared, 32, prk) == 0);
    assert(nk_hkdf_expand_sha256(prk, (const uint8_t *)"REALITY", 7, auth_key, 32) == 0);

    uint8_t plain[16] = { 26, 7, 28, 0, 0x67, 0x01, 0x02, 0x03, 0xab, 0xcd, 0, 0, 0, 0, 0, 0 };
    uint8_t sealed[32];
    size_t slen = 0;
    assert(nk_aead_seal(NK_AEAD_AES256GCM, auth_key, ch + 6 + 20, ch, sizeof(ch), plain, 16,
                        sealed, &slen) == 0 &&
           slen == 32);
    memcpy(ch + 39, sealed, 32);

    uint8_t srv_auth[32], got_plain[16];
    assert(nk_srv_reality_open_session_id(srv_priv, cli_pub, ch + 6, ch, sizeof(ch), srv_auth,
                                          got_plain) == 0);
    assert(memcmp(srv_auth, auth_key, 32) == 0);
    assert(memcmp(got_plain, plain, 16) == 0);

    /* Tampering with AAD must fail */
    ch[100] ^= 0x01;
    assert(nk_srv_reality_open_session_id(srv_priv, cli_pub, ch + 6, ch, sizeof(ch), srv_auth,
                                          got_plain) != 0);

    /* Certificate builder sanity check */
    uint8_t ed_seed[32], ed_pub[32], cert_sig[64], der[512];
    nk_rand_bytes(ed_seed, 32);
    nk_srv_ed25519_pubkey(ed_pub, ed_seed);
    assert(nk_hmac_sha512(srv_auth, 32, ed_pub, 32, cert_sig) == 0);
    size_t dlen = nk_srv_build_reality_cert(der, sizeof(der), ed_pub, cert_sig, "example.com");
    assert(dlen > 150 && dlen < sizeof(der));
    /* Last 64 bytes of DER cert must be the HMAC signature */
    assert(memcmp(der + dlen - 64, cert_sig, 64) == 0);

    printf("  reality session_id & DER cert: OK\n");
}

static void test_vless_parse(void)
{
    nk_srv_inbound inb;
    memset(&inb, 0, sizeof(inb));
    uint8_t u1[16];
    assert(nk_uuid_parse("11111111-2222-3333-4444-555555555555", u1) == 0);
    assert(nk_srv_inbound_add_client(&inb, u1, "alice@test") == 0);

    uint8_t pkt[128];
    size_t o = 0;
    pkt[o++] = 0;
    memcpy(pkt + o, u1, 16);
    o += 16;
    pkt[o++] = 0; /* addons */
    pkt[o++] = 1; /* TCP */
    pkt[o++] = 0x01;
    pkt[o++] = 0xbb; /* 443 */
    pkt[o++] = 2;    /* domain */
    pkt[o++] = 11;
    memcpy(pkt + o, "example.com", 11);
    o += 11;

    nk_srv_vless_req req;
    size_t consumed = 0;
    char err[128];
    assert(nk_srv_vless_parse_header(&inb, pkt, o, &req, &consumed, err, sizeof(err)) == 0);
    assert(consumed == o);
    assert(req.cmd == 1 && req.port == 443 && strcmp(req.host, "example.com") == 0);
    assert(strcmp(req.email, "alice@test") == 0);

    /* Wrong UUID must fail */
    pkt[1] ^= 0xff;
    assert(nk_srv_vless_parse_header(&inb, pkt, o, &req, &consumed, err, sizeof(err)) != 0);
    pkt[1] ^= 0xff;

    /* Dynamic remove must immediately revoke auth */
    assert(nk_srv_inbound_remove_client(&inb, "alice@test") == 1);
    assert(nk_srv_vless_parse_header(&inb, pkt, o, &req, &consumed, err, sizeof(err)) != 0);
    nk_srv_inbound_free_clients(&inb);

    printf("  vless header parse & auth: OK\n");
}

static void test_hpack_decode(void)
{
    /* :method POST (0x83), :scheme https (0x87), :path /xhttp (literal 0x04),
     * :authority Huffman("www.example.com" = f1 e3 c2 e5 f2 3a 6b a0 ab 90 f4 ff) */
    uint8_t blk[] = {
        0x83, 0x87,
        0x04, 0x06, '/', 'x', 'h', 't', 't', 'p',
        0x01, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
    };
    nk_srv_http_req req;
    assert(nk_srv_hpack_decode_block(blk, sizeof(blk), &req) == 0);
    assert(strcmp(req.method, "POST") == 0);
    assert(strcmp(req.scheme, "https") == 0);
    assert(strcmp(req.path, "/xhttp") == 0);
    assert(strcmp(req.authority, "www.example.com") == 0);
    free(req.headers);

    printf("  hpack static + huffman decode: OK\n");
}

static void test_config_parse(void)
{
    uint8_t priv[32], pub[32];
    assert(nk_x25519_keypair(pub, priv) == 0);
    nk_arena *a = nk_arena_new(512);
    char *priv_b64 = nk_base64_url_encode(a, priv, 32);

    char json[1024];
    snprintf(json, sizeof(json),
             "{"
             "  \"inbounds\": [{"
             "    \"tag\": \"vless-reality\","
             "    \"listen\": \"127.0.0.1\","
             "    \"port\": 8443,"
             "    \"protocol\": \"vless\","
             "    \"settings\": { \"clients\": [{ \"id\": \"11111111-2222-3333-4444-555555555555\", \"email\": \"u1\" }] },"
             "    \"streamSettings\": {"
             "      \"network\": \"xhttp\","
             "      \"security\": \"reality\","
             "      \"xhttpSettings\": { \"path\": \"/secret\" },"
             "      \"realitySettings\": {"
             "        \"dest\": \"127.0.0.1:9443\","
             "        \"serverNames\": [\"example.com\"],"
             "        \"privateKey\": \"%s\","
             "        \"shortIds\": [\"01020304\"]"
             "      }"
             "    }"
             "  }],"
             "  \"routing\": {"
             "    \"rules\": [{ \"domain\": [\"full:blocked.test\"], \"outboundTag\": \"block\" }]"
             "  }"
             "}",
             priv_b64);
    nk_arena_free(a);

    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_srv_cfg *cfg = nk_srv_config_parse(json, strlen(json), NULL, NULL, &err);
    assert(cfg != NULL);
    assert(cfg->ninbounds == 1);
    assert(cfg->inbounds[0].network == NK_NET_XHTTP);
    assert(cfg->inbounds[0].security == NK_SEC_REALITY);
    assert(cfg->inbounds[0].dest_port == 9443);
    assert(cfg->inbounds[0].nshort_ids == 1 && cfg->inbounds[0].short_ids[0].len == 4);
    assert(cfg->router != NULL);
    assert(nk_router_match(cfg->router, "vless-reality", 0, "blocked.test", NULL, 443) == NK_ROUTE_BLOCK);
    assert(nk_router_match(cfg->router, "vless-reality", 0, "allowed.test", NULL, 443) == NK_SRV_ACT_OB_BASE + cfg->default_ob_idx);
    nk_srv_config_free(cfg);

    printf("  server config + routing parse: OK\n");
}

static void test_hy2_auth_and_config(void)
{
    nk_srv_inbound inb;
    memset(&inb, 0, sizeof(inb));
    pthread_rwlock_init(&inb.clients_lock, NULL);
    inb.clients_lock_init = 1;
    inb.protocol = NK_SRV_PROTO_HY2;

    assert(nk_srv_inbound_add_auth_client(&inb, "hy2-secret-1", "alice@test") == 0);
    assert(nk_srv_inbound_add_auth_client(&inb, "hy2-secret-2", "bob@test") == 0);
    char email[128] = { 0 };
    assert(nk_srv_hy2_auth(&inb, "hy2-secret-1", email) == 1);
    assert(strcmp(email, "alice@test") == 0);
    assert(nk_srv_hy2_auth(&inb, "hy2-secret-wrong", email) == 0);
    assert(nk_srv_inbound_remove_client(&inb, "alice@test") == 1);
    assert(nk_srv_hy2_auth(&inb, "hy2-secret-1", email) == 0);
    assert(nk_srv_hy2_auth(&inb, "hy2-secret-2", email) == 1);
    nk_srv_inbound_free_clients(&inb);

#ifdef NK_HY2
    static const char hy2_json[] =
        "{"
        "  \"inbounds\": [{"
        "    \"tag\": \"HY2_MAIN_AM\","
        "    \"listen\": \"0.0.0.0\","
        "    \"port\": 443,"
        "    \"protocol\": \"hysteria\","
        "    \"settings\": {\"version\": 2, \"clients\": [{\"auth\": \"p1\", \"email\": \"u1\"}]},"
        "    \"streamSettings\": {"
        "      \"network\": \"hysteria\","
        "      \"security\": \"tls\","
        "      \"hysteriaSettings\": {\"version\": 2, \"ignoreClientBandwidth\": true, \"obfs\": {\"type\": \"salamander\", \"salamander\": {\"password\": \"sal-secret\"}}},"
        "      \"finalmask\": {\"quicParams\": {\"congestion\": \"brutal\", \"brutalUp\": \"80 mbps\", \"brutalDown\": \"40 mbps\", \"brutalDisableLossCompensation\": true}, \"udp\": [{\"type\": \"header-dtls\"}, {\"type\": \"noise\"}]},"
        "      \"tlsSettings\": {\"certificates\": [{\"certificateFile\": \"c.pem\", \"keyFile\": \"k.pem\"}]}"
        "    }"
        "  }]"
        "}";
    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_srv_cfg *cfg = nk_srv_config_parse(hy2_json, sizeof(hy2_json) - 1, NULL, NULL, &err);
    assert(cfg != NULL);
    assert(cfg->ninbounds == 1);
    assert(cfg->inbounds[0].protocol == NK_SRV_PROTO_HY2);
    assert(cfg->inbounds[0].port == 443);
    assert(cfg->inbounds[0].hy2_congestion != NULL && strcmp(cfg->inbounds[0].hy2_congestion, "brutal") == 0);
    assert(cfg->inbounds[0].hy2_up_bps == 10000000ULL);
    assert(cfg->inbounds[0].hy2_down_bps == 5000000ULL);
    assert(cfg->inbounds[0].hy2_brutal_no_loss_comp == 1);
    assert(cfg->inbounds[0].hy2_ignore_client_bw == 1);
    assert(cfg->inbounds[0].nudp_masks == 3);
    assert(cfg->inbounds[0].udp_masks[0].type == NK_UDP_MASK_SALAMANDER);
    assert(strcmp(cfg->inbounds[0].udp_masks[0].password, "sal-secret") == 0);
    assert(cfg->inbounds[0].udp_masks[1].type == NK_UDP_MASK_HEADER_DTLS);
    assert(cfg->inbounds[0].udp_masks[2].type == NK_UDP_MASK_NOISE);
    assert(nk_srv_hy2_auth(&cfg->inbounds[0], "p1", email) == 1);
    assert(strcmp(email, "u1") == 0);
    nk_srv_config_free(cfg);

    /* force-brutal without brutalUp must be rejected */
    static const char hy2_bad_json[] =
        "{\"inbounds\": [{\"tag\": \"bad\", \"listen\": \"0.0.0.0\", \"port\": 443, \"protocol\": \"hysteria\","
        "\"settings\": {\"version\": 2, \"clients\": [{\"auth\": \"p1\"}]},"
        "\"streamSettings\": {\"network\": \"hysteria\", \"security\": \"tls\","
        "\"finalmask\": {\"quicParams\": {\"congestion\": \"force-brutal\"}},"
        "\"tlsSettings\": {\"certificateFile\": \"c.pem\", \"keyFile\": \"k.pem\"}}}]}";
    nk_srv_cfg *bad_cfg = nk_srv_config_parse(hy2_bad_json, sizeof(hy2_bad_json) - 1, NULL, NULL, &err);
    assert(bad_cfg == NULL);
#endif

    printf("  hysteria2 auth + config parse: OK\n");
}

static void test_vless_chain_and_balancer_config(void)
{
    static const char json[] =
        "{"
        "  \"inbounds\": [{"
        "    \"tag\": \"in-1\","
        "    \"listen\": \"127.0.0.1\","
        "    \"port\": 7433,"
        "    \"protocol\": \"vless\","
        "    \"settings\": {\"clients\": [{\"id\": \"11111111-2222-3333-4444-555555555555\", \"email\": \"u1\"}]},"
        "    \"streamSettings\": {\"network\": \"xhttp\", \"security\": \"none\", \"sockopt\": {\"tcpCongestion\": \"bbr\"}}"
        "  }],"
        "  \"outbounds\": ["
        "    {\"tag\": \"DIRECT\", \"protocol\": \"freedom\", \"streamSettings\": {\"sockopt\": {\"tcpCongestion\": \"cubic\"}}},"
        "    {\"tag\": \"BRIDGE_1\", \"protocol\": \"vless\","
        "     \"settings\": {\"vnext\": [{\"address\": \"127.0.0.1\", \"port\": 443, \"users\": [{\"id\": \"11111111-2222-3333-4444-555555555555\"}]}]},"
        "     \"streamSettings\": {\"network\": \"xhttp\", \"security\": \"tls\","
        "       \"tlsSettings\": {\"alpn\": [\"h2\"], \"serverName\": \"cdn.example.com\"},"
        "       \"xhttpSettings\": {\"mode\": \"packet-up\", \"host\": \"cdn.example.com\", \"path\": \"/v\", \"headers\": {\"User-Agent\": \"TestUA\"}}}},"
        "    {\"tag\": \"BRIDGE_2\", \"protocol\": \"vless\","
        "     \"settings\": {\"vnext\": [{\"address\": \"127.0.0.2\", \"port\": 443, \"users\": [{\"id\": \"11111111-2222-3333-4444-555555555555\"}]}]},"
        "     \"streamSettings\": {\"network\": \"xhttp\", \"security\": \"tls\","
        "       \"tlsSettings\": {\"alpn\": [\"h2\"], \"serverName\": \"cdn.example.com\"},"
        "       \"xhttpSettings\": {\"mode\": \"packet-up\", \"path\": \"/v\"}}}"
        "  ],"
        "  \"burstObservatory\": {\"pingConfig\": {\"interval\": \"12s\"}},"
        "  \"routing\": {"
        "    \"balancers\": [{\"tag\": \"bridge_bal\", \"selector\": [\"BRIDGE_1\", \"BRIDGE_2\"], \"strategy\": {\"type\": \"leastPing\"}, \"fallbackTag\": \"BRIDGE_1\"}],"
        "    \"rules\": [{\"type\": \"field\", \"domain\": [\"domain:ai.example\"], \"balancerTag\": \"bridge_bal\"}]"
        "  }"
        "}";
    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_srv_cfg *cfg = nk_srv_config_parse(json, sizeof(json) - 1, NULL, NULL, &err);
    assert(cfg != NULL);
    assert(cfg->inbounds[0].tcp_cc != NULL && strcmp(cfg->inbounds[0].tcp_cc, "bbr") == 0);
    assert(strcmp(cfg->outbounds[0].tcp_cc, "cubic") == 0);
    assert(cfg->noutbounds == 3);
    assert(cfg->outbounds[1].kind == NK_SRV_OB_VLESS);
    assert(cfg->outbounds[1].vless != NULL);
    assert(cfg->outbounds[1].vless->network == NK_NET_XHTTP);
    assert(cfg->outbounds[1].vless_h2 == 1);
    assert(cfg->outbounds[1].vless->nheaders == 1);
    assert(cfg->nbalancers == 1);
    assert(cfg->balancers[0].nob == 2);
    assert(cfg->balancers[0].fallback_idx == 1);
    assert(cfg->probe_interval_ms == 12000);

    /* Simulate leastPing RTT ordering: BRIDGE_2 (20ms) faster than BRIDGE_1 (80ms) */
    cfg->balancers[0].rtt_ms[0] = 80;
    cfg->balancers[0].rtt_ms[1] = 20;
    int picks[4];
    size_t np = nk_srv_balancer_pick(cfg, 0, picks, 4);
    assert(np == 2 && picks[0] == 2 && picks[1] == 1);

    int blocked = 0;
    nk_srv_outbound *ob = nk_srv_route_outbound(cfg, &cfg->inbounds[0], 0, "chat.ai.example", 443, &blocked);
    assert(!blocked && ob == &cfg->outbounds[2]);

    nk_srv_config_free(cfg);
    printf("  vless outbound chain + balancer parse/pick: OK\n");
}

static void test_vless_decryption_config(void)
{
    char xdec[160], xenc[160], mdec[256], menc[2048];
    if (nk_venc_keygen(xdec, sizeof(xdec), xenc, sizeof(xenc),
                       mdec, sizeof(mdec), menc, sizeof(menc)) != 0)
        exit(1);

    char json[1024];
    snprintf(json, sizeof(json),
             "{"
             "  \"inbounds\": [{"
             "    \"tag\": \"venc-in\","
             "    \"listen\": \"127.0.0.1\","
             "    \"port\": 9001,"
             "    \"protocol\": \"vless\","
             "    \"settings\": {"
             "      \"decryption\": \"%s\","
             "      \"clients\": [{\"id\": \"11111111-2222-3333-4444-555555555555\"}]"
             "    },"
             "    \"streamSettings\": {\"network\": \"tcp\", \"security\": \"none\"}"
             "  }]"
             "}",
             mdec);

    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_srv_cfg *cfg = nk_srv_config_parse(json, strlen(json), NULL, NULL, &err);
    if (!cfg || cfg->ninbounds != 1 || !cfg->inbounds[0].vless_decryption ||
        strcmp(cfg->inbounds[0].vless_decryption, mdec) != 0)
        exit(1);
    nk_srv_config_free(cfg);

    /* Invalid decryption must be rejected */
    static const char bad_json[] =
        "{\"inbounds\":[{\"tag\":\"bad\",\"listen\":\"127.0.0.1\",\"port\":9002,"
        "\"protocol\":\"vless\",\"settings\":{\"decryption\":\"mlkem768x25519plus.bad.0s.xxx\","
        "\"clients\":[]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"none\"}}]}";
    memset(&err, 0, sizeof(err));
    if (nk_srv_config_parse(bad_json, sizeof(bad_json) - 1, NULL, NULL, &err) != NULL)
        exit(1);

    printf("  vless decryption server config parse: OK\n");
}

static void test_xhttp_h3_server_config(void)
{
    static const char json[] =
        "{"
        "  \"inbounds\": ["
        "    {"
        "      \"tag\": \"xh3-only\","
        "      \"listen\": \"127.0.0.1\","
        "      \"port\": 9443,"
        "      \"protocol\": \"vless\","
        "      \"settings\": {\"clients\": [{\"id\": \"11111111-2222-3333-4444-555555555555\"}]},"
        "      \"streamSettings\": {"
        "        \"network\": \"xhttp\","
        "        \"security\": \"tls\","
        "        \"xhttpSettings\": {\"path\": \"/h3\"},"
        "        \"tlsSettings\": {"
        "          \"alpn\": [\"h3\"],"
        "          \"certificates\": [{\"certificateFile\": \"a.pem\", \"keyFile\": \"a.key\"}]"
        "        },"
        "        \"finalmask\": {"
        "          \"udp\": [{\"type\": \"header-dtls\"}],"
        "          \"quicParams\": {\"congestion\": \"force-brutal\", \"brutalUp\": \"8 mbps\"}"
        "        }"
        "      }"
        "    },"
        "    {"
        "      \"tag\": \"xh3-dual\","
        "      \"listen\": \"127.0.0.1\","
        "      \"port\": 9444,"
        "      \"protocol\": \"vless\","
        "      \"settings\": {\"clients\": [{\"id\": \"11111111-2222-3333-4444-555555555555\"}]},"
        "      \"streamSettings\": {"
        "        \"network\": \"xhttp\","
        "        \"security\": \"tls\","
        "        \"xhttpSettings\": {\"path\": \"/dual\"},"
        "        \"tlsSettings\": {"
        "          \"alpn\": [\"h3\", \"h2\"],"
        "          \"certificates\": [{\"certificateFile\": \"a.pem\", \"keyFile\": \"a.key\"}]"
        "        }"
        "      }"
        "    }"
        "  ]"
        "}";

    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_srv_cfg *cfg = nk_srv_config_parse(json, sizeof(json) - 1, NULL, NULL, &err);
    if (!cfg || cfg->ninbounds != 2)
        exit(1);
    if (!cfg->inbounds[0].alpn || strcmp(cfg->inbounds[0].alpn, "h3") != 0 ||
        cfg->inbounds[0].nudp_masks != 1 ||
        cfg->inbounds[0].udp_masks[0].type != NK_UDP_MASK_HEADER_DTLS ||
        !cfg->inbounds[0].hy2_congestion ||
        strcmp(cfg->inbounds[0].hy2_congestion, "force-brutal") != 0 ||
        cfg->inbounds[0].hy2_up_bps != 1000000ULL)
        exit(1);
    if (!cfg->inbounds[1].alpn || strcmp(cfg->inbounds[1].alpn, "h3,h2") != 0)
        exit(1);
    nk_srv_config_free(cfg);
    printf("  xhttp/h3 server config parse: OK\n");
}

static void test_xudp_wire(void)
{
    /* VLESS cmd=3 (MUX/XUDP) request header without port/addr */
    nk_srv_inbound inb;
    memset(&inb, 0, sizeof(inb));
    nk_srv_client cl;
    memset(&cl, 0, sizeof(cl));
    if (nk_uuid_parse("11111111-2222-3333-4444-555555555555", cl.uuid) != 0)
        exit(1);
    cl.email = "xudp@test";
    inb.clients = &cl;
    inb.nclients = 1;

    uint8_t vhdr[19];
    vhdr[0] = 0;
    memcpy(vhdr + 1, cl.uuid, 16);
    vhdr[17] = 0;
    vhdr[18] = 3; /* VLESS_CMD_MUX */
    nk_srv_vless_req vreq;
    size_t consumed = 0;
    char err[128] = { 0 };
    if (nk_srv_vless_parse_header(&inb, vhdr, sizeof(vhdr), &vreq, &consumed, err, sizeof(err)) != 0 ||
        consumed != 19 || vreq.cmd != 3)
        exit(1);

    /* XUDP IPv4 + trailing 8-byte GlobalID */
    uint8_t a4[] = { 2, 0x00, 0x35, 1, 1, 1, 1, 1, 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4 };
    char host[256] = { 0 };
    int port = 0;
    if (nk_srv_xudp_parse_addr(a4, sizeof(a4), host, &port) != 0 ||
        strcmp(host, "1.1.1.1") != 0 || port != 53)
        exit(1);

    /* XUDP Domain */
    uint8_t adom[] = { 2, 0x01, 0xbb, 2, 7, 'e', 'x', '.', 't', 'e', 's', 't' };
    if (nk_srv_xudp_parse_addr(adom, sizeof(adom), host, &port) != 0 ||
        strcmp(host, "ex.test") != 0 || port != 443)
        exit(1);

    /* XUDP reply header encoding: IPv4, IPv4-mapped IPv6, IPv6, NULL */
    uint8_t out[32];
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
    s4->sin_family = AF_INET;
    s4->sin_port = htons(5353);
    inet_pton(AF_INET, "8.8.4.4", &s4->sin_addr);
    size_t n = nk_srv_xudp_encode_reply_hdr(out, 0x1234, &ss);
    if (n != 14 || out[0] != 0 || out[1] != 12 || out[2] != 0x12 || out[3] != 0x34 ||
        out[4] != 2 || out[5] != 1 || out[6] != 2 || out[7] != 0x14 || out[8] != 0xe9 ||
        out[9] != 1 || out[10] != 8 || out[11] != 8 || out[12] != 4 || out[13] != 4)
        exit(1);

    /* IPv4-mapped IPv6 should normalize to IPv4 atype=1 */
    memset(&ss, 0, sizeof(ss));
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
    s6->sin6_family = AF_INET6;
    s6->sin6_port = htons(5353);
    inet_pton(AF_INET6, "::ffff:8.8.4.4", &s6->sin6_addr);
    uint8_t out_mapped[32];
    if (nk_srv_xudp_encode_reply_hdr(out_mapped, 0x1234, &ss) != n ||
        memcmp(out_mapped, out, n) != 0)
        exit(1);

    /* NULL src -> minimal 4-byte metadata */
    n = nk_srv_xudp_encode_reply_hdr(out, 0x0007, NULL);
    if (n != 6 || out[0] != 0 || out[1] != 4 || out[2] != 0 || out[3] != 7 ||
        out[4] != 2 || out[5] != 1)
        exit(1);

    printf("  xudp wire parse & reply encode: OK\n");
}

#ifdef NK_HY2
static void test_quic_ticket_aead(void)
{
    uint8_t key[32], wrong_key[32];
    for (int i = 0; i < 32; i++) {
        key[i] = (uint8_t)(0x40 + i);
        wrong_key[i] = (uint8_t)(0x80 + i);
    }
    const uint8_t pt[] = "picotls-session-ticket-payload-0123456789";
    uint8_t ct[256], out[256];
    size_t ctlen = 0, outlen = 0;

    if (nk_srv_quic_ticket_seal(key, 0x00000001u, pt, sizeof(pt), ct, sizeof(ct), &ctlen) != 0)
        exit(1);
    if (ctlen != 12 + sizeof(pt) + 4 + 16)
        exit(1);

    /* Valid decrypt */
    if (nk_srv_quic_ticket_open(key, 0x00000001u, ct, ctlen, out, sizeof(out), &outlen) != 0)
        exit(1);
    if (outlen != sizeof(pt) || memcmp(out, pt, sizeof(pt)) != 0)
        exit(1);

    /* Wrong key must fail */
    if (nk_srv_quic_ticket_open(wrong_key, 0x00000001u, ct, ctlen, out, sizeof(out), &outlen) == 0)
        exit(1);

    /* Wrong QUIC version must fail */
    if (nk_srv_quic_ticket_open(key, 0x6b3343cfu, ct, ctlen, out, sizeof(out), &outlen) == 0)
        exit(1);

    /* Tampered ciphertext must fail */
    ct[15] ^= 0x01;
    if (nk_srv_quic_ticket_open(key, 0x00000001u, ct, ctlen, out, sizeof(out), &outlen) == 0)
        exit(1);
    ct[15] ^= 0x01;

    /* Truncated input must fail */
    if (nk_srv_quic_ticket_open(key, 0x00000001u, ct, 20, out, sizeof(out), &outlen) == 0)
        exit(1);

    printf("  quic session ticket AEAD & version binding: OK\n");
}
#endif

int main(void)
{
    test_ed25519_rfc8032();
    test_reality_cert_and_session();
    test_vless_parse();
    test_hpack_decode();
    test_config_parse();
    test_hy2_auth_and_config();
    test_vless_chain_and_balancer_config();
    test_vless_decryption_config();
    test_xhttp_h3_server_config();
    test_xudp_wire();
#ifdef NK_HY2
    test_quic_ticket_aead();
#endif
    printf("All server unit tests passed!\n");
    return 0;
}
