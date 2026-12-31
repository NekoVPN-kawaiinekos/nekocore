/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "test_ech: FAILED at %s:%d: %s\n", __FILE__,       \
                    __LINE__, #cond);                                          \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

static void hex_to_bytes(const char *hex, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned int v = 0;
        CHECK(sscanf(hex + i * 2, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

/* Official RFC 9180 Appendix A.1.1 test vector:
 * DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, mode_base (0x00) */
static void test_hpke_rfc9180_a11(void)
{
    uint8_t sk_e[32], sk_r[32], pk_r[32], want_enc[32], want_key[16], want_nonce[12];
    uint8_t info[20], aad[11], pt[29], want_ct[45];

    hex_to_bytes("52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736", sk_e, 32);
    hex_to_bytes("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8", sk_r, 32);
    hex_to_bytes("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d", pk_r, 32);
    hex_to_bytes("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431", want_enc, 32);
    hex_to_bytes("4531685d41d65f03dc48f6b8302c05b0", want_key, 16);
    hex_to_bytes("56d890e5accaaf011cff4b7d", want_nonce, 12);
    hex_to_bytes("4f6465206f6e2061204772656369616e2055726e", info, 20);
    hex_to_bytes("436f756e742d30", aad, 7);
    hex_to_bytes("4265617574792069732074727574682c20747275746820626561757479", pt, 29);
    hex_to_bytes("f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a9"
                 "6d8770ac83d07bea87e13c512a", want_ct, 45);

    uint8_t derived_pk_r[32];
    CHECK(nk_x25519_base(derived_pk_r, sk_r) == 0);
    CHECK(memcmp(derived_pk_r, pk_r, 32) == 0);

    nk_hpke_ctx sender, recv;
    uint8_t enc[32];
    CHECK(nk_hpke_setup_base_s_derand(&sender, NK_HPKE_AEAD_AES128, pk_r,
                                      info, sizeof(info), sk_e, enc) == 0);
    CHECK(memcmp(enc, want_enc, 32) == 0);
    CHECK(memcmp(sender.key, want_key, 16) == 0);
    CHECK(memcmp(sender.base_nonce, want_nonce, 12) == 0);

    uint8_t ct[64];
    size_t ct_len = 0;
    CHECK(nk_hpke_seal(&sender, aad, 7, pt, sizeof(pt), ct, &ct_len) == 0);
    CHECK(ct_len == sizeof(want_ct));
    CHECK(memcmp(ct, want_ct, sizeof(want_ct)) == 0);
    CHECK(sender.seq == 1);

    CHECK(nk_hpke_setup_base_r(&recv, NK_HPKE_AEAD_AES128, enc, sk_r, pk_r,
                               info, sizeof(info)) == 0);
    uint8_t out[64];
    size_t out_len = 0;
    CHECK(nk_hpke_open(&recv, aad, 7, ct, ct_len, out, &out_len) == 0);
    CHECK(out_len == sizeof(pt));
    CHECK(memcmp(out, pt, sizeof(pt)) == 0);
    CHECK(recv.seq == 1);

    /* Sequence 1 round-trip (matches ECH HRR 2nd ClientHello) */
    const uint8_t pt2[] = "second message after HRR";
    const uint8_t aad2[] = "Count-1";
    CHECK(nk_hpke_seal(&sender, aad2, 7, pt2, sizeof(pt2), ct, &ct_len) == 0);
    CHECK(nk_hpke_open(&recv, aad2, 7, ct, ct_len, out, &out_len) == 0);
    CHECK(out_len == sizeof(pt2) && memcmp(out, pt2, sizeof(pt2)) == 0);

    /* Tampered ciphertext fails without advancing seq */
    ct[0] ^= 0xff;
    uint64_t seq_before = recv.seq;
    CHECK(nk_hpke_open(&recv, aad2, 7, ct, ct_len, out, &out_len) != 0);
    CHECK(recv.seq == seq_before);
}

static void test_hpke_all_aeads(void)
{
    uint16_t aeads[] = { NK_HPKE_AEAD_AES128, NK_HPKE_AEAD_AES256, NK_HPKE_AEAD_CHACHA20 };
    uint8_t pub[32], priv[32];
    CHECK(nk_x25519_keypair(pub, priv) == 0);

    for (size_t i = 0; i < 3; i++) {
        nk_hpke_ctx s, r;
        uint8_t enc[32], ct[128], pt[128];
        size_t ct_len = 0, pt_len = 0;
        const uint8_t info[] = "tls ech\0dummy";
        const uint8_t msg[] = "hello encrypted client hello!";
        CHECK(nk_hpke_setup_base_s(&s, aeads[i], pub, info, sizeof(info), enc) == 0);
        CHECK(nk_hpke_setup_base_r(&r, aeads[i], enc, priv, pub, info, sizeof(info)) == 0);
        CHECK(nk_hpke_seal(&s, (const uint8_t *)"aad", 3, msg, sizeof(msg), ct, &ct_len) == 0);
        CHECK(ct_len == sizeof(msg) + 16);
        CHECK(nk_hpke_open(&r, (const uint8_t *)"aad", 3, ct, ct_len, pt, &pt_len) == 0);
        CHECK(pt_len == sizeof(msg) && memcmp(pt, msg, sizeof(msg)) == 0);
    }
}

static void test_ech_keygen_and_parse(void)
{
    char cfg_b64[1024], keys_b64[1024];
    CHECK(nk_ech_keygen("cloudflare-ech.com", 42, cfg_b64, sizeof(cfg_b64),
                        keys_b64, sizeof(keys_b64)) == 0);

    uint8_t list[1024];
    size_t list_len = 0;
    CHECK(nk_ech_decode_config_list(cfg_b64, strlen(cfg_b64), list, sizeof(list), &list_len) == 0);

    nk_ech_config cfg;
    CHECK(nk_ech_select_config(list, list_len, &cfg) == 0);
    CHECK(cfg.config_id == 42);
    CHECK(cfg.kem_id == NK_HPKE_KEM_X25519);
    CHECK(cfg.kdf_id == NK_HPKE_KDF_SHA256);
    CHECK(strcmp(cfg.public_name, "cloudflare-ech.com") == 0);

    /* PEM wrapper test */
    char pem_cfg[1200];
    snprintf(pem_cfg, sizeof(pem_cfg),
             "-----BEGIN ECH CONFIGS-----\n%s\n-----END ECH CONFIGS-----\n", cfg_b64);
    uint8_t list2[1024];
    size_t list2_len = 0;
    CHECK(nk_ech_decode_config_list(pem_cfg, strlen(pem_cfg), list2, sizeof(list2), &list2_len) == 0);
    CHECK(list2_len == list_len && memcmp(list, list2, list_len) == 0);

    /* Server keys parse (base64 + PEM) */
    nk_ech_server_key skeys[4];
    size_t nkeys = 0;
    uint8_t retry[1024];
    size_t retry_len = 0;
    CHECK(nk_ech_decode_server_keys(keys_b64, strlen(keys_b64), skeys, 4, &nkeys,
                                    retry, sizeof(retry), &retry_len) == 0);
    CHECK(nkeys == 1);
    CHECK(skeys[0].cfg.config_id == 42);
    CHECK(retry_len == list_len && memcmp(retry, list, list_len) == 0);

    char pem_keys[1200];
    snprintf(pem_keys, sizeof(pem_keys),
             "-----BEGIN ECH KEYS-----\n%s\n-----END ECH KEYS-----\n", keys_b64);
    nkeys = 0;
    CHECK(nk_ech_decode_server_keys(pem_keys, strlen(pem_keys), skeys, 4, &nkeys,
                                    NULL, 0, NULL) == 0);
    CHECK(nkeys == 1 && skeys[0].cfg.config_id == 42);
}

static void test_dns_https_rr_parse(void)
{
    char cfg_b64[1024], keys_b64[1024];
    CHECK(nk_ech_keygen("public.example.com", 7, cfg_b64, sizeof(cfg_b64),
                        keys_b64, sizeof(keys_b64)) == 0);
    uint8_t list[1024];
    size_t list_len = 0;
    CHECK(nk_ech_decode_config_list(cfg_b64, strlen(cfg_b64), list, sizeof(list), &list_len) == 0);

    /* Query builder */
    uint8_t q[512];
    size_t qlen = 0;
    CHECK(nk_ech_build_dns_https_query("crypto.cloudflare.com", 0x1234, q, sizeof(q), &qlen) == 0);
    CHECK(qlen > 25 && q[0] == 0x12 && q[1] == 0x34);

    /* Build synthetic DNS response with HTTPS RR containing alpn + ech (key=5) */
    uint8_t resp[1024];
    size_t o = 0;
    resp[o++] = 0x12; resp[o++] = 0x34;
    resp[o++] = 0x81; resp[o++] = 0x80;
    resp[o++] = 0x00; resp[o++] = 0x01;
    resp[o++] = 0x00; resp[o++] = 0x01;
    resp[o++] = 0x00; resp[o++] = 0x00;
    resp[o++] = 0x00; resp[o++] = 0x00;
    const uint8_t qname[] = { 7, 'e','x','a','m','p','l','e', 3, 'c','o','m', 0 };
    memcpy(resp + o, qname, sizeof(qname)); o += sizeof(qname);
    resp[o++] = 0; resp[o++] = 65;
    resp[o++] = 0; resp[o++] = 1;
    resp[o++] = 0xc0; resp[o++] = 0x0c;
    resp[o++] = 0; resp[o++] = 65;
    resp[o++] = 0; resp[o++] = 1;
    resp[o++] = 0; resp[o++] = 0; resp[o++] = 0x02; resp[o++] = 0x58;
    size_t rdlen = 2 + 1 + (4 + 3) + (4 + list_len);
    resp[o++] = (uint8_t)(rdlen >> 8);
    resp[o++] = (uint8_t)rdlen;
    resp[o++] = 0; resp[o++] = 1;
    resp[o++] = 0;
    resp[o++] = 0; resp[o++] = 1;
    resp[o++] = 0; resp[o++] = 3;
    resp[o++] = 2; resp[o++] = 'h'; resp[o++] = '2';
    resp[o++] = 0; resp[o++] = 5;
    resp[o++] = (uint8_t)(list_len >> 8);
    resp[o++] = (uint8_t)list_len;
    memcpy(resp + o, list, list_len);
    o += list_len;

    uint8_t parsed[1024];
    size_t parsed_len = 0;
    uint32_t ttl = 0;
    CHECK(nk_ech_parse_dns_https(resp, o, parsed, sizeof(parsed), &parsed_len, &ttl) == 0);
    CHECK(ttl == 600);
    CHECK(parsed_len == list_len && memcmp(parsed, list, list_len) == 0);

    /* Static resolve + retry_configs cache override */
    nk_ech_cache_clear();
    char err[128] = { 0 };
    uint8_t resolved[1024];
    size_t resolved_len = 0;
    CHECK(nk_ech_resolve(cfg_b64, "inner.example.com", NULL, 1,
                         resolved, sizeof(resolved), &resolved_len, err, sizeof(err)) == 0);
    CHECK(resolved_len == list_len && memcmp(resolved, list, list_len) == 0);

    char cfg2_b64[1024], keys2_b64[1024];
    CHECK(nk_ech_keygen("public.example.com", 99, cfg2_b64, sizeof(cfg2_b64),
                        keys2_b64, sizeof(keys2_b64)) == 0);
    uint8_t list2[1024];
    size_t list2_len = 0;
    CHECK(nk_ech_decode_config_list(cfg2_b64, strlen(cfg2_b64), list2, sizeof(list2), &list2_len) == 0);
    nk_ech_cache_update(cfg_b64, "inner.example.com", list2, list2_len);
    CHECK(nk_ech_resolve(cfg_b64, "inner.example.com", NULL, 1,
                         resolved, sizeof(resolved), &resolved_len, err, sizeof(err)) == 0);
    CHECK(resolved_len == list2_len && memcmp(resolved, list2, list2_len) == 0);
    nk_ech_cache_clear();
}

static void test_config_and_uri_ech(void)
{
    char cfg_b64[1024], keys_b64[1024];
    CHECK(nk_ech_keygen("cloudflare-ech.com", 1, cfg_b64, sizeof(cfg_b64),
                        keys_b64, sizeof(keys_b64)) == 0);

    char json[2048];
    snprintf(json, sizeof(json),
             "{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\","
             "\"settings\":{\"vnext\":[{\"address\":\"1.2.3.4\",\"port\":443,"
             "\"users\":[{\"id\":\"11111111-2222-3333-4444-555555555555\"}]}]},"
             "\"streamSettings\":{\"network\":\"xhttp\",\"security\":\"tls\","
             "\"tlsSettings\":{\"serverName\":\"secret.example.com\","
             "\"echConfigList\":\"%s\"}}}]}",
             cfg_b64);
    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_config *c = nk_config_load_string(json, strlen(json), &err);
    CHECK(c != NULL);
    CHECK(c->nprofiles == 1 && c->profiles[0].nout == 1);
    CHECK(c->profiles[0].outbounds[0].ech_config != NULL);
    CHECK(strcmp(c->profiles[0].outbounds[0].ech_config, cfg_b64) == 0);
    nk_config_free(c);

    char uri[1536];
    snprintf(uri, sizeof(uri),
             "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443"
             "?type=xhttp&security=tls&sni=secret.example.com&ech=cloudflare-ech.com%%2Bhttps://1.1.1.1/dns-query#ech-test\n");
    c = nk_config_load_string(uri, strlen(uri), &err);
    CHECK(c != NULL);
    CHECK(c->profiles[0].outbounds[0].ech_config != NULL);
    CHECK(strcmp(c->profiles[0].outbounds[0].ech_config,
                 "cloudflare-ech.com+https://1.1.1.1/dns-query") == 0);
    nk_config_free(c);
}

int main(void)
{
    test_hpke_rfc9180_a11();
    test_hpke_all_aeads();
    test_ech_keygen_and_parse();
    test_dns_https_rr_parse();
    test_config_and_uri_ech();
    printf("test_ech: OK\n");
    return 0;
}
