/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define REQUIRE(cond)                                                               \
    do {                                                                            \
        if (!(cond)) {                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            exit(1);                                                                \
        }                                                                           \
    } while (0)

/* Tiny byte buffer builder for constructing valid protobuf / .srs / .db fixtures. */
typedef struct {
    uint8_t *p;
    size_t len, cap;
} wbuf;

static void wb_grow(wbuf *w, size_t n)
{
    if (w->len + n <= w->cap)
        return;
    size_t nc = w->cap ? w->cap * 2 : 256;
    while (nc < w->len + n)
        nc *= 2;
    w->p = (uint8_t *)realloc(w->p, nc);
    REQUIRE(w->p != NULL);
    w->cap = nc;
}

static void wb_u8(wbuf *w, uint8_t b)
{
    wb_grow(w, 1);
    w->p[w->len++] = b;
}

static void wb_u16be(wbuf *w, uint16_t v)
{
    wb_u8(w, (uint8_t)(v >> 8));
    wb_u8(w, (uint8_t)v);
}

static void wb_u32be(wbuf *w, uint32_t v)
{
    wb_u8(w, (uint8_t)(v >> 24));
    wb_u8(w, (uint8_t)(v >> 16));
    wb_u8(w, (uint8_t)(v >> 8));
    wb_u8(w, (uint8_t)v);
}

static void wb_u64be(wbuf *w, uint64_t v)
{
    wb_u32be(w, (uint32_t)(v >> 32));
    wb_u32be(w, (uint32_t)v);
}

static void wb_raw(wbuf *w, const void *data, size_t n)
{
    wb_grow(w, n);
    memcpy(w->p + w->len, data, n);
    w->len += n;
}

static void wb_uvarint(wbuf *w, uint64_t v)
{
    while (v >= 0x80) {
        wb_u8(w, (uint8_t)((v & 0x7fu) | 0x80u));
        v >>= 7;
    }
    wb_u8(w, (uint8_t)v);
}

static void wb_str(wbuf *w, const char *s)
{
    size_t n = strlen(s);
    wb_uvarint(w, n);
    wb_raw(w, s, n);
}

static void pb_bytes(wbuf *w, uint32_t field, const void *data, size_t n)
{
    wb_uvarint(w, ((uint64_t)field << 3) | 2u);
    wb_uvarint(w, n);
    wb_raw(w, data, n);
}

static void pb_varint(wbuf *w, uint32_t field, uint64_t v)
{
    wb_uvarint(w, ((uint64_t)field << 3) | 0u);
    wb_uvarint(w, v);
}

/* Wraps raw bytes in a valid RFC 1950 zlib stream using uncompressed DEFLATE blocks. */
static void wrap_zlib_stored(const uint8_t *in, size_t len, wbuf *out)
{
    wb_u8(out, 0x78);
    wb_u8(out, 0x01);
    size_t pos = 0;
    do {
        size_t chunk = len - pos;
        if (chunk > 65535)
            chunk = 65535;
        int last = (pos + chunk >= len);
        wb_u8(out, last ? 0x01 : 0x00);
        uint16_t l16 = (uint16_t)chunk;
        uint16_t nl16 = (uint16_t)~l16;
        wb_u8(out, (uint8_t)(l16 & 0xff));
        wb_u8(out, (uint8_t)(l16 >> 8));
        wb_u8(out, (uint8_t)(nl16 & 0xff));
        wb_u8(out, (uint8_t)(nl16 >> 8));
        if (chunk)
            wb_raw(out, in + pos, chunk);
        pos += chunk;
    } while (pos < len);

    uint32_t s1 = 1, s2 = 0;
    for (size_t i = 0; i < len; i++) {
        s1 = (s1 + in[i]) % 65521u;
        s2 = (s2 + s1) % 65521u;
    }
    wb_u32be(out, (s2 << 16) | s1);
}

static void write_file_bytes(const char *path, const uint8_t *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    REQUIRE(f != NULL);
    REQUIRE(fwrite(data, 1, len, f) == len);
    fclose(f);
}

static void test_inflate(void)
{
    const char *msg = "hello nekocore inflate test 1234567890!";
    wbuf z = { 0 };
    wrap_zlib_stored((const uint8_t *)msg, strlen(msg), &z);

    uint8_t *out = NULL;
    size_t out_len = 0;
    REQUIRE(nk_zlib_inflate(z.p, z.len, 4096, &out, &out_len) == 0);
    REQUIRE(out_len == strlen(msg));
    REQUIRE(memcmp(out, msg, out_len) == 0);
    free(out);

    /* Corrupt Adler-32 must fail */
    z.p[z.len - 1] ^= 0xff;
    REQUIRE(nk_zlib_inflate(z.p, z.len, 4096, &out, &out_len) != 0);
    free(z.p);

    /* Real zlib fixed-Huffman vector for "hello hello hello world" */
    static const uint8_t fix_z[] = {
        0x78, 0xda, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40,
        0x22, 0xcb, 0xf3, 0x8b, 0x72, 0x52, 0x00, 0x68, 0x7d, 0x08, 0xc5
    };
    REQUIRE(nk_zlib_inflate(fix_z, sizeof(fix_z), 4096, &out, &out_len) == 0);
    REQUIRE(out_len == 23);
    REQUIRE(memcmp(out, "hello hello hello world", 23) == 0);
    free(out);

    /* Real zlib dynamic-Huffman vector (670 bytes) */
    static const uint8_t dyn_z[] = {
        0x78, 0xda, 0x4b, 0x4c, 0x4a, 0x4e, 0x49, 0x4d, 0x4b, 0xcf, 0xc8, 0xcc,
        0xca, 0xce, 0xc9, 0xcd, 0xcb, 0x2f, 0x28, 0x2c, 0x2a, 0x2e, 0x29, 0x2d,
        0x2b, 0xaf, 0xa8, 0xac, 0x4a, 0x1c, 0x95, 0x19, 0x41, 0x32, 0x06, 0x86,
        0x46, 0xc6, 0x26, 0xa6, 0x66, 0xe6, 0x16, 0x96, 0x83, 0x89, 0x05, 0x00,
        0x5b, 0x9a, 0xfd, 0x30
    };
    REQUIRE(nk_zlib_inflate(dyn_z, sizeof(dyn_z), 4096, &out, &out_len) == 0);
    REQUIRE(out_len == 670);
    REQUIRE(memcmp(out, "abcdefghijklmnopqrstuvwxyz", 26) == 0);
    REQUIRE(memcmp(out + 660, "0123456789", 10) == 0);
    free(out);
}

static void test_sniff(void)
{
    /* Minimal TLS ClientHello with SNI = "ya.ru" */
    wbuf ch = { 0 };
    const char *sni = "ya.ru";
    size_t snil = strlen(sni);
    wbuf ext = { 0 };
    wb_u16be(&ext, 0x0000); /* server_name */
    wb_u16be(&ext, (uint16_t)(snil + 5));
    wb_u16be(&ext, (uint16_t)(snil + 3));
    wb_u8(&ext, 0x00);
    wb_u16be(&ext, (uint16_t)snil);
    wb_raw(&ext, sni, snil);

    wbuf body = { 0 };
    wb_u16be(&body, 0x0303);
    uint8_t rnd[32] = { 0 };
    wb_raw(&body, rnd, sizeof(rnd));
    wb_u8(&body, 0); /* session_id */
    wb_u16be(&body, 2);
    wb_u16be(&body, 0x1301);
    wb_u8(&body, 1);
    wb_u8(&body, 0);
    wb_u16be(&body, (uint16_t)ext.len);
    wb_raw(&body, ext.p, ext.len);

    wb_u8(&ch, 0x16);
    wb_u8(&ch, 0x03);
    wb_u8(&ch, 0x01);
    wb_u16be(&ch, (uint16_t)(body.len + 4));
    wb_u8(&ch, 0x01);
    wb_u8(&ch, 0x00);
    wb_u16be(&ch, (uint16_t)body.len);
    wb_raw(&ch, body.p, body.len);

    char host[256] = { 0 };
    REQUIRE(nk_sniff_host(ch.p, ch.len, host) == 1);
    REQUIRE(strcmp(host, "ya.ru") == 0);

    /* SNI containing NUL byte must be rejected */
    ch.p[ch.len - 2] = '\0';
    REQUIRE(nk_sniff_host(ch.p, ch.len, host) == 0);

    free(ext.p);
    free(body.p);
    free(ch.p);

    const char *http = "GET /index.html HTTP/1.1\r\nHost: Example.ORG:8080\r\n\r\n";
    memset(host, 0, sizeof(host));
    REQUIRE(nk_sniff_host((const uint8_t *)http, strlen(http), host) == 1);
    REQUIRE(strcmp(host, "Example.ORG") == 0);

    /* Bracketed IPv6 Host header must strip brackets and port */
    const char *http6 = "GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n";
    memset(host, 0, sizeof(host));
    REQUIRE(nk_sniff_host((const uint8_t *)http6, strlen(http6), host) == 1);
    REQUIRE(strcmp(host, "2001:db8::1") == 0);
}

static void build_xray_domain(wbuf *out, uint64_t type, const char *val, const char *attr)
{
    wbuf d = { 0 };
    if (type)
        pb_varint(&d, 1, type);
    pb_bytes(&d, 2, val, strlen(val));
    if (attr) {
        wbuf a = { 0 };
        pb_bytes(&a, 1, attr, strlen(attr));
        pb_varint(&a, 2, 1);
        pb_bytes(&d, 3, a.p, a.len);
        free(a.p);
    }
    pb_bytes(out, 2, d.p, d.len);
    free(d.p);
}

static void test_xray_dat_and_singbox_files(void)
{
    char dir[] = "/tmp/nk_geo_test_XXXXXX";
    REQUIRE(mkdtemp(dir) != NULL);

    /* 1. Build Xray geosite.dat with UNUSED, CATEGORY-RU, and CATEGORY-ADS-ALL */
    wbuf gs_list = { 0 };
    {
        wbuf unused = { 0 };
        pb_bytes(&unused, 1, "UNUSED", 6);
        build_xray_domain(&unused, 2, "never-loaded.invalid", NULL);
        pb_bytes(&gs_list, 1, unused.p, unused.len);
        free(unused.p);

        wbuf ru = { 0 };
        pb_bytes(&ru, 1, "CATEGORY-RU", 11);
        build_xray_domain(&ru, 2, "yandex.ru", NULL);      /* root domain */
        build_xray_domain(&ru, 3, "only.exact.ru", NULL);  /* full */
        build_xray_domain(&ru, 0, "gosuslugi", NULL);      /* plain/keyword */
        build_xray_domain(&ru, 1, "^mail-[0-9]+\\.ru$", NULL);
        build_xray_domain(&ru, 2, "cn-tagged.ru", "cn");
        pb_bytes(&gs_list, 1, ru.p, ru.len);
        free(ru.p);

        wbuf ads = { 0 };
        pb_bytes(&ads, 1, "CATEGORY-ADS-ALL", 16);
        build_xray_domain(&ads, 2, "doubleclick.net", NULL);
        pb_bytes(&gs_list, 1, ads.p, ads.len);
        free(ads.p);
    }
    char gs_path[256];
    snprintf(gs_path, sizeof(gs_path), "%s/geosite.dat", dir);
    write_file_bytes(gs_path, gs_list.p, gs_list.len);
    free(gs_list.p);

    /* 2. Build Xray geoip.dat with RU (77.88.8.0/24 + 2a02:6b8::/32) */
    wbuf gi_list = { 0 };
    {
        wbuf ru = { 0 };
        pb_bytes(&ru, 1, "RU", 2);
        wbuf c4 = { 0 };
        uint8_t ip4[4] = { 77, 88, 8, 0 };
        pb_bytes(&c4, 1, ip4, 4);
        pb_varint(&c4, 2, 24);
        pb_bytes(&ru, 2, c4.p, c4.len);
        free(c4.p);

        wbuf c6 = { 0 };
        uint8_t ip6[16] = { 0x2a, 0x02, 0x06, 0xb8 };
        pb_bytes(&c6, 1, ip6, 16);
        pb_varint(&c6, 2, 32);
        pb_bytes(&ru, 2, c6.p, c6.len);
        free(c6.p);

        pb_bytes(&gi_list, 1, ru.p, ru.len);
        free(ru.p);
    }
    char gi_path[256];
    snprintf(gi_path, sizeof(gi_path), "%s/geoip.dat", dir);
    write_file_bytes(gi_path, gi_list.p, gi_list.len);
    free(gi_list.p);

    /* 3. Build sing-box legacy geosite.db (version 0) with tag "vk" */
    wbuf gs_db = { 0 };
    {
        wbuf body = { 0 };
        wb_u8(&body, 1); /* RuleTypeDomainSuffix */
        wb_str(&body, "vk.com");

        wb_u8(&gs_db, 0); /* version 0 */
        wb_uvarint(&gs_db, 1);
        wb_str(&gs_db, "vk");
        wb_uvarint(&gs_db, 0); /* offset 0 */
        wb_uvarint(&gs_db, 1); /* 1 item */
        wb_raw(&gs_db, body.p, body.len);
        free(body.p);
    }
    char db_path[256];
    snprintf(db_path, sizeof(db_path), "%s/custom.db", dir);
    write_file_bytes(db_path, gs_db.p, gs_db.len);
    free(gs_db.p);

    /* 4. Build sing-box .srs v2 binary rule-set with keyword + IP range (2 rules) */
    wbuf srs_plain = { 0 };
    {
        wb_uvarint(&srs_plain, 2); /* 2 rules */
        wb_u8(&srs_plain, 0);      /* default rule 0: domain_keyword */
        wb_u8(&srs_plain, 3);      /* ruleItemDomainKeyword */
        wb_uvarint(&srs_plain, 1);
        wb_str(&srs_plain, "tracker-srs");
        wb_u8(&srs_plain, 0xff);   /* ruleItemFinal */
        wb_u8(&srs_plain, 0);      /* invert = false */

        wb_u8(&srs_plain, 0);      /* default rule 1: ip_cidr (198.18.10.0 - 198.18.10.255) */
        wb_u8(&srs_plain, 6);      /* ruleItemIPCIDR */
        wb_u8(&srs_plain, 1);      /* ipset version 1 */
        wb_u64be(&srs_plain, 1);   /* 1 range */
        wb_uvarint(&srs_plain, 4);
        uint8_t ip_lo[4] = { 198, 18, 10, 0 };
        uint8_t ip_hi[4] = { 198, 18, 10, 255 };
        wb_raw(&srs_plain, ip_lo, 4);
        wb_uvarint(&srs_plain, 4);
        wb_raw(&srs_plain, ip_hi, 4);
        wb_u8(&srs_plain, 0xff);
        wb_u8(&srs_plain, 0);
    }
    wbuf srs_bin = { 0 };
    wb_raw(&srs_bin, "SRS", 3);
    wb_u8(&srs_bin, 2);
    wrap_zlib_stored(srs_plain.p, srs_plain.len, &srs_bin);
    char srs_path[256];
    snprintf(srs_path, sizeof(srs_path), "%s/ads.srs", dir);
    write_file_bytes(srs_path, srs_bin.p, srs_bin.len);
    free(srs_plain.p);
    free(srs_bin.p);

    /* 5. Build sing-box .json source rule-set */
    const char *json_rs = "{\"version\":2,\"rules\":[{\"domain_suffix\":[\"local-corp.example\"],\"ip_cidr\":[\"198.51.100.0/24\"]}]}";
    char jrs_path[256];
    snprintf(jrs_path, sizeof(jrs_path), "%s/corp.json", dir);
    write_file_bytes(jrs_path, (const uint8_t *)json_rs, strlen(json_rs));

    /* 6. Config combining Xray routing + sing-box route rule_sets */
    char cfg_json[4096];
    snprintf(cfg_json, sizeof(cfg_json),
             "{"
             "\"outbounds\":["
             "  {\"tag\":\"proxy\",\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"203.0.113.10\",\"port\":443,\"users\":[{\"id\":\"11111111-1111-4111-8111-111111111111\"}]}]},\"streamSettings\":{\"network\":\"tcp\",\"security\":\"none\"}},"
             "  {\"tag\":\"direct\",\"protocol\":\"freedom\"},"
             "  {\"tag\":\"block\",\"protocol\":\"blackhole\"}"
             "],"
             "\"routing\":{\"rules\":["
             "  {\"type\":\"field\",\"domain\":[\"geosite:category-ads-all\"],\"outboundTag\":\"block\"},"
             "  {\"type\":\"field\",\"domain\":[\"geosite:category-ru@cn\"],\"outboundTag\":\"block\"},"
             "  {\"type\":\"field\",\"domain\":[\"geosite:category-ru\",\"ext:custom.db:vk\"],\"outboundTag\":\"direct\"},"
             "  {\"type\":\"field\",\"ip\":[\"geoip:private\",\"geoip:ru\"],\"outboundTag\":\"direct\"}"
             "]},"
             "\"route\":{"
             "  \"rule_set\":["
             "    {\"tag\":\"srs-ads\",\"type\":\"local\",\"format\":\"binary\",\"path\":\"ads.srs\"},"
             "    {\"tag\":\"json-corp\",\"type\":\"local\",\"format\":\"source\",\"path\":\"corp.json\"}"
             "  ],"
             "  \"rules\":["
             "    {\"rule_set\":[\"srs-ads\"],\"action\":\"reject\"},"
             "    {\"rule_set\":[\"json-corp\"],\"outbound\":\"direct\"}"
             "  ]"
             "}"
             "}");

    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_config *cfg = nk_config_load_string(cfg_json, strlen(cfg_json), &err);
    REQUIRE(cfg != NULL);

    char rerr[256] = { 0 };
    nk_router *rt = nk_router_build(&cfg->profiles[0], dir, rerr, sizeof(rerr));
    REQUIRE(rt != NULL);
    REQUIRE(nk_router_has_rules(rt) == 1);

    /* Xray geosite: block, @attr, root domain, full, keyword, regex */
    REQUIRE(nk_router_match(rt, "socks-in", 0, "ad.doubleclick.net", NULL, 443) == NK_ROUTE_BLOCK);
    REQUIRE(nk_router_match(rt, "socks-in", 0, "sub.cn-tagged.ru", NULL, 443) == NK_ROUTE_BLOCK);
    REQUIRE(nk_router_match(rt, "socks-in", 0, "yandex.ru", NULL, 443) == NK_ROUTE_DIRECT);
    REQUIRE(nk_router_match(rt, "socks-in", 0, "maps.yandex.ru", NULL, 443) == NK_ROUTE_DIRECT);
    REQUIRE(nk_router_match(rt, "socks-in", 0, "notyandex.ru", NULL, 443) == NK_ROUTE_PROXY);
    REQUIRE(nk_router_match(rt, "socks-in", 0, "only.exact.ru", NULL, 443) == NK_ROUTE_DIRECT);
    REQUIRE(nk_router_match(rt, "socks-in", 0, "sub.only.exact.ru", NULL, 443) == NK_ROUTE_PROXY);
    REQUIRE(nk_router_match(rt, "socks-in", 0, "my-gosuslugi-portal.org", NULL, 443) == NK_ROUTE_DIRECT);
    REQUIRE(nk_router_match(rt, "socks-in", 0, "mail-42.ru", NULL, 443) == NK_ROUTE_DIRECT);
    /* Unused tag must not have been loaded */
    REQUIRE(nk_router_match(rt, "socks-in", 0, "never-loaded.invalid", NULL, 443) == NK_ROUTE_PROXY);

    /* sing-box legacy geosite.db */
    REQUIRE(nk_router_match(rt, "socks-in", 0, "m.vk.com", NULL, 443) == NK_ROUTE_DIRECT);

    /* Xray geoip: private, NAT64 private, IPv4 RU, IPv6 RU, IPv4-mapped IPv6, non-RU */
    REQUIRE(nk_router_match(rt, "tun-in", 0, "192.168.1.1", "192.168.1.1", 80) == NK_ROUTE_DIRECT);
    REQUIRE(nk_router_match(rt, "tun-in", 0, "64:ff9b::10.0.0.1", "64:ff9b::10.0.0.1", 80) == NK_ROUTE_DIRECT);
    REQUIRE(nk_router_match(rt, "tun-in", 0, "77.88.8.8", "77.88.8.8", 443) == NK_ROUTE_DIRECT);
    REQUIRE(nk_router_match(rt, "tun-in", 0, "::ffff:77.88.8.8", "::ffff:77.88.8.8", 443) == NK_ROUTE_DIRECT);
    REQUIRE(nk_router_match(rt, "tun-in", 0, "2a02:6b8::1", "2a02:6b8::1", 443) == NK_ROUTE_DIRECT);
    REQUIRE(nk_router_match(rt, "tun-in", 0, "1.1.1.1", "1.1.1.1", 443) == NK_ROUTE_PROXY);

    /* sing-box .srs binary rule-set & .json source rule-set */
    REQUIRE(nk_router_match(rt, "socks-in", 0, "x.tracker-srs.io", NULL, 443) == NK_ROUTE_BLOCK);
    REQUIRE(nk_router_match(rt, "tun-in", 0, "198.18.10.42", "198.18.10.42", 443) == NK_ROUTE_BLOCK);
    REQUIRE(nk_router_match(rt, "socks-in", 0, "api.local-corp.example", "198.51.100.7", 443) == NK_ROUTE_DIRECT);
    REQUIRE(nk_router_match(rt, "socks-in", 0, "google.com", "8.8.8.8", 443) == NK_ROUTE_PROXY);

    nk_router_free(rt);
    nk_config_free(cfg);

    /* Regression: malformed CIDR "1.2.3.4/" must NOT become 0.0.0.0/0 */
    {
        const char *bad_cidr =
            "{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\","
            "\"settings\":{\"vnext\":[{\"address\":\"203.0.113.10\",\"port\":443,"
            "\"users\":[{\"id\":\"11111111-1111-4111-8111-111111111111\"}]}]}}],"
            "\"routing\":{\"rules\":[{\"ip\":[\"1.2.3.4/\"],\"outboundTag\":\"direct\"}]}}";
        nk_config *c2 = nk_config_load_string(bad_cidr, strlen(bad_cidr), &err);
        REQUIRE(c2 != NULL);
        nk_router *r2 = nk_router_build(&c2->profiles[0], dir, rerr, sizeof(rerr));
        REQUIRE(r2 != NULL);
        REQUIRE(nk_router_match(r2, "socks-in", 0, "8.8.8.8", "8.8.8.8", 443) == NK_ROUTE_PROXY);
        nk_router_free(r2);
        nk_config_free(c2);
    }

    /* Regression: malformed .srs with huge rule count must fail cleanly (no OOM/bomb) */
    {
        wbuf bomb_plain = { 0 };
        wb_uvarint(&bomb_plain, 60000); /* claims 60000 rules in 4 bytes */
        wb_u8(&bomb_plain, 0);
        wb_u8(&bomb_plain, 0xff);
        wb_u8(&bomb_plain, 0);
        wbuf bomb_bin = { 0 };
        wb_raw(&bomb_bin, "SRS", 3);
        wb_u8(&bomb_bin, 2);
        wrap_zlib_stored(bomb_plain.p, bomb_plain.len, &bomb_bin);
        char bomb_path[256];
        snprintf(bomb_path, sizeof(bomb_path), "%s/bomb.srs", dir);
        write_file_bytes(bomb_path, bomb_bin.p, bomb_bin.len);
        free(bomb_plain.p);
        free(bomb_bin.p);

        const char *bomb_cfg =
            "{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\","
            "\"settings\":{\"vnext\":[{\"address\":\"203.0.113.10\",\"port\":443,"
            "\"users\":[{\"id\":\"11111111-1111-4111-8111-111111111111\"}]}]}}],"
            "\"route\":{\"rule_set\":[{\"tag\":\"b\",\"type\":\"local\",\"path\":\"bomb.srs\"}],"
            "\"rules\":[{\"rule_set\":[\"b\"],\"action\":\"reject\"}]}}";
        nk_config *c3 = nk_config_load_string(bomb_cfg, strlen(bomb_cfg), &err);
        REQUIRE(c3 != NULL);
        nk_router *r3 = nk_router_build(&c3->profiles[0], dir, rerr, sizeof(rerr));
        REQUIRE(r3 != NULL);
        REQUIRE(nk_router_match(r3, "socks-in", 0, "example.com", NULL, 443) == NK_ROUTE_PROXY);
        nk_router_free(r3);
        nk_config_free(c3);
        unlink(bomb_path);
    }

    unlink(gs_path);
    unlink(gi_path);
    unlink(db_path);
    unlink(srs_path);
    unlink(jrs_path);
    rmdir(dir);
}

static void test_router_needs_sniff(void)
{
    nk_error err = { 0 };
    char rerr[128] = { 0 };
    const char *port_only =
        "{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\","
        "\"settings\":{\"vnext\":[{\"address\":\"203.0.113.10\",\"port\":443,"
        "\"users\":[{\"id\":\"11111111-1111-4111-8111-111111111111\"}]}]}}],"
        "\"routing\":{\"rules\":[{\"type\":\"field\",\"network\":\"udp\","
        "\"port\":\"443\",\"outboundTag\":\"block\"}]}}";
    nk_config *c = nk_config_load_string(port_only, strlen(port_only), &err);
    REQUIRE(c != NULL);
    nk_router *r = nk_router_build(&c->profiles[0], NULL, rerr, sizeof(rerr));
    REQUIRE(r != NULL);
    REQUIRE(nk_router_has_rules(r));
    REQUIRE(!nk_router_needs_sniff(r));
    REQUIRE(nk_router_match(r, "tun-in", 1, NULL, "1.1.1.1", 443) == NK_ROUTE_BLOCK);
    REQUIRE(nk_router_match(r, "tun-in", 0, NULL, "1.1.1.1", 443) == NK_ROUTE_PROXY);
    REQUIRE(nk_router_match(r, "tun-in", 1, NULL, "1.1.1.1", 53) == NK_ROUTE_PROXY);
    nk_router_free(r);
    nk_config_free(c);

    const char *with_dom =
        "{\"outbounds\":[{\"tag\":\"p\",\"protocol\":\"vless\","
        "\"settings\":{\"vnext\":[{\"address\":\"203.0.113.10\",\"port\":443,"
        "\"users\":[{\"id\":\"11111111-1111-4111-8111-111111111111\"}]}]}}],"
        "\"routing\":{\"rules\":[{\"type\":\"field\",\"domain\":[\"domain:example.com\"],"
        "\"outboundTag\":\"direct\"}]}}";
    c = nk_config_load_string(with_dom, strlen(with_dom), &err);
    REQUIRE(c != NULL);
    r = nk_router_build(&c->profiles[0], NULL, rerr, sizeof(rerr));
    REQUIRE(r != NULL);
    REQUIRE(nk_router_needs_sniff(r));
    nk_router_free(r);
    nk_config_free(c);
}

int main(void)
{
    test_inflate();
    test_sniff();
    test_xray_dat_and_singbox_files();
    test_router_needs_sniff();
    printf("test_geo ok\n");
    return 0;
}
