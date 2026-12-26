/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

static int failures;

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static int hex2bin(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = 0;
    while (hex[0] && hex[1] && n < cap) {
        unsigned v;
        if (sscanf(hex, "%2x", &v) != 1)
            return -1;
        out[n++] = (uint8_t)v;
        hex += 2;
    }
    return (int)n;
}

int main(void)
{
    /* SHA-256("abc") */
    uint8_t h[32];
    CHECK(nk_sha256("abc", 3, h) == 0);
    CHECK(h[0] == 0xba && h[1] == 0x78 && h[31] == 0xad);

    /* RFC 5869 test case 1 */
    uint8_t ikm[22], salt[13], info[10], prk[32], okm[42], want[42];
    memset(ikm, 0x0b, sizeof(ikm));
    CHECK(hex2bin("000102030405060708090a0b0c", salt, sizeof(salt)) == 13);
    CHECK(hex2bin("f0f1f2f3f4f5f6f7f8f9", info, sizeof(info)) == 10);
    CHECK(nk_hkdf_extract_sha256(salt, sizeof(salt), ikm, sizeof(ikm), prk) == 0);
    CHECK(hex2bin("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", want, 32) == 32);
    CHECK(!memcmp(prk, want, 32));
    CHECK(nk_hkdf_expand_sha256(prk, info, sizeof(info), okm, sizeof(okm)) == 0);
    CHECK(hex2bin("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", want, 42) == 42);
    CHECK(!memcmp(okm, want, 42));

    /* RFC 7748 X25519 */
    uint8_t apriv[32], apub[32], bpriv[32], bpub[32], shared[32], expect[32];
    CHECK(hex2bin("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", apriv, 32) == 32);
    CHECK(hex2bin("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", apub, 32) == 32);
    CHECK(hex2bin("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", bpriv, 32) == 32);
    CHECK(hex2bin("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", bpub, 32) == 32);
    CHECK(hex2bin("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", expect, 32) == 32);
    CHECK(nk_x25519_shared(shared, apriv, bpub) == 0);
    CHECK(!memcmp(shared, expect, 32));
    CHECK(nk_x25519_shared(shared, bpriv, apub) == 0);
    CHECK(!memcmp(shared, expect, 32));

    /* RFC 7748 test vectors 1 & 2 */
    CHECK(hex2bin("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", apriv, 32) == 32);
    CHECK(hex2bin("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", bpub, 32) == 32);
    CHECK(hex2bin("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", expect, 32) == 32);
    CHECK(nk_x25519_shared(shared, apriv, bpub) == 0);
    CHECK(!memcmp(shared, expect, 32));

    CHECK(hex2bin("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", apriv, 32) == 32);
    CHECK(hex2bin("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", bpub, 32) == 32);
    CHECK(hex2bin("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957", expect, 32) == 32);
    CHECK(nk_x25519_shared(shared, apriv, bpub) == 0);
    CHECK(!memcmp(shared, expect, 32));

    uint8_t p1[32], s1[32], p2[32], s2[32], sh1[32], sh2[32];
    CHECK(nk_x25519_keypair(p1, s1) == 0);
    CHECK(nk_x25519_keypair(p2, s2) == 0);
    CHECK(nk_x25519_shared(sh1, s1, p2) == 0);
    CHECK(nk_x25519_shared(sh2, s2, p1) == 0);
    CHECK(!memcmp(sh1, sh2, 32));

    /* AEAD round trips */
    const int algs[] = { NK_AEAD_AES128GCM, NK_AEAD_AES256GCM, NK_AEAD_CHACHA20POLY1305 };
    for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        uint8_t key[32], nonce[12], plain[100], ct[128], back[128];
        memset(key, (int)i + 1, sizeof(key));
        memset(nonce, 2, sizeof(nonce));
        for (int j = 0; j < 100; j++)
            plain[j] = (uint8_t)j;
        size_t clen = 0, plen = 0;
        CHECK(nk_aead_seal(algs[i], key, nonce, (const uint8_t *)"aad", 3, plain, sizeof(plain),
                           ct, &clen) == 0);
        CHECK(clen == sizeof(plain) + 16);
        CHECK(nk_aead_open(algs[i], key, nonce, (const uint8_t *)"aad", 3, ct, clen, back,
                           &plen) == 0);
        CHECK(plen == sizeof(plain) && !memcmp(back, plain, sizeof(plain)));
        ct[3] ^= 1;
        CHECK(nk_aead_open(algs[i], key, nonce, (const uint8_t *)"aad", 3, ct, clen, back,
                           &plen) != 0);
    }

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    printf("test_crypto ok\n");
    return 0;
}
