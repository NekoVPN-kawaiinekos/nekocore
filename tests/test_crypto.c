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
    /* SHA-256("abc") — full 32 bytes */
    uint8_t h[32], sha256_abc[32];
    CHECK(nk_sha256("abc", 3, h) == 0);
    CHECK(hex2bin("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                  sha256_abc, 32) == 32);
    CHECK(!memcmp(h, sha256_abc, 32));

    /* SHA-1("abc") and SHA-1("") */
    uint8_t s1h[20], s1w[20];
    CHECK(nk_sha1("abc", 3, s1h) == 0);
    CHECK(hex2bin("a9993e364706816aba3e25717850c26c9cd0d89d", s1w, 20) == 20);
    CHECK(!memcmp(s1h, s1w, 20));
    CHECK(nk_sha1("", 0, s1h) == 0);
    CHECK(hex2bin("da39a3ee5e6b4b0d3255bfef95601890afd80709", s1w, 20) == 20);
    CHECK(!memcmp(s1h, s1w, 20));

    /* SHA-512("abc") — FIPS 180-4 */
    uint8_t h512[64], w512[64];
    CHECK(nk_sha512("abc", 3, h512) == 0);
    CHECK(hex2bin("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                  "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                  w512, 64) == 64);
    CHECK(!memcmp(h512, w512, 64));

    /* HMAC-SHA-512 RFC 4231 test case 1 */
    {
        uint8_t k[20];
        memset(k, 0x0b, sizeof(k));
        CHECK(nk_hmac_sha512(k, sizeof(k), (const uint8_t *)"Hi There", 8, h512) == 0);
        CHECK(hex2bin("87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
                      "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
                      w512, 64) == 64);
        CHECK(!memcmp(h512, w512, 64));
    }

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

    /* AEAD round trips + ctx API + tag-fail zeroing */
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
        memset(back, 0xaa, sizeof(back));
        CHECK(nk_aead_open(algs[i], key, nonce, (const uint8_t *)"aad", 3, ct, clen, back,
                           &plen) != 0);
        /* Verify failed decryption zeroes plaintext output buffer */
        uint8_t zeros[100] = { 0 };
        CHECK(!memcmp(back, zeros, sizeof(plain)));

        nk_aead_ctx *ctx = nk_aead_ctx_new(algs[i], key);
        CHECK(ctx != NULL);
        if (ctx) {
            CHECK(nk_aead_ctx_seal(ctx, nonce, (const uint8_t *)"aad", 3, plain, sizeof(plain),
                                   ct, &clen) == 0);
            CHECK(nk_aead_ctx_open(ctx, nonce, (const uint8_t *)"aad", 3, ct, clen, back,
                                   &plen) == 0);
            CHECK(plen == sizeof(plain) && !memcmp(back, plain, sizeof(plain)));
            ct[5] ^= 0x80;
            CHECK(nk_aead_ctx_open(ctx, nonce, (const uint8_t *)"aad", 3, ct, clen, back,
                                   &plen) != 0);
            static const size_t sizes[] = {0, 1, 15, 16, 17, 63, 64, 65, 1350, 16383, 16384};
            static uint8_t input[16385], ref[16401], wire[16401];
            for (size_t j = 0; j < sizeof(sizes) / sizeof(*sizes); ++j) {
                size_t n = sizes[j], expected = 0;
                uint8_t hdr[5] = {23, 3, 3, (uint8_t)((n + 17) >> 8), (uint8_t)(n + 17)};
                uint8_t iv[12] = {0};
                iv[11] = (uint8_t)(j + 1);
                memset(input, 0x5c, n);
                input[n] = j % 2 ? 22 : 23;
                CHECK(!nk_aead_seal(algs[i], key, iv, hdr, 5, input, n + 1, ref, &expected));
                CHECK(!nk_aead_ctx_seal_tls13(ctx, iv, hdr, input, n, input[n], wire, &clen));
                CHECK(clen == n + 17 && expected == clen && !memcmp(ref, wire, clen));
            }
            CHECK(nk_aead_ctx_seal_tls13(ctx, nonce, input, input, 16385, 23, wire, &clen) < 0);
            nk_aead_ctx_free(ctx);
        }
    }

    /* X25519 low-order points must be rejected */
    {
        uint8_t zero[32] = { 0 };
        uint8_t order8[32];
        CHECK(hex2bin("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
                      order8, 32) == 32);
        CHECK(nk_x25519_shared(shared, s1, zero) != 0);
        CHECK(nk_x25519_shared(shared, s1, order8) != 0);
    }

    /* HKDF-Expand max length guard (> 255*32) */
    {
        uint8_t dummy[1];
        CHECK(nk_hkdf_expand_sha256(prk, NULL, 0, dummy, 256 * 32) != 0);
    }

    /* RFC 8032 Section 7.1 Ed25519 test vectors 1, 2, 3 + negative cases */
    {
        uint8_t pub[32], sig[64];
        /* Vector 1: empty message */
        CHECK(hex2bin("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pub, 32) == 32);
        CHECK(hex2bin("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                      "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", sig, 64) == 64);
        CHECK(nk_ed25519_verify(sig, (const uint8_t *)"", 0, pub) == 0);
        sig[0] ^= 1;
        CHECK(nk_ed25519_verify(sig, (const uint8_t *)"", 0, pub) != 0);
        sig[0] ^= 1;
        /* Non-canonical S >= L must be rejected */
        uint8_t bad_sig[64];
        memcpy(bad_sig, sig, 64);
        memset(bad_sig + 32, 0xff, 32);
        CHECK(nk_ed25519_verify(bad_sig, (const uint8_t *)"", 0, pub) != 0);

        /* Vector 2: 1-byte message 0x72 */
        uint8_t m2[1] = { 0x72 };
        CHECK(hex2bin("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", pub, 32) == 32);
        CHECK(hex2bin("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                      "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00", sig, 64) == 64);
        CHECK(nk_ed25519_verify(sig, m2, 1, pub) == 0);
        m2[0] ^= 1;
        CHECK(nk_ed25519_verify(sig, m2, 1, pub) != 0);

        /* Vector 3: 2-byte message 0xaf82 */
        uint8_t m3[2] = { 0xaf, 0x82 };
        CHECK(hex2bin("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", pub, 32) == 32);
        CHECK(hex2bin("6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                      "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a", sig, 64) == 64);
        CHECK(nk_ed25519_verify(sig, m3, 2, pub) == 0);
    }

    /* Constant-time memcmp & strict UUID parsing */
    {
        uint8_t u[16];
        CHECK(nk_ct_memcmp("abcd", "abcd", 4) == 0);
        CHECK(nk_ct_memcmp("abcd", "abce", 4) != 0);
        CHECK(nk_uuid_parse(NULL, u) != 0);
        CHECK(nk_uuid_parse("7cfd6f71-01cb-493b-b7f6-f4aa3f15f39e", u) == 0);
        CHECK(nk_uuid_parse("7cfd6f71-01cb-493b-b7f6-f4aa3f15f39eEXTRA", u) != 0);
    }

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    printf("test_crypto ok\n");
    return 0;
}
