/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static void hex_to_bytes(const char *hex, uint8_t *out, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        int hi = hex[i * 2] <= '9' ? hex[i * 2] - '0' : (hex[i * 2] | 32) - 'a' + 10;
        int lo = hex[i * 2 + 1] <= '9' ? hex[i * 2 + 1] - '0' : (hex[i * 2 + 1] | 32) - 'a' + 10;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
}

static void fill_b3_pattern(uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++)
        buf[i] = (uint8_t)(i % 251u);
}

static void test_blake3_vectors(void)
{
    /* Official BLAKE3 test vectors (BLAKE3-team/BLAKE3 test_vectors.json) */
    static const struct {
        size_t len;
        const char *hex;
    } vecs[] = {
        { 0,    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262" },
        { 3,    "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f" },
        { 64,   "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98" },
        { 1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7" },
        { 1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444" },
        { 2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a" },
        { 3073, "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3" },
    };

    uint8_t *buf = (uint8_t *)malloc(4096);
    CHECK(buf != NULL);
    fill_b3_pattern(buf, 4096);

    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        uint8_t got[32], want[32];
        hex_to_bytes(vecs[i].hex, want, 32);
        nk_blake3_hash(buf, vecs[i].len, got);
        CHECK(memcmp(got, want, 32) == 0);
    }

    /* Official BLAKE3 DeriveKey test vectors (context: "BLAKE3 2019-12-27 16:29:52 test vectors context") */
    const char *ctx = "BLAKE3 2019-12-27 16:29:52 test vectors context";
    uint8_t dk0[32], want_dk0[32], dk3[32], want_dk3[32], dk1025[32], want_dk1025[32];
    hex_to_bytes("2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d", want_dk0, 32);
    hex_to_bytes("440aba35cb006b61fc17c0529255de438efc06a8c9ebf3f2ddac3b5a86705797", want_dk3, 32);
    hex_to_bytes("effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb", want_dk1025, 32);

    nk_blake3_derive_key(dk0, (const uint8_t *)ctx, strlen(ctx), buf, 0);
    nk_blake3_derive_key(dk3, (const uint8_t *)ctx, strlen(ctx), buf, 3);
    nk_blake3_derive_key(dk1025, (const uint8_t *)ctx, strlen(ctx), buf, 1025);
    CHECK(memcmp(dk0, want_dk0, 32) == 0);
    CHECK(memcmp(dk3, want_dk3, 32) == 0);
    CHECK(memcmp(dk1025, want_dk1025, 32) == 0);

    /* Multi-chunk context (1216 bytes, like ML-KEM-768+X25519 PFS key) is deterministic
     * and sensitive to single-bit flips in the 2nd chunk (>1024B). */
    uint8_t dkm1[32], dkm2[32];
    nk_blake3_derive_key(dkm1, buf, 1216, buf, 96);
    buf[1200] ^= 0x01;
    nk_blake3_derive_key(dkm2, buf, 1216, buf, 96);
    CHECK(memcmp(dkm1, dkm2, 32) != 0);
    buf[1200] ^= 0x01;
    nk_blake3_derive_key(dkm2, buf, 1216, buf, 96);
    CHECK(memcmp(dkm1, dkm2, 32) == 0);

    free(buf);
    printf("  blake3 vectors + multi-chunk derive_key: OK\n");
}

static void test_aes256_ctr_nist(void)
{
    /* NIST SP 800-38A F.5.5 CTR-AES256 */
    uint8_t key[32], iv[16], pt[64], want_ct[64], ct[64], dec[64];
    hex_to_bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", key, 32);
    hex_to_bytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", iv, 16);
    hex_to_bytes("6bc1bee22e409f96e93d7e117393172a"
                 "ae2d8a571e03ac9c9eb76fac45af8e51"
                 "30c81c46a35ce411e5fbc1191a0a52ef"
                 "f69f2445df4f9b17ad2b417be66c3710", pt, 64);
    hex_to_bytes("601ec313775789a5b7a7f504bbf3d228"
                 "f443e3ca4d62b59aca84e990cacaf5c5"
                 "2b0930daa23de94ce87017ba2d84988d"
                 "dfc9c58db67aada613c2dd08457941a6", want_ct, 64);

    /* Encrypt across odd chunk sizes to verify streaming keystream offset continuity */
    nk_aes256_ctr *enc = nk_aes256_ctr_new(key, iv);
    CHECK(enc != NULL);
    CHECK(nk_aes256_ctr_xor(enc, pt, ct, 1) == 0);
    CHECK(nk_aes256_ctr_xor(enc, pt + 1, ct + 1, 15) == 0);
    CHECK(nk_aes256_ctr_xor(enc, pt + 16, ct + 16, 17) == 0);
    CHECK(nk_aes256_ctr_xor(enc, pt + 33, ct + 33, 31) == 0);
    nk_aes256_ctr_free(enc);
    CHECK(memcmp(ct, want_ct, 64) == 0);

    nk_aes256_ctr *d = nk_aes256_ctr_new(key, iv);
    CHECK(d != NULL);
    CHECK(nk_aes256_ctr_xor(d, ct, dec, 64) == 0);
    nk_aes256_ctr_free(d);
    CHECK(memcmp(dec, pt, 64) == 0);

    printf("  aes-256-ctr NIST SP 800-38A streaming: OK\n");
}

static void test_mlkem_derand(void)
{
    uint8_t seed[64], ek1[NK_MLKEM768_EK], dk1[NK_MLKEM768_DK];
    uint8_t ek2[NK_MLKEM768_EK], dk2[NK_MLKEM768_DK];
    CHECK(nk_rand_bytes(seed, sizeof(seed)) == 0);
    CHECK(nk_mlkem768_keypair_derand(ek1, dk1, seed) == 0);
    CHECK(nk_mlkem768_keypair_derand(ek2, dk2, seed) == 0);
    CHECK(memcmp(ek1, ek2, sizeof(ek1)) == 0);
    CHECK(memcmp(dk1, dk2, sizeof(dk1)) == 0);

    uint8_t ct[NK_MLKEM768_CT], ss1[32], ss2[32];
    CHECK(nk_mlkem768_encaps(ct, ss1, ek1) == 0);
    CHECK(nk_mlkem768_decaps(ss2, ct, dk1) == 0);
    CHECK(memcmp(ss1, ss2, 32) == 0);
    printf("  mlkem768 keypair_derand + roundtrip: OK\n");
}

/* Socketpair IO helpers for full client <-> server handshake & stream tests */
static ssize_t fd_io_read(void *ctx, void *buf, size_t len)
{
    int fd = *(int *)ctx;
    ssize_t n;
    do {
        n = recv(fd, buf, len, 0);
    } while (n < 0 && errno == EINTR);
    return n;
}

static int fd_io_write_all(void *ctx, const void *buf, size_t len)
{
    int fd = *(int *)ctx;
    return nk_write_all(fd, buf, len);
}

typedef struct {
    nk_venc_server *sv;
    int fd;
    size_t expect_bytes;
    int expect_fail;
    int ok;
} srv_echo_arg;

static void *srv_echo_thread(void *arg)
{
    srv_echo_arg *a = (srv_echo_arg *)arg;
    nk_venc_io io = { &a->fd, fd_io_read, fd_io_write_all };
    char err[256] = { 0 };
    nk_venc_conn *c = nk_venc_server_handshake(a->sv, io, err, sizeof(err));
    if (!c) {
        a->ok = a->expect_fail ? 1 : 0;
        if (!a->ok)
            fprintf(stderr, "server handshake failed unexpectedly: %s\n", err);
        close(a->fd);
        return NULL;
    }
    if (a->expect_fail) {
        nk_venc_conn_free(c);
        close(a->fd);
        a->ok = 0;
        return NULL;
    }

    uint8_t buf[4096];
    size_t total = 0;
    while (total < a->expect_bytes) {
        ssize_t n = nk_venc_conn_read(c, buf, sizeof(buf));
        if (n <= 0)
            break;
        if (nk_venc_conn_write(c, buf, (size_t)n, err, sizeof(err)) != 0)
            break;
        total += (size_t)n;
    }
    a->ok = (total == a->expect_bytes);
    nk_venc_conn_free(c);
    close(a->fd);
    return NULL;
}

static void run_roundtrip(nk_venc_client *cl, nk_venc_server *sv, size_t payload_len,
                          int expect_fail)
{
    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

    srv_echo_arg sa = { sv, fds[1], payload_len, expect_fail, 0 };
    pthread_t tid;
    CHECK(pthread_create(&tid, NULL, srv_echo_thread, &sa) == 0);

    nk_venc_io cio = { &fds[0], fd_io_read, fd_io_write_all };
    char err[256] = { 0 };
    nk_venc_conn *cc = nk_venc_client_handshake(cl, cio, err, sizeof(err));
    if (expect_fail) {
        if (cc) {
            uint8_t probe[16] = "hello-expired";
            (void)nk_venc_conn_write(cc, probe, sizeof(probe), err, sizeof(err));
            uint8_t rbuf[16];
            ssize_t rn = nk_venc_conn_read(cc, rbuf, sizeof(rbuf));
            CHECK(rn <= 0);
            nk_venc_conn_free(cc);
        }
        close(fds[0]);
        pthread_join(tid, NULL);
        CHECK(sa.ok == 1);
        return;
    }

    CHECK(cc != NULL);
    uint8_t *tx = (uint8_t *)malloc(payload_len);
    uint8_t *rx = (uint8_t *)malloc(payload_len);
    CHECK(tx && rx);
    for (size_t i = 0; i < payload_len; i++)
        tx[i] = (uint8_t)((i * 37u + 13u) & 0xffu);

    /* Send in varied chunks (crossing 8192-byte record boundaries) and verify echo */
    size_t sent = 0, got = 0;
    while (sent < payload_len) {
        size_t step = payload_len - sent;
        if (step > 12000u)
            step = 12000u;
        CHECK(nk_venc_conn_write(cc, tx + sent, step, err, sizeof(err)) == 0);
        size_t want = got + step;
        while (got < want) {
            ssize_t n = nk_venc_conn_read(cc, rx + got, want - got);
            CHECK(n > 0);
            got += (size_t)n;
        }
        sent += step;
    }
    CHECK(memcmp(tx, rx, payload_len) == 0);

    free(tx);
    free(rx);
    nk_venc_conn_free(cc);
    close(fds[0]);
    pthread_join(tid, NULL);
    CHECK(sa.ok == 1);
}

static void test_vless_enc_modes_and_0rtt(void)
{
    char xdec[160], xenc[160], mdec[256], menc[2048];
    CHECK(nk_venc_keygen(xdec, sizeof(xdec), xenc, sizeof(xenc),
                         mdec, sizeof(mdec), menc, sizeof(menc)) == 0);
    CHECK(nk_venc_validate_server(xdec) == 0);
    CHECK(nk_venc_validate_client(xenc) == 0);
    CHECK(nk_venc_validate_server(mdec) == 0);
    CHECK(nk_venc_validate_client(menc) == 0);

    /* Reject malformed configs */
    CHECK(nk_venc_validate_client("none") != 0);
    CHECK(nk_venc_validate_client("mlkem768x25519plus.badmode.0rtt.aaaa") != 0);
    CHECK(nk_venc_validate_client("mlkem768x25519plus.native.2rtt.aaaa") != 0);
    CHECK(nk_venc_validate_client("mlkem768x25519plus.native.1rtt.100-10-20.aaaa") != 0);
    CHECK(nk_venc_validate_server("mlkem768x25519plus.native.600s.tooshort") != 0);

    /* Extract raw base64url keys from generated specs (after 3rd dot) */
    const char *xpriv_b64 = strrchr(xdec, '.') + 1;
    const char *xpub_b64 = strrchr(xenc, '.') + 1;
    const char *mseed_b64 = strrchr(mdec, '.') + 1;
    const char *mek_b64 = strrchr(menc, '.') + 1;

    /* Test all 3 modes (native, xorpub, random) with fast custom padding (0ms gaps) */
    static const char *modes[3] = { "native", "xorpub", "random" };
    for (int m = 0; m < 3; m++) {
        char sspec[256], cspec[256], err[128];
        snprintf(sspec, sizeof(sspec), "mlkem768x25519plus.%s.600s.100-64-128.%s", modes[m], xpriv_b64);
        snprintf(cspec, sizeof(cspec), "mlkem768x25519plus.%s.0rtt.100-64-128.%s", modes[m], xpub_b64);

        nk_venc_server *sv = nk_venc_server_new(sspec, err, sizeof(err));
        nk_venc_client *cl = nk_venc_client_new(cspec, err, sizeof(err));
        CHECK(sv && cl);

        /* 1st connection: 1-RTT + caches ticket; 2nd & 3rd: 0-RTT with multi-record payloads */
        run_roundtrip(cl, sv, 25000, 0);
        run_roundtrip(cl, sv, 25000, 0);
        run_roundtrip(cl, sv, 1024, 0);

        /* Expired 0-RTT ticket: fresh server rejects 0-RTT with noise, client clears cache,
         * and next connection automatically falls back to 1-RTT and succeeds! */
        nk_venc_server *sv_fresh = nk_venc_server_new(sspec, err, sizeof(err));
        CHECK(sv_fresh != NULL);
        run_roundtrip(cl, sv_fresh, 128, 1);
        run_roundtrip(cl, sv_fresh, 18000, 0);
        run_roundtrip(cl, sv_fresh, 4096, 0);

        nk_venc_server_free(sv_fresh);
        nk_venc_client_free(cl);
        nk_venc_server_free(sv);
    }
    printf("  vless_enc X25519 native/xorpub/random + 0-RTT + expired fallback: OK\n");

    /* ML-KEM-768 Post-Quantum auth + random mode + 0-RTT */
    {
        char sspec[512], cspec[2560], err[128];
        snprintf(sspec, sizeof(sspec), "mlkem768x25519plus.random.600s.100-48-96.%s", mseed_b64);
        snprintf(cspec, sizeof(cspec), "mlkem768x25519plus.random.0rtt.100-48-96.%s", mek_b64);
        nk_venc_server *sv = nk_venc_server_new(sspec, err, sizeof(err));
        nk_venc_client *cl = nk_venc_client_new(cspec, err, sizeof(err));
        CHECK(sv && cl);
        run_roundtrip(cl, sv, 20000, 0);
        run_roundtrip(cl, sv, 20000, 0);
        nk_venc_client_free(cl);
        nk_venc_server_free(sv);
    }
    printf("  vless_enc ML-KEM-768 PQ random + 0-RTT: OK\n");

    /* Multi-relay chain: X25519 + ML-KEM-768 combined in random mode */
    {
        char sspec[512], cspec[2560], err[128];
        snprintf(sspec, sizeof(sspec), "mlkem768x25519plus.random.60-120s.100-50-80.%s.%s",
                 xpriv_b64, mseed_b64);
        snprintf(cspec, sizeof(cspec), "mlkem768x25519plus.random.0rtt.100-50-80.%s.%s",
                 xpub_b64, mek_b64);
        nk_venc_server *sv = nk_venc_server_new(sspec, err, sizeof(err));
        nk_venc_client *cl = nk_venc_client_new(cspec, err, sizeof(err));
        CHECK(sv && cl);
        run_roundtrip(cl, sv, 12000, 0);
        run_roundtrip(cl, sv, 12000, 0);
        nk_venc_client_free(cl);
        nk_venc_server_free(sv);
    }
    printf("  vless_enc multi-relay chain (X25519+ML-KEM-768): OK\n");

    /* Wrong server key must be rejected */
    {
        char xdec2[160], xenc2[160], mdec2[256], menc2[2048], err[128];
        CHECK(nk_venc_keygen(xdec2, sizeof(xdec2), xenc2, sizeof(xenc2),
                             mdec2, sizeof(mdec2), menc2, sizeof(menc2)) == 0);
        nk_venc_server *sv = nk_venc_server_new(xdec, err, sizeof(err));
        nk_venc_client *cl = nk_venc_client_new(xenc2, err, sizeof(err));
        CHECK(sv && cl);
        run_roundtrip(cl, sv, 64, 1);
        nk_venc_client_free(cl);
        nk_venc_server_free(sv);
    }
    printf("  vless_enc wrong-key rejection: OK\n");
}

int main(void)
{
    test_blake3_vectors();
    test_aes256_ctr_nist();
    test_mlkem_derand();
    test_vless_enc_modes_and_0rtt();
    printf("All VLESS encryption tests passed!\n");
    return 0;
}
