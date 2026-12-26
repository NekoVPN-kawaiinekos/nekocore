/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"
#include <time.h>

static double seconds(void)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return now.tv_sec + now.tv_nsec * 1e-9;
}

static int measure(int alg, const char *name, size_t n, int split)
{
    static uint8_t input[16384], copy[16385], output[16401];
    uint8_t key[32], nonce[12] = {0};
    uint8_t hdr[5] = {23, 3, 3, (uint8_t)((n + 17) >> 8), (uint8_t)(n + 17)};
    if (nk_rand_bytes(key, sizeof(key)))
        return 1;
    nk_aead_ctx *ctx = nk_aead_ctx_new(alg, key);
    if (!ctx)
        return 1;
    unsigned rounds = 32 * 1024 * 1024 / n;
    double start = seconds();
    for (unsigned i = 0; i < rounds; ++i) {
        size_t len;
        memcpy(nonce + 8, &i, 4);
        int rc;
        if (split) {
            rc = nk_aead_ctx_seal_tls13(ctx, nonce, hdr, input, n, 23, output, &len);
        } else {
            memcpy(copy, input, n);
            copy[n] = 23;
            rc = nk_aead_ctx_seal(ctx, nonce, hdr, 5, copy, n + 1, output, &len);
        }
        if (rc || len != n + 17) {
            nk_aead_ctx_free(ctx);
            return 1;
        }
    }
    double elapsed = seconds() - start;
    printf("%-18s %5zu B %-5s %8.1f MiB/s\n", name, n, split ? "split" : "copy",
           rounds * n / (1048576.0 * elapsed));
    nk_aead_ctx_free(ctx);
    return 0;
}

int main(void)
{
    printf("AES+carryless multiply: %d\n", nk_cpu_has_aes_hw());
    const size_t sizes[] = {1350, 16384};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(*sizes); ++i)
        for (int split = 0; split < 2; ++split)
            if (measure(NK_AEAD_AES128GCM, "AES-128-GCM", sizes[i], split) ||
                measure(NK_AEAD_CHACHA20POLY1305, "ChaCha20-Poly1305", sizes[i], split))
                return 1;
    return 0;
}
