/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

static int failures;

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

int main(void)
{
    static uint8_t ek[NK_MLKEM768_EK];
    static uint8_t dk[NK_MLKEM768_DK];
    static uint8_t ct[NK_MLKEM768_CT];
    uint8_t ss1[32], ss2[32];

    CHECK(nk_mlkem768_keypair(ek, dk) == 0);
    CHECK(nk_mlkem768_encaps(ct, ss1, ek) == 0);
    CHECK(nk_mlkem768_decaps(ss2, ct, dk) == 0);
    CHECK(!memcmp(ss1, ss2, 32));

    /* a corrupted ciphertext must not yield the same secret */
    ct[17] ^= 0x40;
    CHECK(nk_mlkem768_decaps(ss2, ct, dk) == 0);
    CHECK(memcmp(ss1, ss2, 32) != 0);

    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    printf("test_mlkem ok\n");
    return 0;
}
