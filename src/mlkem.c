/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include "mlkem_native.h"

/* Glue between mlkem-native and nekocore. ML-KEM-768 only: that is the
 * parameter set used by the X25519MLKEM768 hybrid in TLS. */

int randombytes(uint8_t *out, size_t outlen)
{
    return nk_rand_bytes(out, outlen);
}

int nk_mlkem768_keypair(uint8_t ek[NK_MLKEM768_EK], uint8_t dk[NK_MLKEM768_DK])
{
    return PQCP_MLKEM_NATIVE_MLKEM768_keypair(ek, dk) == 0 ? 0 : -1;
}

int nk_mlkem768_keypair_derand(uint8_t ek[NK_MLKEM768_EK], uint8_t dk[NK_MLKEM768_DK],
                               const uint8_t seed[64])
{
    return PQCP_MLKEM_NATIVE_MLKEM768_keypair_derand(ek, dk, seed) == 0 ? 0 : -1;
}

int nk_mlkem768_encaps(uint8_t ct[NK_MLKEM768_CT], uint8_t ss[32],
                      const uint8_t ek[NK_MLKEM768_EK])
{
    return PQCP_MLKEM_NATIVE_MLKEM768_enc(ct, ss, ek) == 0 ? 0 : -1;
}

int nk_mlkem768_decaps(uint8_t ss[32], const uint8_t ct[NK_MLKEM768_CT],
                       const uint8_t dk[NK_MLKEM768_DK])
{
    return PQCP_MLKEM_NATIVE_MLKEM768_dec(ss, ct, dk) == 0 ? 0 : -1;
}
