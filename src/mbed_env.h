/* SPDX-License-Identifier: MPL-2.0 */
#ifndef NK_MBED_ENV_H
#define NK_MBED_ENV_H

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509_crt.h>

/* Process-wide, initialized once. Callers borrow these for the process lifetime. */
mbedtls_ctr_drbg_context *nk_mbed_rng(void);
mbedtls_x509_crt *nk_mbed_system_ca(void);

#endif
