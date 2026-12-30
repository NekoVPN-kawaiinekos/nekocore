/* SPDX-License-Identifier: MPL-2.0 */
#ifndef NK_HY2_TLS_H
#define NK_HY2_TLS_H
#include "nk_internal.h"
#include "mbed_env.h"
#include "quic_0rtt.h"
#include <picotls.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_picotls.h>

typedef struct {
    ptls_verify_certificate_t verifier;
    ptls_save_ticket_t saver;
    mbedtls_x509_crt *roots, custom;
    const char *name;
    ngtcp2_crypto_conn_ref ref;
    ngtcp2_crypto_picotls_ctx session;
    ptls_context_t ctx;
    ptls_raw_extension_t extensions[2];
    ptls_iovec_t alpn;
    nk_quic_0rtt *zero_rtt;
    uint8_t *ticket_copy;
    size_t ticket_copy_len;
} hy2_tls;

int hy2_tls_start(hy2_tls *t, ngtcp2_conn *conn, const char *name, const char *ca_file);
int hy2_tls_start_ex(hy2_tls *t, ngtcp2_conn *conn, const char *name, const char *ca_file,
                     int verify);
int hy2_tls_start_0rtt(hy2_tls *t, ngtcp2_conn *conn, const char *name, const char *ca_file,
                       int verify, nk_quic_0rtt *zero_rtt, int *using_0rtt);
int hy2_tls_early_data_accepted(const hy2_tls *t);
void hy2_tls_dispose(hy2_tls *t);
#endif
