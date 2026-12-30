/* SPDX-License-Identifier: MPL-2.0 */
#ifdef NK_HY2
#include "hy2_tls.h"
#include <mbedtls/ecp.h>
#include <mbedtls/md.h>
#include <mbedtls/oid.h>
#include <mbedtls/pk.h>
#include <picotls/mbedtls.h>

/* picotls handles the TLS 1.3 transcript. Use Lite's normal X.509 roots
 * and mbedTLS public-key verification for CertificateVerify. */
static const uint16_t signatures[] = {
    PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256, PTLS_SIGNATURE_ECDSA_SECP384R1_SHA384,
    PTLS_SIGNATURE_RSA_PSS_RSAE_SHA256, PTLS_SIGNATURE_RSA_PSS_RSAE_SHA384, UINT16_MAX
};

static int verify_signature(void *ctx, uint16_t algorithm, ptls_iovec_t data, ptls_iovec_t sig)
{
    mbedtls_x509_crt *leaf = ctx;
    int rc = -1;
    unsigned char hash[MBEDTLS_MD_MAX_SIZE];
    if (!data.base)
        goto done;
    int ec = algorithm == signatures[0] || algorithm == signatures[1];
    if (!ec && algorithm != signatures[2] && algorithm != signatures[3])
        goto done;
    mbedtls_md_type_t md = algorithm == signatures[0] || algorithm == signatures[2]
                               ? MBEDTLS_MD_SHA256 : MBEDTLS_MD_SHA384;
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(md);
    if (!info || mbedtls_md(info, data.base, data.len, hash))
        goto done;
    size_t n = mbedtls_md_get_size(info);
    if (ec) {
        mbedtls_ecp_group_id want_grp = algorithm == signatures[0] ? MBEDTLS_ECP_DP_SECP256R1
                                                                   : MBEDTLS_ECP_DP_SECP384R1;
        if (mbedtls_pk_can_do(&leaf->pk, MBEDTLS_PK_ECDSA)) {
            mbedtls_ecp_group grp;
            mbedtls_ecp_group_init(&grp);
            if (mbedtls_ecp_export(mbedtls_pk_ec(leaf->pk), &grp, NULL, NULL) == 0 &&
                grp.id == want_grp)
                rc = mbedtls_pk_verify(&leaf->pk, md, hash, n, sig.base, sig.len);
            mbedtls_ecp_group_free(&grp);
        }
    } else {
        mbedtls_pk_rsassa_pss_options opts = { md, (int)n };
        rc = mbedtls_pk_verify_ext(MBEDTLS_PK_RSASSA_PSS, &opts, &leaf->pk, md,
                                   hash, n, sig.base, sig.len);
    }
done:
    mbedtls_x509_crt_free(leaf);
    free(leaf);
    return rc == 0 ? 0 : PTLS_ALERT_DECRYPT_ERROR;
}

static int verify_chain(ptls_verify_certificate_t *self, ptls_t *tls, const char *server_name,
                        int (**verify)(void *, uint16_t, ptls_iovec_t, ptls_iovec_t),
                        void **ctx, ptls_iovec_t *certs, size_t count)
{
    hy2_tls *t = (hy2_tls *)self;
    uint32_t flags = 0;
    if (!count || count > 12)
        return PTLS_ALERT_BAD_CERTIFICATE;
    mbedtls_x509_crt *chain = calloc(1, sizeof(*chain));
    if (!chain)
        return PTLS_ERROR_NO_MEMORY;
    mbedtls_x509_crt_init(chain);
    for (size_t i = 0; i < count; ++i)
        if (mbedtls_x509_crt_parse_der(chain, certs[i].base, certs[i].len))
            goto bad;
    if (mbedtls_x509_crt_check_key_usage(chain, MBEDTLS_X509_KU_DIGITAL_SIGNATURE) ||
        mbedtls_x509_crt_check_extended_key_usage(chain, MBEDTLS_OID_SERVER_AUTH,
                                                  MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH)) ||
        mbedtls_x509_crt_verify(chain, t->roots, NULL, t->name, &flags, NULL, NULL))
        goto bad;
    *verify = verify_signature;
    *ctx = chain;
    return 0;
bad:
    NK_LOGW("hy2: certificate rejected (flags %x)", (unsigned)flags);
    mbedtls_x509_crt_free(chain);
    free(chain);
    return PTLS_ALERT_BAD_CERTIFICATE;
}

static ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *ref)
{
    return ref->user_data;
}

int hy2_tls_start_ex(hy2_tls *t, ngtcp2_conn *conn, const char *name, const char *ca_file,
                     int verify)
{
    if (!name || !*name || !nk_mbed_rng())
        return -1;
    static ptls_key_exchange_algorithm_t *groups[] = {
        &ptls_mbedtls_x25519, &ptls_mbedtls_secp256r1, NULL
    };
    static ptls_cipher_suite_t *suites[] = {
        &ptls_mbedtls_chacha20poly1305sha256, &ptls_mbedtls_aes128gcmsha256,
        &ptls_mbedtls_aes256gcmsha384, NULL
    };
    static ptls_cipher_suite_t *aes_first[] = {
        &ptls_mbedtls_aes128gcmsha256, &ptls_mbedtls_chacha20poly1305sha256,
        &ptls_mbedtls_aes256gcmsha384, NULL
    };
    t->name = name;
    mbedtls_x509_crt_init(&t->custom);
    if (verify) {
        if (ca_file && *ca_file) {
            int rc = mbedtls_x509_crt_parse_file(&t->custom, ca_file);
            if (rc < 0 || !t->custom.raw.p)
                return -1;
            t->roots = &t->custom;
        } else if (!(t->roots = nk_mbed_system_ca())) {
            return -1;
        }
        t->verifier.cb = verify_chain;
        t->verifier.algos = signatures;
        t->ctx.verify_certificate = &t->verifier;
    } else {
        t->roots = NULL;
        t->ctx.verify_certificate = NULL;
    }
    t->ctx.random_bytes = ptls_mbedtls_random_bytes;
    t->ctx.get_time = &ptls_get_time;
    t->ctx.key_exchanges = groups;
    t->ctx.cipher_suites = nk_prefer_aes() ? aes_first : suites;
    if (ngtcp2_crypto_picotls_configure_client_context(&t->ctx))
        return -1;
    ptls_t *ptls = t->session.ptls = ptls_client_new(&t->ctx);
    if (!ptls || ptls_set_server_name(ptls, name, 0))
        return -1;
    t->ref.get_conn = get_conn;
    t->ref.user_data = conn;
    *ptls_get_data_ptr(ptls) = &t->ref;
    t->extensions[0].type = t->extensions[1].type = UINT16_MAX;
    t->session.handshake_properties.additional_extensions = t->extensions;
    if (ngtcp2_crypto_picotls_configure_client_session(&t->session, conn))
        return -1;
    t->alpn = ptls_iovec_init("h3", 2);
    t->session.handshake_properties.client.negotiated_protocols.list = &t->alpn;
    t->session.handshake_properties.client.negotiated_protocols.count = 1;
    ngtcp2_conn_set_tls_native_handle(conn, &t->session);
    return 0;
}

int hy2_tls_start(hy2_tls *t, ngtcp2_conn *conn, const char *name, const char *ca_file)
{
    return hy2_tls_start_ex(t, conn, name, ca_file, 1);
}

void hy2_tls_dispose(hy2_tls *t)
{
    ngtcp2_crypto_picotls_deconfigure_session(&t->session);
    if (t->session.ptls)
        ptls_free(t->session.ptls);
    mbedtls_x509_crt_free(&t->custom);
}
#endif
