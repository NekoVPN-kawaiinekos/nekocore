/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#if defined(NK_TLS_OPENSSL)
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#elif defined(NK_TLS_MBEDTLS)
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#endif

/* Server-side TLS 1.3 with RFC 9849 Encrypted Client Hello (ECH):
 * - Decrypts ECH ClientHelloOuter with HPKE (DHKEM(X25519, HKDF-SHA256))
 * - Reconstructs ClientHelloInner (including RFC 9849 ech_outer_extensions 0xfd00)
 * - Embeds RFC 9849 §7.2 accept_confirmation in ServerHello.random[24..31]
 * - On stale/unknown ECH config, completes outer handshake and sends retry_configs
 *   in EncryptedExtensions (0xfe0d)
 * - Also accepts plain non-ECH TLS 1.3 clients seamlessly
 */

#define SRV_ECH_MAX_REC   (16384 + 256)
#define SRV_ECH_CH_MAX    16384
#define SRV_ECH_MAX_KEYS  8
#define SRV_ECH_MAX_CERTS 8

typedef struct {
    uint8_t *der;
    size_t len;
} srv_der_cert;

struct nk_srv_ech_ctx {
    const nk_srv_inbound *inb;
    nk_ech_server_key keys[SRV_ECH_MAX_KEYS];
    size_t nkeys;
    uint8_t retry_list[2048];
    size_t retry_len;

    srv_der_cert certs[SRV_ECH_MAX_CERTS];
    size_t ncerts;
    uint16_t sig_alg;
    pthread_mutex_t sign_lock;

#if defined(NK_TLS_OPENSSL)
    EVP_PKEY *pkey;
#elif defined(NK_TLS_MBEDTLS)
    mbedtls_pk_context pkey;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
#endif
};

typedef struct {
    int fd;
    int aead;
    size_t key_len;

    uint8_t c_hs_key[32], s_hs_key[32];
    uint8_t c_hs_iv[12], s_hs_iv[12];
    uint8_t c_ap_secret[32], s_ap_secret[32];
    uint8_t c_ap_key[32], s_ap_key[32];
    uint8_t c_ap_iv[12], s_ap_iv[12];

    uint64_t c_hs_seq, s_hs_seq, c_ap_seq, s_ap_seq;
    nk_aead_ctx *c_ap_ctx;
    nk_aead_ctx *s_ap_ctx;

    uint8_t rd_buf[SRV_ECH_MAX_REC + 5];
    size_t rd_pos, rd_len;
    uint8_t app[SRV_ECH_MAX_REC];
    size_t app_pos, app_len;
    int app_eof;

    uint8_t wr_cipher[5 + 16416];
} srv_ech_conn;

static inline uint16_t rd_u16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline uint32_t rd_u24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

static inline void wr_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static inline void wr_u24(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}

static int64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int wait_fd(int fd, short ev, int64_t deadline)
{
    for (;;) {
        int left = (int)(deadline - mono_ms());
        if (left <= 0)
            return -1;
        struct pollfd p = { fd, ev, 0 };
        int n = poll(&p, 1, left);
        if (n > 0)
            return 0;
        if (n == 0 || errno != EINTR)
            return -1;
    }
}

static int read_exact_to(int fd, uint8_t *buf, size_t len, int64_t deadline)
{
    size_t got = 0;
    while (got < len) {
        if (wait_fd(fd, POLLIN, deadline) != 0)
            return -1;
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

static int expand_label(const uint8_t secret[32], const char *label, const uint8_t *ctx,
                        size_t ctxlen, uint8_t *out, size_t outlen)
{
    uint8_t info[256];
    size_t l = strlen(label);
    size_t ll = 6 + l;
    if (2 + 1 + ll + 1 + ctxlen > sizeof(info))
        return -1;
    size_t o = 0;
    info[o++] = (uint8_t)(outlen >> 8);
    info[o++] = (uint8_t)outlen;
    info[o++] = (uint8_t)ll;
    memcpy(info + o, "tls13 ", 6);
    o += 6;
    memcpy(info + o, label, l);
    o += l;
    info[o++] = (uint8_t)ctxlen;
    if (ctxlen) {
        memcpy(info + o, ctx, ctxlen);
        o += ctxlen;
    }
    return nk_hkdf_expand_sha256(secret, info, o, out, outlen);
}

static int derive_secret(const uint8_t secret[32], const char *label, const uint8_t th[32],
                         uint8_t out[32])
{
    return expand_label(secret, label, th, 32, out, 32);
}

static int derive_key_iv(const uint8_t secret[32], size_t key_len, uint8_t *key, uint8_t iv[12])
{
    return expand_label(secret, "key", NULL, 0, key, key_len) == 0 &&
                   expand_label(secret, "iv", NULL, 0, iv, 12) == 0
               ? 0
               : -1;
}

static void make_nonce(const uint8_t iv[12], uint64_t seq, uint8_t out[12])
{
    memcpy(out, iv, 12);
    for (int i = 0; i < 8; i++)
        out[11 - i] ^= (uint8_t)(seq >> (8 * i));
}

/* ------------------------------------------------------------------ */
/* Certificate + private key loading & signing                         */
/* ------------------------------------------------------------------ */

static int srv_ech_sign(nk_srv_ech_ctx *ctx, const uint8_t *msg, size_t msg_len,
                        uint8_t *sig, size_t *sig_len)
{
    pthread_mutex_lock(&ctx->sign_lock);
    int rc = -1;

#if defined(NK_TLS_OPENSSL)
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    if (mctx) {
        size_t slen = *sig_len;
        if (ctx->sig_alg == 0x0807) {
            if (EVP_DigestSignInit(mctx, NULL, NULL, NULL, ctx->pkey) == 1 &&
                EVP_DigestSign(mctx, sig, &slen, msg, msg_len) == 1) {
                *sig_len = slen;
                rc = 0;
            }
        } else if (ctx->sig_alg == 0x0403 || ctx->sig_alg == 0x0503) {
            const EVP_MD *md = ctx->sig_alg == 0x0403 ? EVP_sha256() : EVP_sha384();
            if (EVP_DigestSignInit(mctx, NULL, md, NULL, ctx->pkey) == 1 &&
                EVP_DigestSign(mctx, sig, &slen, msg, msg_len) == 1) {
                *sig_len = slen;
                rc = 0;
            }
        } else if (ctx->sig_alg == 0x0804) {
            EVP_PKEY_CTX *pctx = NULL;
            if (EVP_DigestSignInit(mctx, &pctx, EVP_sha256(), NULL, ctx->pkey) == 1 &&
                EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0 &&
                EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) > 0 &&
                EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256()) > 0 &&
                EVP_DigestSign(mctx, sig, &slen, msg, msg_len) == 1) {
                *sig_len = slen;
                rc = 0;
            }
        }
        EVP_MD_CTX_free(mctx);
    }
#elif defined(NK_TLS_MBEDTLS)
    mbedtls_md_type_t md = (ctx->sig_alg == 0x0503) ? MBEDTLS_MD_SHA384 : MBEDTLS_MD_SHA256;
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(md);
    unsigned char hash[MBEDTLS_MD_MAX_SIZE];
    if (info && mbedtls_md(info, msg, msg_len, hash) == 0) {
        size_t hlen = mbedtls_md_get_size(info);
        size_t slen = 0;
        if (ctx->sig_alg == 0x0403 || ctx->sig_alg == 0x0503) {
            if (mbedtls_pk_sign(&ctx->pkey, md, hash, hlen, sig, *sig_len, &slen,
                                mbedtls_ctr_drbg_random, &ctx->drbg) == 0) {
                *sig_len = slen;
                rc = 0;
            }
        } else if (ctx->sig_alg == 0x0804) {
            if (mbedtls_pk_sign_ext(MBEDTLS_PK_RSASSA_PSS, &ctx->pkey, md, hash, hlen,
                                    sig, *sig_len, &slen,
                                    mbedtls_ctr_drbg_random, &ctx->drbg) == 0) {
                *sig_len = slen;
                rc = 0;
            }
        }
    }
#endif

    pthread_mutex_unlock(&ctx->sign_lock);
    return rc;
}

nk_srv_ech_ctx *nk_srv_ech_ctx_new(const nk_srv_inbound *inb, char *err, size_t errlen)
{
    if (!inb || !inb->cert_file || !inb->key_file || !inb->ech_keys) {
        snprintf(err, errlen, "ech: certificateFile, keyFile, and echServerKeys are required");
        return NULL;
    }
    nk_srv_ech_ctx *ctx = (nk_srv_ech_ctx *)calloc(1, sizeof(*ctx));
    if (!ctx) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    ctx->inb = inb;
    pthread_mutex_init(&ctx->sign_lock, NULL);

    if (nk_ech_decode_server_keys(inb->ech_keys, strlen(inb->ech_keys),
                                  ctx->keys, SRV_ECH_MAX_KEYS, &ctx->nkeys,
                                  ctx->retry_list, sizeof(ctx->retry_list),
                                  &ctx->retry_len) != 0) {
        snprintf(err, errlen, "ech: invalid echServerKeys");
        goto fail;
    }

#if defined(NK_TLS_OPENSSL)
    BIO *cbio = BIO_new_file(inb->cert_file, "r");
    if (!cbio) {
        snprintf(err, errlen, "ech: cannot open certificateFile %s", inb->cert_file);
        goto fail;
    }
    X509 *x = NULL;
    while (ctx->ncerts < SRV_ECH_MAX_CERTS && (x = PEM_read_bio_X509(cbio, NULL, NULL, NULL))) {
        int dlen = i2d_X509(x, NULL);
        if (dlen <= 0) {
            X509_free(x);
            BIO_free(cbio);
            snprintf(err, errlen, "ech: cannot encode certificate to DER");
            goto fail;
        }
        uint8_t *der = (uint8_t *)malloc((size_t)dlen);
        uint8_t *p = der;
        if (!der || i2d_X509(x, &p) != dlen) {
            free(der);
            X509_free(x);
            BIO_free(cbio);
            snprintf(err, errlen, "ech: out of memory");
            goto fail;
        }
        ctx->certs[ctx->ncerts].der = der;
        ctx->certs[ctx->ncerts].len = (size_t)dlen;
        ctx->ncerts++;
        X509_free(x);
    }
    BIO_free(cbio);
    if (ctx->ncerts == 0) {
        snprintf(err, errlen, "ech: no certificates found in %s", inb->cert_file);
        goto fail;
    }

    BIO *kbio = BIO_new_file(inb->key_file, "r");
    if (!kbio) {
        snprintf(err, errlen, "ech: cannot open keyFile %s", inb->key_file);
        goto fail;
    }
    ctx->pkey = PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL);
    BIO_free(kbio);
    if (!ctx->pkey) {
        snprintf(err, errlen, "ech: cannot parse keyFile %s", inb->key_file);
        goto fail;
    }
    int kid = EVP_PKEY_base_id(ctx->pkey);
    if (kid == EVP_PKEY_ED25519) {
        ctx->sig_alg = 0x0807;
    } else if (kid == EVP_PKEY_EC) {
        int bits = EVP_PKEY_bits(ctx->pkey);
        if (bits == 256)
            ctx->sig_alg = 0x0403;
        else if (bits == 384)
            ctx->sig_alg = 0x0503;
        else {
            snprintf(err, errlen, "ech: unsupported EC key size %d", bits);
            goto fail;
        }
    } else if (kid == EVP_PKEY_RSA) {
        ctx->sig_alg = 0x0804;
    } else {
        snprintf(err, errlen, "ech: unsupported private key type");
        goto fail;
    }
#elif defined(NK_TLS_MBEDTLS)
    mbedtls_pk_init(&ctx->pkey);
    mbedtls_entropy_init(&ctx->entropy);
    mbedtls_ctr_drbg_init(&ctx->drbg);
    if (mbedtls_ctr_drbg_seed(&ctx->drbg, mbedtls_entropy_func, &ctx->entropy,
                              (const unsigned char *)"nekoserver-ech", 14) != 0) {
        snprintf(err, errlen, "ech: drbg seed failed");
        goto fail;
    }
    mbedtls_x509_crt chain;
    mbedtls_x509_crt_init(&chain);
    if (mbedtls_x509_crt_parse_file(&chain, inb->cert_file) != 0) {
        mbedtls_x509_crt_free(&chain);
        snprintf(err, errlen, "ech: cannot load certificateFile %s", inb->cert_file);
        goto fail;
    }
    for (mbedtls_x509_crt *c = &chain; c && c->raw.p && ctx->ncerts < SRV_ECH_MAX_CERTS;
         c = c->next) {
        uint8_t *der = (uint8_t *)malloc(c->raw.len);
        if (!der) {
            mbedtls_x509_crt_free(&chain);
            snprintf(err, errlen, "ech: out of memory");
            goto fail;
        }
        memcpy(der, c->raw.p, c->raw.len);
        ctx->certs[ctx->ncerts].der = der;
        ctx->certs[ctx->ncerts].len = c->raw.len;
        ctx->ncerts++;
    }
    mbedtls_x509_crt_free(&chain);
    if (ctx->ncerts == 0) {
        snprintf(err, errlen, "ech: no certificates found in %s", inb->cert_file);
        goto fail;
    }
    if (mbedtls_pk_parse_keyfile(&ctx->pkey, inb->key_file, NULL,
                                 mbedtls_ctr_drbg_random, &ctx->drbg) != 0) {
        snprintf(err, errlen, "ech: cannot load keyFile %s", inb->key_file);
        goto fail;
    }
    if (mbedtls_pk_can_do(&ctx->pkey, MBEDTLS_PK_ECDSA)) {
        mbedtls_ecp_group grp;
        mbedtls_ecp_group_init(&grp);
        int grc = mbedtls_ecp_export(mbedtls_pk_ec(ctx->pkey), &grp, NULL, NULL);
        mbedtls_ecp_group_id gid = grc == 0 ? grp.id : MBEDTLS_ECP_DP_NONE;
        mbedtls_ecp_group_free(&grp);
        if (gid == MBEDTLS_ECP_DP_SECP256R1)
            ctx->sig_alg = 0x0403;
        else if (gid == MBEDTLS_ECP_DP_SECP384R1)
            ctx->sig_alg = 0x0503;
        else {
            snprintf(err, errlen, "ech: unsupported EC curve");
            goto fail;
        }
    } else if (mbedtls_pk_can_do(&ctx->pkey, MBEDTLS_PK_RSA)) {
        mbedtls_rsa_set_padding(mbedtls_pk_rsa(ctx->pkey), MBEDTLS_RSA_PKCS_V21, MBEDTLS_MD_SHA256);
        ctx->sig_alg = 0x0804;
    } else {
        snprintf(err, errlen, "ech: unsupported private key type");
        goto fail;
    }
#endif
    return ctx;

fail:
    nk_srv_ech_ctx_free(ctx);
    return NULL;
}

void nk_srv_ech_ctx_free(nk_srv_ech_ctx *ctx)
{
    if (!ctx)
        return;
    for (size_t i = 0; i < ctx->ncerts; i++)
        free(ctx->certs[i].der);
#if defined(NK_TLS_OPENSSL)
    EVP_PKEY_free(ctx->pkey);
#elif defined(NK_TLS_MBEDTLS)
    mbedtls_pk_free(&ctx->pkey);
    mbedtls_ctr_drbg_free(&ctx->drbg);
    mbedtls_entropy_free(&ctx->entropy);
#endif
    pthread_mutex_destroy(&ctx->sign_lock);
    nk_memzero(ctx->keys, sizeof(ctx->keys));
    free(ctx);
}

/* ------------------------------------------------------------------ */
/* ClientHello + ECH parsing & inner reconstruction                    */
/* ------------------------------------------------------------------ */

typedef struct {
    uint16_t type;
    const uint8_t *data;
    size_t len;
} ch_ext;

typedef struct {
    uint8_t random[32];
    uint8_t sid[32];
    size_t sid_len;
    int offers_aes128;
    int offers_chacha;
    int has_tls13;
    int has_x25519;
    uint8_t x25519_pub[32];
    int has_mlkem;
    uint8_t mlkem_ek[NK_MLKEM768_EK];
    uint8_t mlkem_x25519_pub[32];
    int offers_h2;
    int offers_h1;
    char sni[256];

    ch_ext exts[48];
    size_t nexts;

    int has_ech_outer;
    uint16_t ech_kdf;
    uint16_t ech_aead;
    uint8_t ech_config_id;
    const uint8_t *ech_enc;
    size_t ech_enc_len;
    const uint8_t *ech_payload;
    size_t ech_payload_len;
    size_t ech_payload_off_in_body;
    int has_ech_inner;
} parsed_ch;

static int parse_ch_body(const uint8_t *body, size_t body_len, parsed_ch *out, size_t *consumed)
{
    memset(out, 0, sizeof(*out));
    if (body_len < 2 + 32 + 1)
        return -1;
    const uint8_t *p = body;
    const uint8_t *end = body + body_len;
    if (rd_u16(p) != 0x0303)
        return -1;
    p += 2;
    memcpy(out->random, p, 32);
    p += 32;
    size_t sid_len = *p++;
    if (sid_len > 32 || (size_t)(end - p) < sid_len + 2)
        return -1;
    out->sid_len = sid_len;
    if (sid_len)
        memcpy(out->sid, p, sid_len);
    p += sid_len;

    size_t cslen = rd_u16(p);
    p += 2;
    if ((cslen & 1u) != 0 || (size_t)(end - p) < cslen + 1)
        return -1;
    for (size_t i = 0; i < cslen; i += 2) {
        uint16_t cs = rd_u16(p + i);
        if (cs == 0x1301)
            out->offers_aes128 = 1;
        else if (cs == 0x1303)
            out->offers_chacha = 1;
    }
    p += cslen;

    size_t complen = *p++;
    if (complen < 1 || (size_t)(end - p) < complen + 2)
        return -1;
    p += complen;

    size_t extlen = rd_u16(p);
    p += 2;
    if ((size_t)(end - p) < extlen)
        return -1;
    const uint8_t *ep = p;
    const uint8_t *ee = p + extlen;

    while (ep < ee) {
        if ((size_t)(ee - ep) < 4)
            return -1;
        uint16_t et = rd_u16(ep);
        size_t el = rd_u16(ep + 2);
        ep += 4;
        if ((size_t)(ee - ep) < el)
            return -1;
        if (out->nexts < 48) {
            out->exts[out->nexts].type = et;
            out->exts[out->nexts].data = ep;
            out->exts[out->nexts].len = el;
            out->nexts++;
        }
        if (et == 0x0000 && el >= 5) {
            size_t llen = rd_u16(ep);
            if (llen + 2 == el && llen >= 3 && ep[2] == 0) {
                size_t nlen = rd_u16(ep + 3);
                if (nlen + 3 <= llen && nlen < sizeof(out->sni)) {
                    memcpy(out->sni, ep + 5, nlen);
                    out->sni[nlen] = '\0';
                }
            }
        } else if (et == 0x002b && el >= 3) {
            size_t vl = ep[0];
            if (vl + 1 == el && (vl & 1u) == 0) {
                for (size_t i = 0; i < vl; i += 2) {
                    if (rd_u16(ep + 1 + i) == 0x0304)
                        out->has_tls13 = 1;
                }
            }
        } else if (et == 0x0033 && el >= 2) {
            size_t kl = rd_u16(ep);
            if (kl + 2 == el) {
                const uint8_t *kp = ep + 2;
                const uint8_t *ke = kp + kl;
                while (kp + 4 <= ke) {
                    uint16_t grp = rd_u16(kp);
                    size_t glen = rd_u16(kp + 2);
                    kp += 4;
                    if ((size_t)(ke - kp) < glen)
                        break;
                    if (grp == 29 && glen == 32) {
                        memcpy(out->x25519_pub, kp, 32);
                        out->has_x25519 = 1;
                    } else if (grp == 4588 && glen == NK_MLKEM768_EK + 32) {
                        memcpy(out->mlkem_ek, kp, NK_MLKEM768_EK);
                        memcpy(out->mlkem_x25519_pub, kp + NK_MLKEM768_EK, 32);
                        out->has_mlkem = 1;
                    }
                    kp += glen;
                }
            }
        } else if (et == 0x0010 && el >= 2) {
            size_t al = rd_u16(ep);
            if (al + 2 == el) {
                const uint8_t *ap = ep + 2;
                const uint8_t *ae = ap + al;
                while (ap < ae) {
                    size_t pl = *ap++;
                    if ((size_t)(ae - ap) < pl)
                        break;
                    if (pl == 2 && !memcmp(ap, "h2", 2))
                        out->offers_h2 = 1;
                    else if (pl == 8 && !memcmp(ap, "http/1.1", 8))
                        out->offers_h1 = 1;
                    ap += pl;
                }
            }
        } else if (et == NK_ECH_EXT_TYPE && el >= 1) {
            if (ep[0] == 1 && el == 1) {
                out->has_ech_inner = 1;
            } else if (ep[0] == 0 && el >= 10) {
                const uint8_t *q = ep + 1;
                out->ech_kdf = rd_u16(q);
                out->ech_aead = rd_u16(q + 2);
                out->ech_config_id = q[4];
                size_t encl = rd_u16(q + 5);
                q += 7;
                if ((size_t)(ep + el - q) >= encl + 2) {
                    out->ech_enc = q;
                    out->ech_enc_len = encl;
                    q += encl;
                    size_t payl = rd_u16(q);
                    q += 2;
                    if ((size_t)(ep + el - q) == payl) {
                        out->ech_payload = q;
                        out->ech_payload_len = payl;
                        out->ech_payload_off_in_body = (size_t)(q - body);
                        out->has_ech_outer = 1;
                    }
                }
            }
        }
        ep += el;
    }
    if (consumed)
        *consumed = (size_t)(ee - body);
    return 0;
}

/* Reconstruct full ClientHelloInner handshake message (with 4-byte hs header,
 * outer legacy_session_id, and expanded ech_outer_extensions 0xfd00). */
static int reconstruct_inner_ch(const uint8_t *enc_inner, size_t enc_len,
                                const parsed_ch *outer,
                                uint8_t *out, size_t cap, size_t *out_len)
{
    parsed_ch probe;
    size_t used = 0;
    if (parse_ch_body(enc_inner, enc_len, &probe, &used) != 0)
        return -1;
    if (probe.sid_len != 0 || !probe.has_ech_inner)
        return -1;
    /* RFC 9849 §5.1: trailing bytes after EncodedClientHelloInner must all be zero. */
    for (size_t i = used; i < enc_len; i++) {
        if (enc_inner[i] != 0)
            return -1;
    }

    /* Walk enc_inner header up to extensions length */
    const uint8_t *p = enc_inner;
    size_t o = 4; /* reserve 4-byte handshake header */
    if (o + 2 + 32 + 1 + outer->sid_len > cap)
        return -1;
    /* version + inner_random */
    memcpy(out + o, p, 34);
    o += 34;
    p += 34;
    p++; /* skip inner 0-length sid */
    /* insert outer legacy_session_id */
    out[o++] = (uint8_t)outer->sid_len;
    if (outer->sid_len) {
        memcpy(out + o, outer->sid, outer->sid_len);
        o += outer->sid_len;
    }
    /* copy cipher_suites + compression_methods verbatim */
    size_t cslen = rd_u16(p);
    size_t comp_off = 2 + cslen;
    size_t complen = p[comp_off];
    size_t mid_len = comp_off + 1 + complen;
    if (o + mid_len + 2 > cap)
        return -1;
    memcpy(out + o, p, mid_len);
    o += mid_len;
    p += mid_len;

    /* extensions */
    size_t extlen = rd_u16(p);
    p += 2;
    size_t extlen_at = o;
    o += 2;

    const uint8_t *ep = p;
    const uint8_t *ee = p + extlen;
    while (ep < ee) {
        uint16_t et = rd_u16(ep);
        size_t el = rd_u16(ep + 2);
        ep += 4;
        if (et == NK_ECH_OUTER_EXT_TYPE) {
            if (el < 1 || (size_t)ep[0] + 1 != el || (ep[0] & 1u) != 0)
                return -1;
            size_t cnt = ep[0] / 2;
            size_t outer_cursor = 0;
            for (size_t i = 0; i < cnt; i++) {
                uint16_t want = rd_u16(ep + 1 + i * 2);
                if (want == NK_ECH_EXT_TYPE || want == NK_ECH_OUTER_EXT_TYPE)
                    return -1;
                int found = 0;
                while (outer_cursor < outer->nexts) {
                    const ch_ext *oe = &outer->exts[outer_cursor++];
                    if (oe->type == want) {
                        if (o + 4 + oe->len > cap)
                            return -1;
                        wr_u16(out + o, oe->type);
                        wr_u16(out + o + 2, (uint16_t)oe->len);
                        memcpy(out + o + 4, oe->data, oe->len);
                        o += 4 + oe->len;
                        found = 1;
                        break;
                    }
                }
                if (!found)
                    return -1;
            }
        } else {
            if (o + 4 + el > cap)
                return -1;
            wr_u16(out + o, et);
            wr_u16(out + o + 2, (uint16_t)el);
            memcpy(out + o + 4, ep, el);
            o += 4 + el;
        }
        ep += el;
    }

    wr_u16(out + extlen_at, (uint16_t)(o - extlen_at - 2));
    out[0] = 1;
    wr_u24(out + 1, (uint32_t)(o - 4));
    *out_len = o;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Record layer helpers for handshake & streaming                      */
/* ------------------------------------------------------------------ */

static int srv_ech_write_rec(srv_ech_conn *c, int enc_hs, uint8_t type,
                             const uint8_t *data, size_t len)
{
    while (len > 0 || type != 23) {
        size_t n = len > 16384 ? 16384 : len;
        uint8_t *wire = c->wr_cipher;
        wire[1] = 0x03;
        wire[2] = 0x03;
        if (enc_hs == 0) {
            wire[0] = type;
            wr_u16(wire + 3, (uint16_t)n);
            if (n)
                memcpy(wire + 5, data, n);
            if (nk_write_all(c->fd, wire, 5 + n) != 0)
                return -1;
        } else {
            wire[0] = 23;
            wr_u16(wire + 3, (uint16_t)(n + 1 + 16));
            uint8_t nonce[12];
            size_t clen = 0;
            int rc;
            if (enc_hs == 1) {
                make_nonce(c->s_hs_iv, c->s_hs_seq++, nonce);
                nk_aead_ctx *hctx = nk_aead_ctx_new(c->aead, c->s_hs_key);
                if (!hctx)
                    return -1;
                rc = nk_aead_ctx_seal_tls13(hctx, nonce, wire, data, n, type, wire + 5, &clen);
                nk_aead_ctx_free(hctx);
            } else {
                make_nonce(c->s_ap_iv, c->s_ap_seq++, nonce);
                rc = nk_aead_ctx_seal_tls13(c->s_ap_ctx, nonce, wire, data, n, type,
                                            wire + 5, &clen);
            }
            if (rc != 0 || clen != n + 1 + 16)
                return -1;
            if (nk_write_all(c->fd, wire, 5 + clen) != 0)
                return -1;
        }
        data += n;
        len -= n;
        if (len == 0)
            break;
    }
    return 0;
}

static int srv_ech_read_hs_rec(srv_ech_conn *c, int64_t deadline, uint8_t *type,
                               uint8_t *out, size_t *out_len)
{
    for (;;) {
        uint8_t hdr[5];
        if (read_exact_to(c->fd, hdr, 5, deadline) != 0)
            return -1;
        size_t len = rd_u16(hdr + 3);
        if (len > SRV_ECH_MAX_REC)
            return -1;
        uint8_t raw[SRV_ECH_MAX_REC];
        if (read_exact_to(c->fd, raw, len, deadline) != 0)
            return -1;
        if (hdr[0] == 20)
            continue; /* ignore middlebox ChangeCipherSpec */
        if (hdr[0] != 23)
            return -1;
        uint8_t nonce[12];
        make_nonce(c->c_hs_iv, c->c_hs_seq++, nonce);
        size_t plen = 0;
        if (nk_aead_open(c->aead, c->c_hs_key, nonce, hdr, 5, raw, len, out, &plen) != 0)
            return -1;
        while (plen > 0 && out[plen - 1] == 0)
            plen--;
        if (plen == 0)
            return -1;
        *type = out[plen - 1];
        *out_len = plen - 1;
        return 0;
    }
}

/* ------------------------------------------------------------------ */
/* Accept + Handshake                                                  */
/* ------------------------------------------------------------------ */

nk_srv_stream *nk_srv_ech_accept(nk_srv_ech_ctx *ctx, int fd, int timeout_ms,
                                 char *err, size_t errlen)
{
    int64_t deadline = mono_ms() + (timeout_ms > 0 ? timeout_ms : 10000);
    uint8_t *ch_outer = (uint8_t *)malloc(SRV_ECH_CH_MAX);
    uint8_t *ch_inner = (uint8_t *)malloc(SRV_ECH_CH_MAX);
    uint8_t *tr = (uint8_t *)malloc(65536);
    srv_ech_conn *c = (srv_ech_conn *)calloc(1, sizeof(*c));
    if (!ch_outer || !ch_inner || !tr || !c) {
        free(ch_outer);
        free(ch_inner);
        free(tr);
        free(c);
        close(fd);
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    c->fd = fd;

    /* 1. Read ClientHello handshake message (possibly spanning records). */
    size_t ch_outer_len = 0;
    size_t want_total = 0;
    while (want_total == 0 || ch_outer_len < want_total) {
        uint8_t hdr[5];
        if (read_exact_to(fd, hdr, 5, deadline) != 0 || hdr[0] != 22) {
            snprintf(err, errlen, "ech: failed to read ClientHello record");
            goto fail;
        }
        size_t rlen = rd_u16(hdr + 3);
        if (rlen == 0 || ch_outer_len + rlen > SRV_ECH_CH_MAX) {
            snprintf(err, errlen, "ech: ClientHello record too large");
            goto fail;
        }
        if (read_exact_to(fd, ch_outer + ch_outer_len, rlen, deadline) != 0) {
            snprintf(err, errlen, "ech: truncated ClientHello");
            goto fail;
        }
        ch_outer_len += rlen;
        if (want_total == 0 && ch_outer_len >= 4) {
            if (ch_outer[0] != 1) {
                snprintf(err, errlen, "ech: expected ClientHello (1), got %u", ch_outer[0]);
                goto fail;
            }
            want_total = 4u + rd_u24(ch_outer + 1);
            if (want_total > SRV_ECH_CH_MAX) {
                snprintf(err, errlen, "ech: ClientHello too large");
                goto fail;
            }
        }
    }
    ch_outer_len = want_total;

    parsed_ch outer_ch;
    size_t outer_used = 0;
    if (parse_ch_body(ch_outer + 4, ch_outer_len - 4, &outer_ch, &outer_used) != 0 ||
        outer_used != ch_outer_len - 4) {
        snprintf(err, errlen, "ech: malformed ClientHello");
        goto fail;
    }

    /* 2. Attempt ECH decryption if ClientHelloOuter carries 0xfe0d outer extension. */
    int ech_accepted = 0;
    int ech_rejected = 0;
    parsed_ch active_ch = outer_ch;
    const uint8_t *active_ch_bytes = ch_outer;
    size_t active_ch_len = ch_outer_len;

    if (outer_ch.has_ech_outer) {
        if (outer_ch.ech_kdf == NK_HPKE_KDF_SHA256 && outer_ch.ech_enc_len == 32 &&
            outer_ch.ech_payload_len >= 16) {
            uint8_t *aad = (uint8_t *)malloc(ch_outer_len - 4);
            uint8_t *pt = (uint8_t *)malloc(outer_ch.ech_payload_len);
            if (aad && pt) {
                memcpy(aad, ch_outer + 4, ch_outer_len - 4);
                memset(aad + outer_ch.ech_payload_off_in_body, 0, outer_ch.ech_payload_len);
                for (size_t i = 0; i < ctx->nkeys; i++) {
                    if (ctx->keys[i].cfg.config_id != outer_ch.ech_config_id)
                        continue;
                    uint8_t info[8 + sizeof(ctx->keys[i].cfg.raw)];
                    memcpy(info, "tls ech\0", 8);
                    memcpy(info + 8, ctx->keys[i].cfg.raw, ctx->keys[i].cfg.raw_len);
                    nk_hpke_ctx hpke;
                    size_t pt_len = 0;
                    if (nk_hpke_setup_base_r(&hpke, outer_ch.ech_aead, outer_ch.ech_enc,
                                             ctx->keys[i].priv, ctx->keys[i].cfg.pub,
                                             info, 8 + ctx->keys[i].cfg.raw_len) == 0 &&
                        nk_hpke_open(&hpke, aad, ch_outer_len - 4,
                                     outer_ch.ech_payload, outer_ch.ech_payload_len,
                                     pt, &pt_len) == 0) {
                        size_t inner_len = 0;
                        parsed_ch inner_parsed;
                        size_t inner_used = 0;
                        if (reconstruct_inner_ch(pt, pt_len, &outer_ch, ch_inner, SRV_ECH_CH_MAX,
                                                 &inner_len) == 0 &&
                            parse_ch_body(ch_inner + 4, inner_len - 4, &inner_parsed,
                                          &inner_used) == 0 &&
                            inner_used == inner_len - 4) {
                            ech_accepted = 1;
                            active_ch = inner_parsed;
                            active_ch_bytes = ch_inner;
                            active_ch_len = inner_len;
                            nk_memzero(&hpke, sizeof(hpke));
                            break;
                        }
                    }
                    nk_memzero(&hpke, sizeof(hpke));
                }
            }
            free(aad);
            free(pt);
        }
        if (!ech_accepted)
            ech_rejected = 1;
    }

    if (!active_ch.has_tls13 || (!active_ch.has_x25519 && !active_ch.has_mlkem)) {
        snprintf(err, errlen, "ech: client must offer TLS 1.3 with X25519 or X25519MLKEM768");
        goto fail;
    }

    uint16_t suite = 0;
    if (nk_prefer_aes()) {
        if (active_ch.offers_aes128)
            suite = 0x1301;
        else if (active_ch.offers_chacha)
            suite = 0x1303;
    } else {
        if (active_ch.offers_chacha)
            suite = 0x1303;
        else if (active_ch.offers_aes128)
            suite = 0x1301;
    }
    if (!suite) {
        snprintf(err, errlen, "ech: no common TLS 1.3 cipher suite");
        goto fail;
    }
    c->aead = (suite == 0x1303) ? NK_AEAD_CHACHA20POLY1305 : NK_AEAD_AES128GCM;
    c->key_len = (suite == 0x1303) ? 32 : 16;

    /* 3. Key agreement (prefer X25519MLKEM768 if offered, else X25519) */
    uint8_t shared[64];
    size_t shared_len = 0;
    uint16_t share_grp = 0;
    uint8_t srv_share[NK_MLKEM768_CT + 32];
    size_t srv_share_len = 0;
    uint8_t srv_x_priv[32], srv_x_pub[32];
    if (nk_x25519_keypair(srv_x_pub, srv_x_priv) != 0) {
        snprintf(err, errlen, "ech: x25519 keypair failed");
        goto fail;
    }
    if (active_ch.has_mlkem) {
        uint8_t mss[32], xss[32];
        int krc = nk_mlkem768_encaps(srv_share, mss, active_ch.mlkem_ek) != 0 ||
                  nk_x25519_shared(xss, srv_x_priv, active_ch.mlkem_x25519_pub) != 0;
        if (!krc) {
            memcpy(srv_share + NK_MLKEM768_CT, srv_x_pub, 32);
            srv_share_len = NK_MLKEM768_CT + 32;
            share_grp = 4588;
            memcpy(shared, mss, 32);
            memcpy(shared + 32, xss, 32);
            shared_len = 64;
        }
        nk_memzero(mss, sizeof(mss));
        nk_memzero(xss, sizeof(xss));
        if (krc) {
            nk_memzero(srv_x_priv, sizeof(srv_x_priv));
            snprintf(err, errlen, "ech: hybrid encaps failed");
            goto fail;
        }
    } else {
        if (nk_x25519_shared(shared, srv_x_priv, active_ch.x25519_pub) != 0) {
            nk_memzero(srv_x_priv, sizeof(srv_x_priv));
            snprintf(err, errlen, "ech: x25519 shared failed");
            goto fail;
        }
        memcpy(srv_share, srv_x_pub, 32);
        srv_share_len = 32;
        share_grp = 29;
        shared_len = 32;
    }
    nk_memzero(srv_x_priv, sizeof(srv_x_priv));

    /* 4. Build ServerHello (and embed RFC 9849 accept_confirmation when ECH accepted) */
    uint8_t sh[NK_MLKEM768_CT + 256];
    size_t sh_len = 0;
    {
        uint8_t srand[32];
        if (nk_rand_bytes(srand, 32) != 0)
            goto fail;
        if (ech_accepted)
            memset(srand + 24, 0, 8);

        size_t o = 4;
        wr_u16(sh + o, 0x0303);
        o += 2;
        memcpy(sh + o, srand, 32);
        o += 32;
        sh[o++] = (uint8_t)active_ch.sid_len;
        if (active_ch.sid_len) {
            memcpy(sh + o, active_ch.sid, active_ch.sid_len);
            o += active_ch.sid_len;
        }
        wr_u16(sh + o, suite);
        o += 2;
        sh[o++] = 0; /* compression */

        size_t extlen = (4 + 2) + (4 + 4 + srv_share_len);
        wr_u16(sh + o, (uint16_t)extlen);
        o += 2;
        /* supported_versions */
        wr_u16(sh + o, 0x002b);
        wr_u16(sh + o + 2, 2);
        wr_u16(sh + o + 4, 0x0304);
        o += 6;
        /* key_share */
        wr_u16(sh + o, 0x0033);
        wr_u16(sh + o + 2, (uint16_t)(4 + srv_share_len));
        wr_u16(sh + o + 4, share_grp);
        wr_u16(sh + o + 6, (uint16_t)srv_share_len);
        o += 8;
        memcpy(sh + o, srv_share, srv_share_len);
        o += srv_share_len;

        sh[0] = 2;
        wr_u24(sh + 1, (uint32_t)(o - 4));
        sh_len = o;

        if (ech_accepted) {
            /* RFC 9849 §7.2: accept_confirmation over (ClientHelloInner || ServerHelloConf) */
            memcpy(tr, active_ch_bytes, active_ch_len);
            memcpy(tr + active_ch_len, sh, sh_len);
            uint8_t th_conf[32], ext_secret[32], conf[8];
            int crc = nk_sha256(tr, active_ch_len + sh_len, th_conf) != 0 ||
                      nk_hkdf_extract_sha256(NULL, 0, active_ch.random, 32, ext_secret) != 0 ||
                      expand_label(ext_secret, "ech accept confirmation", th_conf, 32,
                                   conf, 8) != 0;
            nk_memzero(ext_secret, sizeof(ext_secret));
            if (crc)
                goto fail;
            memcpy(sh + 4 + 2 + 24, conf, 8);
        }
    }

    /* Transcript = active_ch || ServerHello */
    size_t tr_len = 0;
    memcpy(tr, active_ch_bytes, active_ch_len);
    tr_len += active_ch_len;
    memcpy(tr + tr_len, sh, sh_len);
    tr_len += sh_len;

    uint8_t hs_secret[32], c_hs_sec[32], s_hs_sec[32];
    {
        uint8_t zeros[32] = { 0 };
        uint8_t early[32], derived[32], empty_h[32], th[32];
        int krc = nk_sha256("", 0, empty_h) != 0 ||
                  nk_hkdf_extract_sha256(NULL, 0, zeros, 32, early) != 0 ||
                  derive_secret(early, "derived", empty_h, derived) != 0 ||
                  nk_hkdf_extract_sha256(derived, 32, shared, shared_len, hs_secret) != 0 ||
                  nk_sha256(tr, tr_len, th) != 0 ||
                  derive_secret(hs_secret, "c hs traffic", th, c_hs_sec) != 0 ||
                  derive_secret(hs_secret, "s hs traffic", th, s_hs_sec) != 0 ||
                  derive_key_iv(c_hs_sec, c->key_len, c->c_hs_key, c->c_hs_iv) != 0 ||
                  derive_key_iv(s_hs_sec, c->key_len, c->s_hs_key, c->s_hs_iv) != 0;
        nk_memzero(shared, sizeof(shared));
        nk_memzero(early, sizeof(early));
        nk_memzero(derived, sizeof(derived));
        if (krc) {
            snprintf(err, errlen, "ech: handshake key schedule failed");
            goto fail;
        }
    }

    /* Send plaintext ServerHello + middlebox-compat ChangeCipherSpec */
    uint8_t ccs[1] = { 1 };
    if (srv_ech_write_rec(c, 0, 22, sh, sh_len) != 0 ||
        srv_ech_write_rec(c, 0, 20, ccs, 1) != 0) {
        snprintf(err, errlen, "ech: failed to write ServerHello");
        goto fail;
    }

    /* 5. Negotiate ALPN & build EncryptedExtensions (+ retry_configs if ECH rejected) */
    const char *chosen_alpn = NULL;
    if (ctx->inb->network == NK_NET_GRPC) {
        if (active_ch.offers_h2)
            chosen_alpn = "h2";
    } else if (ctx->inb->network == NK_NET_WS || ctx->inb->network == NK_NET_HTTPUPGRADE) {
        if (active_ch.offers_h1)
            chosen_alpn = "http/1.1";
    } else {
        if (active_ch.offers_h2)
            chosen_alpn = "h2";
        else if (active_ch.offers_h1)
            chosen_alpn = "http/1.1";
    }

    uint8_t ee[2560];
    size_t ee_len = 0;
    {
        size_t o = 4 + 2;
        if (chosen_alpn) {
            size_t al = strlen(chosen_alpn);
            wr_u16(ee + o, 0x0010);
            wr_u16(ee + o + 2, (uint16_t)(al + 3));
            wr_u16(ee + o + 4, (uint16_t)(al + 1));
            ee[o + 6] = (uint8_t)al;
            memcpy(ee + o + 7, chosen_alpn, al);
            o += 7 + al;
        }
        if (ech_rejected && ctx->retry_len > 0 && o + 4 + ctx->retry_len <= sizeof(ee)) {
            wr_u16(ee + o, NK_ECH_EXT_TYPE);
            wr_u16(ee + o + 2, (uint16_t)ctx->retry_len);
            memcpy(ee + o + 4, ctx->retry_list, ctx->retry_len);
            o += 4 + ctx->retry_len;
        }
        wr_u16(ee + 4, (uint16_t)(o - 6));
        ee[0] = 8;
        wr_u24(ee + 1, (uint32_t)(o - 4));
        ee_len = o;
    }

    /* 6. Build Certificate message from ctx->certs */
    size_t cert_list_bytes = 0;
    for (size_t i = 0; i < ctx->ncerts; i++)
        cert_list_bytes += 3 + ctx->certs[i].len + 2;
    size_t cert_msg_len = 4 + 1 + 3 + cert_list_bytes;
    uint8_t *cert_msg = (uint8_t *)malloc(cert_msg_len);
    if (!cert_msg)
        goto fail;
    {
        size_t o = 0;
        cert_msg[o++] = 11;
        wr_u24(cert_msg + o, (uint32_t)(cert_msg_len - 4));
        o += 3;
        cert_msg[o++] = 0; /* certificate_request_context */
        wr_u24(cert_msg + o, (uint32_t)cert_list_bytes);
        o += 3;
        for (size_t i = 0; i < ctx->ncerts; i++) {
            wr_u24(cert_msg + o, (uint32_t)ctx->certs[i].len);
            o += 3;
            memcpy(cert_msg + o, ctx->certs[i].der, ctx->certs[i].len);
            o += ctx->certs[i].len;
            wr_u16(cert_msg + o, 0); /* extensions */
            o += 2;
        }
    }

    if (tr_len + ee_len + cert_msg_len + 1024 > 65536) {
        free(cert_msg);
        goto fail;
    }
    memcpy(tr + tr_len, ee, ee_len);
    tr_len += ee_len;
    memcpy(tr + tr_len, cert_msg, cert_msg_len);
    tr_len += cert_msg_len;

    /* 7. Build CertificateVerify */
    uint8_t cv_msg[4 + 4 + 512];
    size_t cv_len = 0;
    {
        uint8_t th[32], cv_in[64 + 34 + 32];
        memset(cv_in, 0x20, 64);
        memcpy(cv_in + 64, "TLS 1.3, server CertificateVerify", 34);
        if (nk_sha256(tr, tr_len, th) != 0) {
            free(cert_msg);
            goto fail;
        }
        memcpy(cv_in + 64 + 34, th, 32);
        size_t slen = 512;
        if (srv_ech_sign(ctx, cv_in, sizeof(cv_in), cv_msg + 8, &slen) != 0) {
            free(cert_msg);
            snprintf(err, errlen, "ech: CertificateVerify signing failed");
            goto fail;
        }
        cv_msg[0] = 15;
        wr_u24(cv_msg + 1, (uint32_t)(4 + slen));
        wr_u16(cv_msg + 4, ctx->sig_alg);
        wr_u16(cv_msg + 6, (uint16_t)slen);
        cv_len = 8 + slen;
    }
    memcpy(tr + tr_len, cv_msg, cv_len);
    tr_len += cv_len;

    /* 8. Build server Finished */
    uint8_t sfin[36] = { 20, 0, 0, 32 };
    {
        uint8_t th[32], fk[32];
        int rc = nk_sha256(tr, tr_len, th) != 0 ||
                 expand_label(s_hs_sec, "finished", NULL, 0, fk, 32) != 0 ||
                 nk_hmac_sha256(fk, 32, th, 32, sfin + 4) != 0;
        nk_memzero(fk, sizeof(fk));
        if (rc) {
            free(cert_msg);
            goto fail;
        }
    }
    memcpy(tr + tr_len, sfin, sizeof(sfin));
    tr_len += sizeof(sfin);

    /* Send EncryptedExtensions, Certificate, CertificateVerify, Finished */
    int wrc = srv_ech_write_rec(c, 1, 22, ee, ee_len) != 0 ||
              srv_ech_write_rec(c, 1, 22, cert_msg, cert_msg_len) != 0 ||
              srv_ech_write_rec(c, 1, 22, cv_msg, cv_len) != 0 ||
              srv_ech_write_rec(c, 1, 22, sfin, sizeof(sfin)) != 0;
    free(cert_msg);
    if (wrc) {
        snprintf(err, errlen, "ech: failed to send server flight");
        goto fail;
    }

    /* 9. Derive application traffic keys */
    {
        uint8_t zeros[32] = { 0 };
        uint8_t empty_h[32], derived[32], master[32], th[32];
        int krc = nk_sha256("", 0, empty_h) != 0 ||
                  derive_secret(hs_secret, "derived", empty_h, derived) != 0 ||
                  nk_hkdf_extract_sha256(derived, 32, zeros, 32, master) != 0 ||
                  nk_sha256(tr, tr_len, th) != 0 ||
                  derive_secret(master, "c ap traffic", th, c->c_ap_secret) != 0 ||
                  derive_secret(master, "s ap traffic", th, c->s_ap_secret) != 0 ||
                  derive_key_iv(c->c_ap_secret, c->key_len, c->c_ap_key, c->c_ap_iv) != 0 ||
                  derive_key_iv(c->s_ap_secret, c->key_len, c->s_ap_key, c->s_ap_iv) != 0;
        nk_memzero(derived, sizeof(derived));
        nk_memzero(master, sizeof(master));
        nk_memzero(hs_secret, sizeof(hs_secret));
        nk_memzero(s_hs_sec, sizeof(s_hs_sec));
        if (krc) {
            nk_memzero(c_hs_sec, sizeof(c_hs_sec));
            snprintf(err, errlen, "ech: application key derivation failed");
            goto fail;
        }
    }

    /* 10. Read & verify client Finished */
    {
        uint8_t rtype = 0;
        uint8_t rec[SRV_ECH_MAX_REC];
        size_t rlen = 0;
        if (srv_ech_read_hs_rec(c, deadline, &rtype, rec, &rlen) != 0 ||
            rtype != 22 || rlen != 36 || rec[0] != 20 || rd_u24(rec + 1) != 32) {
            nk_memzero(c_hs_sec, sizeof(c_hs_sec));
            snprintf(err, errlen, "ech: invalid client Finished (ech_rejected=%d)", ech_rejected);
            goto fail;
        }
        uint8_t th[32], fk[32], expect[32];
        int ok = nk_sha256(tr, tr_len, th) == 0 &&
                 expand_label(c_hs_sec, "finished", NULL, 0, fk, 32) == 0 &&
                 nk_hmac_sha256(fk, 32, th, 32, expect) == 0 &&
                 nk_ct_memcmp(expect, rec + 4, 32) == 0;
        nk_memzero(fk, sizeof(fk));
        nk_memzero(expect, sizeof(expect));
        nk_memzero(c_hs_sec, sizeof(c_hs_sec));
        if (!ok) {
            snprintf(err, errlen, "ech: client Finished verification failed");
            goto fail;
        }
    }

    c->c_ap_ctx = nk_aead_ctx_new(c->aead, c->c_ap_key);
    c->s_ap_ctx = nk_aead_ctx_new(c->aead, c->s_ap_key);
    if (!c->c_ap_ctx || !c->s_ap_ctx) {
        snprintf(err, errlen, "ech: aead context init failed");
        goto fail;
    }
    nk_memzero(c->c_hs_key, sizeof(c->c_hs_key));
    nk_memzero(c->s_hs_key, sizeof(c->s_hs_key));
    nk_memzero(c->c_hs_iv, sizeof(c->c_hs_iv));
    nk_memzero(c->s_hs_iv, sizeof(c->s_hs_iv));

    nk_set_nonblock(fd, 1);
    nk_srv_stream *s = (nk_srv_stream *)calloc(1, sizeof(*s));
    if (!s)
        goto fail;
    s->fd = fd;
    s->kind = NK_SRV_STREAM_ECH;
    s->impl = c;
    if (chosen_alpn)
        snprintf(s->alpn, sizeof(s->alpn), "%s", chosen_alpn);
    pthread_mutex_init(&s->wlock, NULL);
    s->wlock_init = 1;

    NK_LOGD("[%s] ech handshake ok (ech=%s, sni=%s, alpn=%s)",
            ctx->inb->tag, ech_accepted ? "accepted" : (ech_rejected ? "rejected" : "none"),
            active_ch.sni[0] ? active_ch.sni : "-", chosen_alpn ? chosen_alpn : "-");

    free(ch_outer);
    free(ch_inner);
    free(tr);
    return s;

fail:
    nk_aead_ctx_free(c->c_ap_ctx);
    nk_aead_ctx_free(c->s_ap_ctx);
    nk_memzero(c, sizeof(*c));
    free(c);
    free(ch_outer);
    free(ch_inner);
    free(tr);
    close(fd);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Stream I/O for NK_SRV_STREAM_ECH                                    */
/* ------------------------------------------------------------------ */

static int srv_ech_read_exact(srv_ech_conn *c, uint8_t *out, size_t len)
{
    while (len > 0) {
        if (c->rd_pos < c->rd_len) {
            size_t avail = c->rd_len - c->rd_pos;
            size_t take = avail < len ? avail : len;
            memcpy(out, c->rd_buf + c->rd_pos, take);
            c->rd_pos += take;
            out += take;
            len -= take;
            continue;
        }
        ssize_t n = recv(c->fd, c->rd_buf, sizeof(c->rd_buf), 0);
        if (n > 0) {
            c->rd_pos = 0;
            c->rd_len = (size_t)n;
            continue;
        }
        if (n == 0)
            return -1;
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            struct pollfd p = { c->fd, POLLIN, 0 };
            int pr = poll(&p, 1, 100);
            if (pr < 0 && errno != EINTR)
                return -1;
            continue;
        }
        return -1;
    }
    return 0;
}

ssize_t nk_srv_ech_stream_read(nk_srv_stream *s, void *buf, size_t len)
{
    srv_ech_conn *c = (srv_ech_conn *)s->impl;
    if (!c)
        return -1;
    for (;;) {
        if (c->app_pos < c->app_len) {
            size_t avail = c->app_len - c->app_pos;
            size_t take = avail < len ? avail : len;
            memcpy(buf, c->app + c->app_pos, take);
            c->app_pos += take;
            return (ssize_t)take;
        }
        if (c->app_eof)
            return 0;
        uint8_t hdr[5];
        if (srv_ech_read_exact(c, hdr, 5) != 0)
            return -1;
        size_t rlen = rd_u16(hdr + 3);
        if (rlen > SRV_ECH_MAX_REC)
            return -1;
        uint8_t raw[SRV_ECH_MAX_REC];
        if (srv_ech_read_exact(c, raw, rlen) != 0)
            return -1;
        if (hdr[0] == 20)
            continue;
        if (hdr[0] != 23)
            return -1;
        uint8_t nonce[12];
        make_nonce(c->c_ap_iv, c->c_ap_seq++, nonce);
        size_t plen = 0;
        if (nk_aead_ctx_open(c->c_ap_ctx, nonce, hdr, 5, raw, rlen, c->app, &plen) != 0)
            return -1;
        while (plen > 0 && c->app[plen - 1] == 0)
            plen--;
        if (plen == 0)
            return -1;
        uint8_t rtype = c->app[plen - 1];
        size_t dlen = plen - 1;
        if (rtype == 23) {
            if (dlen == 0)
                continue;
            c->app_pos = 0;
            c->app_len = dlen;
        } else if (rtype == 21) {
            if (dlen >= 2 && c->app[1] == 0) {
                c->app_eof = 1;
                return 0;
            }
            return -1;
        } else if (rtype == 22) {
            /* Ignore post-handshake messages or handle KeyUpdate */
            if (dlen == 5 && c->app[0] == 24 && c->app[4] <= 1) {
                uint8_t ns[32], nk[32], niv[12];
                if (expand_label(c->c_ap_secret, "traffic upd", NULL, 0, ns, 32) != 0 ||
                    derive_key_iv(ns, c->key_len, nk, niv) != 0)
                    return -1;
                nk_aead_ctx *nc = nk_aead_ctx_new(c->aead, nk);
                if (!nc)
                    return -1;
                memcpy(c->c_ap_secret, ns, 32);
                memcpy(c->c_ap_key, nk, 32);
                memcpy(c->c_ap_iv, niv, 12);
                nk_aead_ctx_free(c->c_ap_ctx);
                c->c_ap_ctx = nc;
                c->c_ap_seq = 0;
                nk_memzero(ns, sizeof(ns));
                nk_memzero(nk, sizeof(nk));
                nk_memzero(niv, sizeof(niv));
            }
        } else {
            return -1;
        }
    }
}

int nk_srv_ech_stream_write(nk_srv_stream *s, const void *buf, size_t len)
{
    srv_ech_conn *c = (srv_ech_conn *)s->impl;
    if (!c)
        return -1;
    return srv_ech_write_rec(c, 2, 23, (const uint8_t *)buf, len);
}

int nk_srv_ech_stream_pending(const nk_srv_stream *s)
{
    const srv_ech_conn *c = (const srv_ech_conn *)s->impl;
    return c && (c->app_pos < c->app_len || c->rd_pos < c->rd_len);
}

size_t nk_srv_ech_stream_drain_raw(nk_srv_stream *s, void *buf, size_t len)
{
    srv_ech_conn *c = (srv_ech_conn *)s->impl;
    if (!c || c->rd_pos >= c->rd_len)
        return 0;
    size_t avail = c->rd_len - c->rd_pos;
    size_t take = avail < len ? avail : len;
    memcpy(buf, c->rd_buf + c->rd_pos, take);
    c->rd_pos += take;
    return take;
}

void nk_srv_ech_stream_free(nk_srv_stream *s)
{
    srv_ech_conn *c = (srv_ech_conn *)s->impl;
    if (!c)
        return;
    nk_aead_ctx_free(c->c_ap_ctx);
    nk_aead_ctx_free(c->s_ap_ctx);
    nk_memzero(c, sizeof(*c));
    free(c);
    s->impl = NULL;
}
