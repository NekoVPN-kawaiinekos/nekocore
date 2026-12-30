/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"
#include "hy2_brutal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stddef.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Constant-time string equality for Hysteria 2 auth secrets */
static int ct_streq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    size_t la = strlen(a), lb = strlen(b);
    size_t n = la < lb ? la : lb;
    uint8_t diff = (uint8_t)(la != lb);
    for (size_t i = 0; i < n; i++)
        diff |= (uint8_t)((unsigned char)a[i] ^ (unsigned char)b[i]);
    return diff == 0;
}

int nk_srv_hy2_auth(nk_srv_inbound *inb, const char *auth, char email_out[128])
{
    if (email_out)
        email_out[0] = '\0';
    if (!inb || !auth || !*auth)
        return 0;
    int found = 0;
    if (inb->clients_lock_init)
        pthread_rwlock_rdlock(&inb->clients_lock);
    for (size_t i = 0; i < inb->nclients; i++) {
        if (inb->clients[i].auth && ct_streq(inb->clients[i].auth, auth)) {
            found = 1;
            if (email_out && inb->clients[i].email)
                snprintf(email_out, 128, "%s", inb->clients[i].email);
        }
    }
    if (inb->clients_lock_init)
        pthread_rwlock_unlock(&inb->clients_lock);
    return found;
}

#ifndef NK_HY2

nk_srv_hy2_ctx *nk_srv_hy2_ctx_new(const nk_srv_inbound *inb, char *err, size_t errlen)
{
    (void)inb;
    snprintf(err, errlen, "hysteria2 requires QUIC=1 build");
    return NULL;
}

void nk_srv_hy2_ctx_free(nk_srv_hy2_ctx *ctx)
{
    (void)ctx;
}

void nk_srv_hy2_serve(nk_srv_cfg *cfg, nk_srv_inbound *inb, int *active_conns, volatile int *stop)
{
    (void)cfg;
    (void)inb;
    (void)active_conns;
    (void)stop;
}

int nk_srv_quic_cc_algo(const nk_srv_hy2_ctx *ctx)
{
    (void)ctx;
    return 0;
}

int nk_srv_quic_attach_tls(nk_srv_hy2_ctx *ctx, void *qconn, void **tls_state_out)
{
    (void)ctx;
    (void)qconn;
    (void)tls_state_out;
    return -1;
}

void nk_srv_quic_detach_tls(void *tls_state)
{
    (void)tls_state;
}

#else /* NK_HY2 */

#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>

#ifdef NK_TLS_OPENSSL
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#else
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>
#include <ngtcp2/ngtcp2_crypto_picotls.h>
#include <picotls.h>
#include <picotls/mbedtls.h>
#include <psa/crypto.h>
#endif

#define HY2_SCID_LEN 16
#define HY2_MAX_SCIDS 8
#define HY2_QUIC_MAX_PKT 1500
#define HY2_QUIC_TX_MTU 1350
#define HY2_WIRE_MAX 2048
#define HY2_STREAM_TX_CAP (256 * 1024)
#define HY2_STREAM_UP_CAP (64 * 1024)
#define HY2_AUTH_TX_CAP 1024
#define HY2_UDP_MAX_PAYLOAD 4094
#define HY2_UDP_MAX_FRAGS 8
#define HY2_UDP_MAX_SESS 64
#define HY2_UDP_IDLE_NS (60ULL * NGTCP2_SECONDS)
#define HY2_DGRAM_Q_CAP 64
#define HY2_MAX_DGRAM_FRAME 1200
#define HY2_BATCH_MAX 32
#if defined(__linux__) && (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
#define HY2_HAS_MMSG 1
#define NK_UDP_SEGMENT 103
#define NK_UDP_GRO 104
#define HY2_GRO_BUF_SZ 65536
#endif

/* ------------------------------------------------------------------ */
/* Varint / QPACK / Hysteria 2 wire helpers                            */
/* ------------------------------------------------------------------ */

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * NGTCP2_SECONDS + (uint64_t)ts.tv_nsec;
}

static size_t put_varint(uint8_t *out, uint64_t v)
{
    if (v < 64) {
        out[0] = (uint8_t)v;
        return 1;
    }
    if (v < 16384) {
        out[0] = (uint8_t)(0x40 | (v >> 8));
        out[1] = (uint8_t)v;
        return 2;
    }
    if (v < (1ULL << 30)) {
        out[0] = (uint8_t)(0x80 | (v >> 24));
        out[1] = (uint8_t)(v >> 16);
        out[2] = (uint8_t)(v >> 8);
        out[3] = (uint8_t)v;
        return 4;
    }
    out[0] = (uint8_t)(0xc0 | (v >> 56));
    for (int i = 1; i < 8; i++)
        out[i] = (uint8_t)(v >> (56 - i * 8));
    return 8;
}

static int get_varint(const uint8_t *in, size_t len, size_t *off, uint64_t *val)
{
    if (*off >= len)
        return 0;
    size_t w = (size_t)1u << (in[*off] >> 6);
    if (len - *off < w)
        return 0;
    uint64_t v = in[(*off)++] & 0x3fu;
    while (--w)
        v = (v << 8) | in[(*off)++];
    *val = v;
    return 1;
}

static size_t qpack_prefix(uint8_t *p, unsigned mask, unsigned bits, size_t n)
{
    if (n < mask) {
        *p = (uint8_t)(bits | n);
        return 1;
    }
    size_t i = 1;
    *p = (uint8_t)(bits | mask);
    n -= mask;
    while (n >= 128) {
        p[i++] = (uint8_t)(n | 128);
        n >>= 7;
    }
    p[i++] = (uint8_t)n;
    return i;
}

static size_t qpack_literal(uint8_t *p, const char *name, const char *value)
{
    size_t n = strlen(name), v = strlen(value);
    size_t pos = qpack_prefix(p, 7, 0x30, n);
    memcpy(p + pos, name, n);
    pos += n;
    pos += qpack_prefix(p + pos, 127, 0, v);
    memcpy(p + pos, value, v);
    return pos + v;
}

static void fill_ascii_pad(uint8_t *dst, size_t len)
{
    static const char alpha[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    uint8_t rnd[256];
    size_t pos = 0;
    while (pos < len) {
        size_t chunk = len - pos > sizeof(rnd) ? sizeof(rnd) : len - pos;
        if (nk_rand_bytes(rnd, chunk) != 0) {
            memset(dst + pos, 'x', chunk);
        } else {
            for (size_t i = 0; i < chunk; i++)
                dst[pos + i] = (uint8_t)alpha[rnd[i] % (sizeof(alpha) - 1)];
        }
        pos += chunk;
    }
}

static size_t build_h3_auth_ok(uint8_t *buf, size_t cap, uint64_t rx_bps, int send_auto)
{
    if (cap < 512)
        return 0;
    size_t plen = (size_t)nk_range_rand(64, 192);
    char pad[193];
    fill_ascii_pad((uint8_t *)pad, plen);
    pad[plen] = '\0';

    char rx_str[32];
    if (send_auto)
        snprintf(rx_str, sizeof(rx_str), "auto");
    else
        snprintf(rx_str, sizeof(rx_str), "%" PRIu64, rx_bps);

    uint8_t block[512];
    block[0] = 0; /* Required Insert Count */
    block[1] = 0; /* Delta Base */
    size_t blen = 2;
    blen += qpack_literal(block + blen, ":status", "233");
    blen += qpack_literal(block + blen, "hysteria-udp", "true");
    blen += qpack_literal(block + blen, "hysteria-cc-rx", rx_str);
    blen += qpack_literal(block + blen, "hysteria-padding", pad);

    size_t o = 0;
    buf[o++] = 0x01; /* HEADERS */
    o += put_varint(buf + o, blen);
    memcpy(buf + o, block, blen);
    return o + blen;
}

static size_t build_h3_404(uint8_t *buf, size_t cap)
{
    if (cap < 128)
        return 0;
    uint8_t block[128];
    block[0] = 0;
    block[1] = 0;
    size_t blen = 2;
    blen += qpack_literal(block + blen, ":status", "404");
    blen += qpack_literal(block + blen, "content-length", "0");

    size_t o = 0;
    buf[o++] = 0x01; /* HEADERS */
    o += put_varint(buf + o, blen);
    memcpy(buf + o, block, blen);
    return o + blen;
}

static int rcbuf_eq(nghttp3_rcbuf *s, const char *val)
{
    nghttp3_vec v = nghttp3_rcbuf_get_buf(s);
    return v.len == strlen(val) && !strncasecmp((const char *)v.base, val, v.len);
}

static int parse_u64_hdr(const uint8_t *p, size_t len, uint64_t *out)
{
    if (!len || len > 20)
        return 0;
    uint64_t v = 0;
    for (size_t i = 0; i < len; i++) {
        if (p[i] < '0' || p[i] > '9')
            return 0;
        uint64_t d = (uint64_t)(p[i] - '0');
        if (v > (UINT64_MAX - d) / 10ULL)
            return 0;
        v = v * 10ULL + d;
    }
    *out = v;
    return 1;
}

/* Returns 0 if incomplete, 1 if complete valid POST /auth (auth copied), -1 if non-auth/bad. */
static int parse_h3_auth_req(const uint8_t *buf, size_t len, char *auth_out, size_t auth_cap,
                             uint64_t *remote_rx_out)
{
    auth_out[0] = '\0';
    if (remote_rx_out)
        *remote_rx_out = 0;
    size_t off = 0;
    uint64_t ftype = 0, flen = 0;
    if (!get_varint(buf, len, &off, &ftype) || !get_varint(buf, len, &off, &flen))
        return 0;
    if (ftype != 0x01 || flen > 16384)
        return -1;
    if (flen > len - off)
        return 0;

    nghttp3_qpack_decoder *dec = NULL;
    nghttp3_qpack_stream_context *sctx = NULL;
    int rc = -1, is_post = 0, is_auth_path = 0, got_auth = 0;
    if (nghttp3_qpack_decoder_new(&dec, 0, 0, nghttp3_mem_default()) ||
        nghttp3_qpack_stream_context_new(&sctx, 0, nghttp3_mem_default()))
        goto out;

    size_t rem = (size_t)flen;
    for (;;) {
        nghttp3_qpack_nv nv;
        uint8_t flags = 0;
        nghttp3_ssize used = nghttp3_qpack_decoder_read_request(
            dec, sctx, &nv, &flags, buf + off, rem, 1);
        if (used < 0 || (size_t)used > rem || (flags & NGHTTP3_QPACK_DECODE_FLAG_BLOCKED))
            break;
        off += (size_t)used;
        rem -= (size_t)used;
        if (flags & NGHTTP3_QPACK_DECODE_FLAG_EMIT) {
            if (rcbuf_eq(nv.name, ":method") && rcbuf_eq(nv.value, "POST"))
                is_post = 1;
            else if (rcbuf_eq(nv.name, ":path") && rcbuf_eq(nv.value, "/auth"))
                is_auth_path = 1;
            else if (rcbuf_eq(nv.name, "hysteria-auth")) {
                nghttp3_vec v = nghttp3_rcbuf_get_buf(nv.value);
                if (v.len > 0 && v.len < auth_cap) {
                    memcpy(auth_out, v.base, v.len);
                    auth_out[v.len] = '\0';
                    got_auth = 1;
                }
            } else if (rcbuf_eq(nv.name, "hysteria-cc-rx") && remote_rx_out) {
                nghttp3_vec v = nghttp3_rcbuf_get_buf(nv.value);
                uint64_t rx = 0;
                if (parse_u64_hdr(v.base, v.len, &rx))
                    *remote_rx_out = rx;
            }
            nghttp3_rcbuf_decref(nv.name);
            nghttp3_rcbuf_decref(nv.value);
        }
        if (flags & NGHTTP3_QPACK_DECODE_FLAG_FINAL) {
            if (is_post && is_auth_path && got_auth && rem == 0)
                rc = 1;
            break;
        }
        if (!used && !flags)
            break;
    }
out:
    if (sctx)
        nghttp3_qpack_stream_context_del(sctx);
    if (dec)
        nghttp3_qpack_decoder_del(dec);
    return rc;
}

static size_t build_tcp_reply(uint8_t *buf, size_t cap, int status, const char *msg)
{
    size_t mlen = msg ? strlen(msg) : 0;
    size_t plen = (size_t)nk_range_rand(32, 64);
    if (1 + 2 + mlen + 2 + plen > cap)
        return 0;
    size_t o = 0;
    buf[o++] = (uint8_t)status;
    o += put_varint(buf + o, mlen);
    if (mlen > 0) {
        memcpy(buf + o, msg, mlen);
        o += mlen;
    }
    o += put_varint(buf + o, plen);
    fill_ascii_pad(buf + o, plen);
    return o + plen;
}

/* ------------------------------------------------------------------ */
/* Authenticated QUIC session ticket encryption (picotls & unit tests) */
/* ------------------------------------------------------------------ */

static const uint8_t NK_QUIC_TICKET_AAD[] = "nk-quic-ticket-v1";

int nk_srv_quic_ticket_seal(const uint8_t key[32], uint32_t quic_ver, const uint8_t *in,
                            size_t inlen, uint8_t *out, size_t outcap, size_t *outlen)
{
    if (!key || !out || !outlen || (!in && inlen > 0) || inlen > 16384)
        return -1;
    size_t ptlen = inlen + 4;
    size_t need = 12 + ptlen + 16;
    if (outcap < need)
        return -1;
    uint8_t *pt = (uint8_t *)malloc(ptlen);
    if (!pt)
        return -1;
    if (inlen > 0)
        memcpy(pt, in, inlen);
    uint32_t ver_be = htonl(quic_ver);
    memcpy(pt + inlen, &ver_be, 4);

    if (nk_rand_bytes(out, 12) != 0) {
        nk_memzero(pt, ptlen);
        free(pt);
        return -1;
    }
    size_t ctlen = outcap - 12;
    int rc = nk_aead_seal(NK_AEAD_CHACHA20POLY1305, key, out, NK_QUIC_TICKET_AAD,
                          sizeof(NK_QUIC_TICKET_AAD) - 1, pt, ptlen, out + 12, &ctlen);
    nk_memzero(pt, ptlen);
    free(pt);
    if (rc != 0)
        return -1;
    *outlen = 12 + ctlen;
    return 0;
}

int nk_srv_quic_ticket_open(const uint8_t key[32], uint32_t expected_ver, const uint8_t *in,
                            size_t inlen, uint8_t *out, size_t outcap, size_t *outlen)
{
    if (!key || !in || !out || !outlen)
        return -1;
    if (inlen < 12 + 4 + 16 || inlen > 12 + 16384 + 4 + 16)
        return -1;
    size_t ptcap = inlen - 12 - 16;
    if (outcap < ptcap - 4)
        return -1;
    uint8_t *pt = (uint8_t *)malloc(ptcap);
    if (!pt)
        return -1;
    size_t ptlen = ptcap;
    int rc = nk_aead_open(NK_AEAD_CHACHA20POLY1305, key, in, NK_QUIC_TICKET_AAD,
                          sizeof(NK_QUIC_TICKET_AAD) - 1, in + 12, inlen - 12, pt, &ptlen);
    if (rc != 0 || ptlen < 4) {
        nk_memzero(pt, ptcap);
        free(pt);
        return -1;
    }
    uint32_t ver_be = 0;
    memcpy(&ver_be, pt + ptlen - 4, 4);
    if (ntohl(ver_be) != expected_ver) {
        nk_memzero(pt, ptcap);
        free(pt);
        return -1;
    }
    size_t datalen = ptlen - 4;
    if (datalen > outcap) {
        nk_memzero(pt, ptcap);
        free(pt);
        return -1;
    }
    if (datalen > 0)
        memcpy(out, pt, datalen);
    nk_memzero(pt, ptcap);
    free(pt);
    *outlen = datalen;
    return 0;
}

/* ------------------------------------------------------------------ */
/* TLS context (OpenSSL 3.5 or mbedTLS/picotls)                        */
/* ------------------------------------------------------------------ */

#ifdef NK_TLS_OPENSSL

static pthread_once_t g_ossl_quic_once = PTHREAD_ONCE_INIT;
static void init_ossl_quic_once(void)
{
    (void)ngtcp2_crypto_ossl_init();
}

static int alpn_select_h3(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg)
{
    (void)ssl;
    (void)arg;
    static const unsigned char h3[] = { 2, 'h', '3' };
    if (SSL_select_next_proto((unsigned char **)out, outlen, h3, sizeof(h3), in, inlen) ==
        OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_OK;
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

static int ossl_gen_ticket_cb(SSL *ssl, void *arg)
{
    (void)arg;
    ngtcp2_crypto_conn_ref *ref = (ngtcp2_crypto_conn_ref *)SSL_get_app_data(ssl);
    ngtcp2_conn *conn = ref ? ref->get_conn(ref) : NULL;
    if (!conn)
        return 0;
    uint32_t ver = htonl(ngtcp2_conn_get_negotiated_version2(conn));
    SSL_SESSION *sess = SSL_get0_session(ssl);
    if (!sess || !SSL_SESSION_set1_ticket_appdata(sess, &ver, sizeof(ver)))
        return 0;
    return 1;
}

static SSL_TICKET_RETURN ossl_decrypt_ticket_cb(SSL *ssl, SSL_SESSION *session,
                                                const unsigned char *keyname, size_t keynamelen,
                                                SSL_TICKET_STATUS status, void *arg)
{
    (void)keyname;
    (void)keynamelen;
    (void)arg;
    switch (status) {
    case SSL_TICKET_EMPTY:
    case SSL_TICKET_NO_DECRYPT:
        return SSL_TICKET_RETURN_IGNORE_RENEW;
    default:
        break;
    }

    void *pver = NULL;
    size_t verlen = 0;
    uint32_t ver = 0;
    ngtcp2_crypto_conn_ref *ref = (ngtcp2_crypto_conn_ref *)SSL_get_app_data(ssl);
    ngtcp2_conn *conn = ref ? ref->get_conn(ref) : NULL;
    if (!conn || !SSL_SESSION_get0_ticket_appdata(session, &pver, &verlen) ||
        verlen != sizeof(ver)) {
        return status == SSL_TICKET_SUCCESS ? SSL_TICKET_RETURN_IGNORE
                                            : SSL_TICKET_RETURN_IGNORE_RENEW;
    }
    memcpy(&ver, pver, sizeof(ver));
    if (ngtcp2_conn_get_client_chosen_version2(conn) != ntohl(ver)) {
        return status == SSL_TICKET_SUCCESS ? SSL_TICKET_RETURN_IGNORE
                                            : SSL_TICKET_RETURN_IGNORE_RENEW;
    }
    return status == SSL_TICKET_SUCCESS ? SSL_TICKET_RETURN_USE : SSL_TICKET_RETURN_USE_RENEW;
}

struct nk_srv_hy2_ctx {
    SSL_CTX *ssl_ctx;
    int cc_algo;
};

nk_srv_hy2_ctx *nk_srv_hy2_ctx_new(const nk_srv_inbound *inb, char *err, size_t errlen)
{
    pthread_once(&g_ossl_quic_once, init_ossl_quic_once);
    nk_srv_hy2_ctx *ctx = (nk_srv_hy2_ctx *)calloc(1, sizeof(*ctx));
    if (!ctx) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    ctx->cc_algo = NGTCP2_CC_ALGO_BBR;
    if (inb->hy2_congestion) {
        if (!strcasecmp(inb->hy2_congestion, "cubic"))
            ctx->cc_algo = NGTCP2_CC_ALGO_CUBIC;
        else if (!strcasecmp(inb->hy2_congestion, "reno"))
            ctx->cc_algo = NGTCP2_CC_ALGO_RENO;
    }
    ctx->ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx->ssl_ctx) {
        snprintf(err, errlen, "SSL_CTX_new failed");
        free(ctx);
        return NULL;
    }
    SSL_CTX_set_min_proto_version(ctx->ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx->ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_early_data(ctx->ssl_ctx, UINT32_MAX);
    if (nk_prefer_aes()) {
        (void)SSL_CTX_set_ciphersuites(
            ctx->ssl_ctx,
            "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384");
        SSL_CTX_set_options(ctx->ssl_ctx, SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_NO_ANTI_REPLAY
#ifdef SSL_OP_PRIORITIZE_CHACHA
                                              | SSL_OP_PRIORITIZE_CHACHA
#endif
        );
    } else {
        (void)SSL_CTX_set_ciphersuites(
            ctx->ssl_ctx,
            "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384");
        SSL_CTX_set_options(ctx->ssl_ctx, SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_NO_ANTI_REPLAY);
    }
    if (SSL_CTX_use_certificate_chain_file(ctx->ssl_ctx, inb->cert_file) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx->ssl_ctx, inb->key_file, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx->ssl_ctx) != 1) {
        snprintf(err, errlen, "hy2: failed to load cert '%s' / key '%s'",
                 inb->cert_file, inb->key_file);
        SSL_CTX_free(ctx->ssl_ctx);
        free(ctx);
        return NULL;
    }
    static const unsigned char sid_ctx[] = "nekoserver-quic";
    SSL_CTX_set_session_id_context(ctx->ssl_ctx, sid_ctx, sizeof(sid_ctx) - 1);
    SSL_CTX_set_num_tickets(ctx->ssl_ctx, 2);
    SSL_CTX_set_session_ticket_cb(ctx->ssl_ctx, ossl_gen_ticket_cb, ossl_decrypt_ticket_cb, NULL);
    SSL_CTX_set_alpn_select_cb(ctx->ssl_ctx, alpn_select_h3, NULL);
    return ctx;
}

void nk_srv_hy2_ctx_free(nk_srv_hy2_ctx *ctx)
{
    if (!ctx)
        return;
    if (ctx->ssl_ctx)
        SSL_CTX_free(ctx->ssl_ctx);
    free(ctx);
}

#else /* NK_TLS_MBEDTLS (picotls + mbedTLS) */

typedef struct {
    ptls_sign_certificate_t super;
    mbedtls_pk_context *pk;
    mbedtls_ctr_drbg_context *drbg;
    pthread_mutex_t *mu;
} mbed_ptls_signer;

static int mbed_ptls_sign(ptls_sign_certificate_t *self, ptls_t *tls,
                          ptls_async_job_t **async, uint16_t *selected_algorithm,
                          ptls_buffer_t *output, ptls_iovec_t input,
                          const uint16_t *algorithms, size_t num_algorithms)
{
    (void)tls;
    (void)async;
    mbed_ptls_signer *s = (mbed_ptls_signer *)self;
    uint16_t want = 0;
    mbedtls_md_type_t md = MBEDTLS_MD_NONE;
    int is_ec = 0;

    if (mbedtls_pk_can_do(s->pk, MBEDTLS_PK_ECDSA)) {
        is_ec = 1;
        mbedtls_ecp_group grp;
        mbedtls_ecp_group_init(&grp);
        mbedtls_ecp_group_id gid = MBEDTLS_ECP_DP_NONE;
        if (mbedtls_ecp_export(mbedtls_pk_ec(*s->pk), &grp, NULL, NULL) == 0)
            gid = grp.id;
        mbedtls_ecp_group_free(&grp);
        if (gid == MBEDTLS_ECP_DP_SECP256R1) {
            want = PTLS_SIGNATURE_ECDSA_SECP256R1_SHA256;
            md = MBEDTLS_MD_SHA256;
        } else if (gid == MBEDTLS_ECP_DP_SECP384R1) {
            want = PTLS_SIGNATURE_ECDSA_SECP384R1_SHA384;
            md = MBEDTLS_MD_SHA384;
        } else {
            return PTLS_ALERT_HANDSHAKE_FAILURE;
        }
        int ok = 0;
        for (size_t i = 0; i < num_algorithms; i++) {
            if (algorithms[i] == want) {
                ok = 1;
                break;
            }
        }
        if (!ok)
            return PTLS_ALERT_HANDSHAKE_FAILURE;
    } else if (mbedtls_pk_can_do(s->pk, MBEDTLS_PK_RSA)) {
        for (size_t i = 0; i < num_algorithms; i++) {
            if (algorithms[i] == PTLS_SIGNATURE_RSA_PSS_RSAE_SHA256) {
                want = algorithms[i];
                md = MBEDTLS_MD_SHA256;
                break;
            }
            if (algorithms[i] == PTLS_SIGNATURE_RSA_PSS_RSAE_SHA384) {
                want = algorithms[i];
                md = MBEDTLS_MD_SHA384;
                break;
            }
        }
        if (!want)
            return PTLS_ALERT_HANDSHAKE_FAILURE;
    } else {
        return PTLS_ALERT_HANDSHAKE_FAILURE;
    }

    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(md);
    unsigned char hash[MBEDTLS_MD_MAX_SIZE];
    if (!info || mbedtls_md(info, input.base, input.len, hash) != 0)
        return PTLS_ALERT_INTERNAL_ERROR;
    size_t hlen = mbedtls_md_get_size(info);

    unsigned char sig[MBEDTLS_PK_SIGNATURE_MAX_SIZE];
    size_t slen = 0;
    int rc;
    pthread_mutex_lock(s->mu);
    if (is_ec) {
        rc = mbedtls_pk_sign(s->pk, md, hash, hlen, sig, sizeof(sig), &slen,
                             mbedtls_ctr_drbg_random, s->drbg);
    } else {
        mbedtls_pk_rsassa_pss_options opts = { md, (int)hlen };
        rc = mbedtls_pk_sign_ext(MBEDTLS_PK_RSASSA_PSS, s->pk, md, hash, hlen,
                                 sig, sizeof(sig), &slen, mbedtls_ctr_drbg_random, s->drbg);
        (void)opts;
    }
    pthread_mutex_unlock(s->mu);
    if (rc != 0)
        return PTLS_ALERT_INTERNAL_ERROR;

    if (ptls_buffer_reserve(output, slen) != 0)
        return PTLS_ERROR_NO_MEMORY;
    memcpy(output->base + output->off, sig, slen);
    output->off += slen;
    *selected_algorithm = want;
    return 0;
}

static int ptls_on_ch(ptls_on_client_hello_t *self, ptls_t *tls,
                      ptls_on_client_hello_parameters_t *params)
{
    (void)self;
    for (size_t i = 0; i < params->negotiated_protocols.count; i++) {
        ptls_iovec_t p = params->negotiated_protocols.list[i];
        if (p.len == 2 && memcmp(p.base, "h3", 2) == 0) {
            ptls_set_negotiated_protocol(tls, "h3", 2);
            return 0;
        }
    }
    return PTLS_ALERT_NO_APPLICATION_PROTOCOL;
}

struct nk_srv_hy2_ctx {
    ptls_context_t ptls_ctx;
    ptls_on_client_hello_t on_ch;
    ptls_encrypt_ticket_t encrypt_ticket;
    mbed_ptls_signer signer;
    mbedtls_x509_crt crt;
    mbedtls_pk_context pk;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    pthread_mutex_t mu;
    ptls_iovec_t certs[16];
    size_t ncerts;
    uint8_t ticket_key[32];
    int cc_algo;
};

static int mbed_ptls_encrypt_ticket(ptls_encrypt_ticket_t *self, ptls_t *tls, int is_encrypt,
                                    ptls_buffer_t *dst, ptls_iovec_t src)
{
    nk_srv_hy2_ctx *ctx =
        (nk_srv_hy2_ctx *)((char *)self - offsetof(nk_srv_hy2_ctx, encrypt_ticket));
    ngtcp2_crypto_conn_ref *ref = (ngtcp2_crypto_conn_ref *)*ptls_get_data_ptr(tls);
    ngtcp2_conn *conn = ref ? ref->get_conn(ref) : NULL;
    if (!conn)
        return -1;

    if (is_encrypt) {
        size_t need = 12 + src.len + 4 + 16;
        if (ptls_buffer_reserve(dst, need) != 0)
            return -1;
        size_t outlen = 0;
        if (nk_srv_quic_ticket_seal(ctx->ticket_key, ngtcp2_conn_get_negotiated_version2(conn),
                                    src.base, src.len, dst->base + dst->off, need, &outlen) != 0)
            return -1;
        dst->off += outlen;
        return 0;
    }

    if (src.len < 12 + 4 + 16)
        return -1;
    size_t max_out = src.len - 12 - 4 - 16;
    if (max_out > 0 && ptls_buffer_reserve(dst, max_out) != 0)
        return -1;
    size_t outlen = 0;
    uint8_t dummy = 0;
    if (nk_srv_quic_ticket_open(ctx->ticket_key, ngtcp2_conn_get_client_chosen_version2(conn),
                                src.base, src.len, max_out > 0 ? dst->base + dst->off : &dummy,
                                max_out, &outlen) != 0)
        return -1;
    dst->off += outlen;
    return 0;
}

static pthread_once_t g_psa_once = PTHREAD_ONCE_INIT;
static void init_psa_once(void)
{
    (void)psa_crypto_init();
}

nk_srv_hy2_ctx *nk_srv_hy2_ctx_new(const nk_srv_inbound *inb, char *err, size_t errlen)
{
    pthread_once(&g_psa_once, init_psa_once);
    nk_srv_hy2_ctx *ctx = (nk_srv_hy2_ctx *)calloc(1, sizeof(*ctx));
    if (!ctx) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    ctx->cc_algo = NGTCP2_CC_ALGO_BBR;
    if (inb->hy2_congestion) {
        if (!strcasecmp(inb->hy2_congestion, "cubic"))
            ctx->cc_algo = NGTCP2_CC_ALGO_CUBIC;
        else if (!strcasecmp(inb->hy2_congestion, "reno"))
            ctx->cc_algo = NGTCP2_CC_ALGO_RENO;
    }
    pthread_mutex_init(&ctx->mu, NULL);
    mbedtls_x509_crt_init(&ctx->crt);
    mbedtls_pk_init(&ctx->pk);
    mbedtls_entropy_init(&ctx->entropy);
    mbedtls_ctr_drbg_init(&ctx->drbg);

    static const unsigned char pers[] = "nekoserver-hy2";
    if (mbedtls_ctr_drbg_seed(&ctx->drbg, mbedtls_entropy_func, &ctx->entropy,
                              pers, sizeof(pers) - 1) != 0) {
        snprintf(err, errlen, "hy2: drbg seed failed");
        nk_srv_hy2_ctx_free(ctx);
        return NULL;
    }
    if (mbedtls_x509_crt_parse_file(&ctx->crt, inb->cert_file) != 0 || !ctx->crt.raw.p) {
        snprintf(err, errlen, "hy2: failed to load cert '%s'", inb->cert_file);
        nk_srv_hy2_ctx_free(ctx);
        return NULL;
    }
    if (mbedtls_pk_parse_keyfile(&ctx->pk, inb->key_file, NULL,
                                 mbedtls_ctr_drbg_random, &ctx->drbg) != 0) {
        snprintf(err, errlen, "hy2: failed to load key '%s'", inb->key_file);
        nk_srv_hy2_ctx_free(ctx);
        return NULL;
    }
    for (mbedtls_x509_crt *c = &ctx->crt; c && c->raw.p && ctx->ncerts < 16; c = c->next) {
        ctx->certs[ctx->ncerts].base = c->raw.p;
        ctx->certs[ctx->ncerts].len = c->raw.len;
        ctx->ncerts++;
    }

    static ptls_key_exchange_algorithm_t *groups[] = {
        &ptls_mbedtls_x25519, &ptls_mbedtls_secp256r1, NULL
    };
    static ptls_cipher_suite_t *suites_chacha[] = {
        &ptls_mbedtls_chacha20poly1305sha256, &ptls_mbedtls_aes128gcmsha256,
        &ptls_mbedtls_aes256gcmsha384, NULL
    };
    static ptls_cipher_suite_t *suites_aes[] = {
        &ptls_mbedtls_aes128gcmsha256, &ptls_mbedtls_chacha20poly1305sha256,
        &ptls_mbedtls_aes256gcmsha384, NULL
    };

    ctx->signer.super.cb = mbed_ptls_sign;
    ctx->signer.pk = &ctx->pk;
    ctx->signer.drbg = &ctx->drbg;
    ctx->signer.mu = &ctx->mu;
    ctx->on_ch.cb = ptls_on_ch;
    ctx->encrypt_ticket.cb = mbed_ptls_encrypt_ticket;
    if (nk_rand_bytes(ctx->ticket_key, sizeof(ctx->ticket_key)) != 0) {
        snprintf(err, errlen, "hy2: ticket key RNG failed");
        nk_srv_hy2_ctx_free(ctx);
        return NULL;
    }

    ctx->ptls_ctx.random_bytes = ptls_mbedtls_random_bytes;
    ctx->ptls_ctx.get_time = &ptls_get_time;
    ctx->ptls_ctx.key_exchanges = groups;
    ctx->ptls_ctx.cipher_suites = nk_prefer_aes() ? suites_aes : suites_chacha;
    ctx->ptls_ctx.certificates.list = ctx->certs;
    ctx->ptls_ctx.certificates.count = ctx->ncerts;
    ctx->ptls_ctx.sign_certificate = &ctx->signer.super;
    ctx->ptls_ctx.on_client_hello = &ctx->on_ch;
    ctx->ptls_ctx.ticket_lifetime = 86400;
    ctx->ptls_ctx.require_dhe_on_psk = 1;
    ctx->ptls_ctx.encrypt_ticket = &ctx->encrypt_ticket;

    if (ngtcp2_crypto_picotls_configure_server_context(&ctx->ptls_ctx) != 0) {
        snprintf(err, errlen, "hy2: picotls server context config failed");
        nk_srv_hy2_ctx_free(ctx);
        return NULL;
    }
    return ctx;
}

void nk_srv_hy2_ctx_free(nk_srv_hy2_ctx *ctx)
{
    if (!ctx)
        return;
    nk_memzero(ctx->ticket_key, sizeof(ctx->ticket_key));
    mbedtls_x509_crt_free(&ctx->crt);
    mbedtls_pk_free(&ctx->pk);
    mbedtls_ctr_drbg_free(&ctx->drbg);
    mbedtls_entropy_free(&ctx->entropy);
    pthread_mutex_destroy(&ctx->mu);
    free(ctx);
}

#endif /* NK_TLS_OPENSSL */

/* ------------------------------------------------------------------ */
/* Per-inbound server state, connections, TCP streams, UDP sessions    */
/* ------------------------------------------------------------------ */

typedef struct hy2_server hy2_server;
typedef struct hy2_conn hy2_conn;
typedef struct hy2_stream hy2_stream;
typedef struct hy2_udp_sess hy2_udp_sess;

enum {
    HY2_ST_AUTH = 0,
    HY2_ST_AUTH_REPLY,
    HY2_ST_TCP_HDR,
    HY2_ST_DIALING,
    HY2_ST_RELAY,
    HY2_ST_CLOSING
};

struct hy2_stream {
    int64_t id;
    int state;
    hy2_conn *conn;
    hy2_stream *next;

    /* Auth or TCP request header accumulation */
    uint8_t *hdr_buf;
    size_t hdr_len;
    size_t hdr_cap;

    /* Downstream TX ring (remote TCP -> QUIC stream), fixed address while unacked */
    uint8_t *tx;
    size_t tx_cap;
    uint64_t tx_ack;
    uint64_t tx_sent;
    uint64_t tx_end;
    int tx_fin;
    int tx_fin_sent;

    /* Upstream pending bytes (QUIC stream -> remote TCP) */
    uint8_t *up_buf;
    size_t up_off;
    size_t up_len;
    size_t up_cap;
    int rx_fin;

    int remote_fd;
    nk_srv_outbound *ob;
    int dead;
};

typedef struct {
    uint8_t data[HY2_MAX_DGRAM_FRAME];
    size_t len;
} hy2_dgram_item;

struct hy2_udp_sess {
    uint32_t sid; /* raw 4-byte wire session ID */
    int fd;
    int af;
    nk_srv_outbound *ob;
    uint64_t last_active_ns;
    uint16_t next_pkt_id;

    /* Fragment reassembly (at most one in-flight fragmented packet) */
    uint16_t asm_pkt;
    unsigned asm_total;
    unsigned asm_mask;
    size_t asm_size;
    size_t asm_off[HY2_UDP_MAX_FRAGS];
    size_t asm_len[HY2_UDP_MAX_FRAGS];
    uint8_t asm_buf[HY2_UDP_MAX_PAYLOAD];
    char asm_addr[272];

    /* Simple single-entry DNS cache per UDP session */
    char cache_host[256];
    int cache_port;
    struct sockaddr_storage cache_sa;
    socklen_t cache_salen;
    uint64_t cache_ts;

    hy2_udp_sess *next;
};

struct hy2_conn {
    uint64_t seq;
    hy2_server *srv;
    hy2_conn *next;

    ngtcp2_conn *conn;
    ngtcp2_crypto_conn_ref conn_ref;
#ifdef NK_TLS_OPENSSL
    SSL *ssl;
    ngtcp2_crypto_ossl_ctx *ossl_ctx;
#else
    ngtcp2_crypto_picotls_ctx cptls;
    ptls_raw_extension_t exts[2];
#endif

    ngtcp2_cid scids[HY2_MAX_SCIDS];
    size_t nscids;
    ngtcp2_cid orig_dcid;

    struct sockaddr_storage remote;
    socklen_t remote_len;
    char client_ip[48];

    int authed;
    int brutal_active;
    int early_data_rx;
    char email[128];
    int dropped;
    int registered;
    nk_srv_active_conn active_node;

    /* Server H3 control uni stream */
    int64_t ctrl_stream;
    uint8_t ctrl_buf[8];
    size_t ctrl_len;
    size_t ctrl_sent;

    hy2_stream *streams;
    hy2_udp_sess *udps;
    size_t nudps;

    /* Outbound QUIC DATAGRAM queue */
    hy2_dgram_item dgram_q[HY2_DGRAM_Q_CAP];
    unsigned dq_head;
    unsigned dq_count;

    int dead;
};

typedef struct {
    uint64_t conn_seq;
    int64_t stream_id;
    int fd;
    int ob_idx;
    int blocked;
    char err[128];
} hy2_dial_res;

typedef struct {
    hy2_server *srv;
    uint64_t conn_seq;
    int64_t stream_id;
    char host[256];
    int port;
} hy2_dial_job;

struct hy2_server {
    nk_srv_cfg *cfg;
    nk_srv_inbound *inb;
    nk_srv_hy2_ctx *ctx;
    int *active_conns;
    volatile int *stop;

    int udp_fd;
    struct sockaddr_storage local;
    socklen_t local_len;
    int wake_pipe[2];
    nk_udpmask *mask;
    int no_gso;
    int gro;

    uint64_t next_seq;
    hy2_conn *conns;
    size_t nconns;
};

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

static void sa_to_ip(const struct sockaddr_storage *ss, char out[48])
{
    out[0] = '\0';
    if (ss->ss_family == AF_INET) {
        inet_ntop(AF_INET, &((const struct sockaddr_in *)ss)->sin_addr, out, 48);
    } else if (ss->ss_family == AF_INET6) {
        const struct in6_addr *a6 = &((const struct sockaddr_in6 *)ss)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(a6)) {
            struct in_addr a4;
            memcpy(&a4, a6->s6_addr + 12, 4);
            inet_ntop(AF_INET, &a4, out, 48);
        } else {
            inet_ntop(AF_INET6, a6, out, 48);
        }
    }
}

static void sa_to_hostport(const struct sockaddr_storage *ss, char out[272])
{
    char ip[48] = { 0 };
    sa_to_ip(ss, ip);
    int port = 0;
    if (ss->ss_family == AF_INET) {
        port = ntohs(((const struct sockaddr_in *)ss)->sin_port);
        snprintf(out, 272, "%s:%d", ip, port);
    } else if (ss->ss_family == AF_INET6) {
        port = ntohs(((const struct sockaddr_in6 *)ss)->sin6_port);
        if (strchr(ip, ':'))
            snprintf(out, 272, "[%s]:%d", ip, port);
        else
            snprintf(out, 272, "%s:%d", ip, port);
    } else {
        out[0] = '\0';
    }
}

static int cid_eq(const ngtcp2_cid *a, const uint8_t *b, size_t blen)
{
    return a->datalen == blen && memcmp(a->data, b, blen) == 0;
}

static void conn_add_scid(hy2_conn *c, const ngtcp2_cid *cid)
{
    for (size_t i = 0; i < c->nscids; i++) {
        if (cid_eq(&c->scids[i], cid->data, cid->datalen))
            return;
    }
    if (c->nscids < HY2_MAX_SCIDS)
        c->scids[c->nscids++] = *cid;
}

static void conn_remove_scid(hy2_conn *c, const ngtcp2_cid *cid)
{
    for (size_t i = 0; i < c->nscids; i++) {
        if (cid_eq(&c->scids[i], cid->data, cid->datalen)) {
            c->scids[i] = c->scids[c->nscids - 1];
            c->nscids--;
            return;
        }
    }
}

static hy2_conn *find_conn_by_dcid(hy2_server *srv, const uint8_t *dcid, size_t len)
{
    for (hy2_conn *c = srv->conns; c; c = c->next) {
        for (size_t i = 0; i < c->nscids; i++) {
            if (cid_eq(&c->scids[i], dcid, len))
                return c;
        }
        if (cid_eq(&c->orig_dcid, dcid, len))
            return c;
    }
    return NULL;
}

static hy2_stream *find_stream(hy2_conn *c, int64_t id)
{
    for (hy2_stream *st = c->streams; st; st = st->next) {
        if (st->id == id)
            return st;
    }
    return NULL;
}

static void stream_free(hy2_stream *st)
{
    if (!st)
        return;
    if (st->remote_fd >= 0)
        close(st->remote_fd);
    free(st->hdr_buf);
    free(st->tx);
    free(st->up_buf);
    free(st);
}

static void conn_remove_stream(hy2_conn *c, hy2_stream *target)
{
    hy2_stream **pp = &c->streams;
    while (*pp) {
        if (*pp == target) {
            *pp = target->next;
            if (c->conn)
                ngtcp2_conn_set_stream_user_data(c->conn, target->id, NULL);
            stream_free(target);
            return;
        }
        pp = &(*pp)->next;
    }
}

static void udp_sess_free(hy2_udp_sess *us)
{
    if (!us)
        return;
    if (us->fd >= 0)
        close(us->fd);
    free(us);
}

static void conn_destroy(hy2_server *srv, hy2_conn *c)
{
    if (!c)
        return;
    if (c->registered) {
        nk_srv_conn_unregister(srv->cfg->stats, &c->active_node);
        c->registered = 0;
    }
    while (c->streams) {
        hy2_stream *st = c->streams;
        c->streams = st->next;
        stream_free(st);
    }
    while (c->udps) {
        hy2_udp_sess *us = c->udps;
        c->udps = us->next;
        udp_sess_free(us);
    }
    if (c->conn) {
        ngtcp2_conn_del(c->conn);
        c->conn = NULL;
    }
#ifdef NK_TLS_OPENSSL
    if (c->ssl) {
        SSL_set_app_data(c->ssl, NULL);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->ossl_ctx) {
        ngtcp2_crypto_ossl_ctx_del(c->ossl_ctx);
        c->ossl_ctx = NULL;
    }
#else
    ngtcp2_crypto_picotls_deconfigure_session(&c->cptls);
    if (c->cptls.ptls) {
        ptls_free(c->cptls.ptls);
        c->cptls.ptls = NULL;
    }
#endif
    if (srv->active_conns)
        __atomic_sub_fetch(srv->active_conns, 1, __ATOMIC_RELEASE);
    free(c);
}

static int tx_append(hy2_stream *st, const uint8_t *data, size_t len)
{
    if (len == 0)
        return 0;
    if (!st->tx || st->tx_cap == 0)
        return -1;
    uint64_t used = st->tx_end - st->tx_ack;
    if (used >= st->tx_cap || len > st->tx_cap - (size_t)used)
        return -1;
    size_t pos = (size_t)(st->tx_end % st->tx_cap);
    size_t first = st->tx_cap - pos;
    if (first > len)
        first = len;
    memcpy(st->tx + pos, data, first);
    if (len > first)
        memcpy(st->tx, data + first, len - first);
    st->tx_end += len;
    return 0;
}

static int up_append(hy2_stream *st, const uint8_t *data, size_t len)
{
    if (len == 0)
        return 0;
    if (!st->up_buf) {
        st->up_cap = HY2_STREAM_UP_CAP;
        st->up_buf = (uint8_t *)malloc(st->up_cap);
        if (!st->up_buf)
            return -1;
        st->up_off = st->up_len = 0;
    }
    if (st->up_off > 0 && st->up_off + st->up_len + len > st->up_cap) {
        memmove(st->up_buf, st->up_buf + st->up_off, st->up_len);
        st->up_off = 0;
    }
    if (st->up_off + st->up_len + len > st->up_cap)
        return -1;
    memcpy(st->up_buf + st->up_off + st->up_len, data, len);
    st->up_len += len;
    return 0;
}

static void stream_flush_up(hy2_conn *c, hy2_stream *st)
{
    if (st->remote_fd < 0 || st->state != HY2_ST_RELAY)
        return;
    size_t sent_total = 0;
    while (st->up_len > 0) {
        ssize_t n = send(st->remote_fd, st->up_buf + st->up_off, st->up_len,
                         NK_MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) {
            st->up_off += (size_t)n;
            st->up_len -= (size_t)n;
            sent_total += (size_t)n;
            if (st->up_len == 0)
                st->up_off = 0;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            st->dead = 1;
            break;
        }
    }
    if (sent_total > 0) {
        nk_srv_stats_add_traffic(c->srv->cfg->stats, c->srv->inb, st->ob, c->email,
                                 (uint64_t)sent_total, 0);
        if (c->conn) {
            ngtcp2_conn_extend_max_stream_offset(c->conn, st->id, sent_total);
            ngtcp2_conn_extend_max_offset(c->conn, sent_total);
        }
    }
    if (st->rx_fin && st->up_len == 0 && !st->dead)
        shutdown(st->remote_fd, SHUT_WR);
}

/* ------------------------------------------------------------------ */
/* Async TCP dial worker (keeps QUIC event loop non-blocking)          */
/* ------------------------------------------------------------------ */

static void *hy2_dial_worker(void *arg)
{
    hy2_dial_job *job = (hy2_dial_job *)arg;
    hy2_server *srv = job->srv;

    hy2_dial_res res;
    memset(&res, 0, sizeof(res));
    res.conn_seq = job->conn_seq;
    res.stream_id = job->stream_id;
    res.fd = -1;
    res.ob_idx = -1;

    int blocked = 0;
    nk_srv_outbound *ob = NULL;
    int fd = nk_srv_route_and_dial(srv->cfg, srv->inb, 0, job->host, job->port, 10000,
                                   &ob, &blocked, res.err, sizeof(res.err));
    if (blocked) {
        res.blocked = 1;
        snprintf(res.err, sizeof(res.err), "blocked");
    } else {
        if (ob)
            res.ob_idx = (int)(ob - srv->cfg->outbounds);
        if (fd >= 0 && nk_srv_check_resolved_block(srv->cfg, srv->inb, 0,
                                                   job->host, job->port, fd)) {
            close(fd);
            res.blocked = 1;
            snprintf(res.err, sizeof(res.err), "blocked");
        } else {
            res.fd = fd;
        }
    }

    if (write(srv->wake_pipe[1], &res, sizeof(res)) != (ssize_t)sizeof(res)) {
        if (res.fd >= 0)
            close(res.fd);
    }
    free(job);
    return NULL;
}

static void start_async_dial(hy2_conn *c, hy2_stream *st, const char *host, int port)
{
    hy2_dial_job *job = (hy2_dial_job *)calloc(1, sizeof(*job));
    if (!job) {
        st->dead = 1;
        return;
    }
    job->srv = c->srv;
    job->conn_seq = c->seq;
    job->stream_id = st->id;
    snprintf(job->host, sizeof(job->host), "%s", host);
    job->port = port;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    pthread_t tid;
    if (pthread_create(&tid, &attr, hy2_dial_worker, job) != 0) {
        free(job);
        st->dead = 1;
    }
    pthread_attr_destroy(&attr);
}

static void handle_dial_result(hy2_server *srv, const hy2_dial_res *res)
{
    hy2_conn *c = NULL;
    for (hy2_conn *it = srv->conns; it; it = it->next) {
        if (it->seq == res->conn_seq) {
            c = it;
            break;
        }
    }
    if (!c || c->dead) {
        if (res->fd >= 0)
            close(res->fd);
        return;
    }
    hy2_stream *st = find_stream(c, res->stream_id);
    if (!st || st->dead || st->state != HY2_ST_DIALING) {
        if (res->fd >= 0)
            close(res->fd);
        return;
    }

    if (res->fd < 0) {
        st->tx_cap = 512;
        st->tx = (uint8_t *)malloc(st->tx_cap);
        if (st->tx) {
            uint8_t reply[256];
            size_t rlen = build_tcp_reply(reply, sizeof(reply), 1,
                                          res->err[0] ? res->err : "dial failed");
            if (rlen > 0)
                tx_append(st, reply, rlen);
            st->tx_fin = 1;
            st->state = HY2_ST_CLOSING;
        } else {
            st->dead = 1;
        }
        return;
    }

    st->tx_cap = HY2_STREAM_TX_CAP;
    st->tx = (uint8_t *)malloc(st->tx_cap);
    if (!st->tx) {
        close(res->fd);
        st->dead = 1;
        return;
    }
    nk_set_nonblock(res->fd, 1);
    nk_set_nodelay(res->fd);
    st->remote_fd = res->fd;
    if (res->ob_idx >= 0 && (size_t)res->ob_idx < srv->cfg->noutbounds)
        st->ob = &srv->cfg->outbounds[res->ob_idx];
    st->state = HY2_ST_RELAY;

    uint8_t reply[128];
    size_t rlen = build_tcp_reply(reply, sizeof(reply), 0, NULL);
    if (rlen > 0)
        tx_append(st, reply, rlen);

    stream_flush_up(c, st);
}

/* ------------------------------------------------------------------ */
/* UDP session dispatch & outbound datagram queueing                   */
/* ------------------------------------------------------------------ */

static int open_udp_socket(const nk_srv_outbound *ob, int af)
{
    int fd = socket(af, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    nk_set_nonblock(fd, 1);
    if (ob) {
#ifdef SO_BINDTODEVICE
        if (ob->bind_iface[0]) {
            (void)setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ob->bind_iface,
                             (socklen_t)(strlen(ob->bind_iface) + 1));
        }
#endif
#ifdef SO_MARK
        if (ob->fwmark != 0) {
            uint32_t m = ob->fwmark;
            (void)setsockopt(fd, SOL_SOCKET, SO_MARK, &m, sizeof(m));
        }
#endif
        if (ob->send_through[0]) {
            if (af == AF_INET) {
                struct sockaddr_in b4;
                memset(&b4, 0, sizeof(b4));
                b4.sin_family = AF_INET;
                if (inet_pton(AF_INET, ob->send_through, &b4.sin_addr) == 1)
                    (void)bind(fd, (struct sockaddr *)&b4, sizeof(b4));
            } else if (af == AF_INET6) {
                struct sockaddr_in6 b6;
                memset(&b6, 0, sizeof(b6));
                b6.sin6_family = AF_INET6;
                if (inet_pton(AF_INET6, ob->send_through, &b6.sin6_addr) == 1)
                    (void)bind(fd, (struct sockaddr *)&b6, sizeof(b6));
            }
        }
    }
    return fd;
}

static int resolve_udp_target(hy2_udp_sess *us, const char *host, int port,
                              struct sockaddr_storage *out, socklen_t *outlen)
{
    uint64_t ts = now_ns();
    if (us->cache_salen > 0 && us->cache_port == port &&
        !strcmp(us->cache_host, host) && ts - us->cache_ts < 30ULL * NGTCP2_SECONDS) {
        *out = us->cache_sa;
        *outlen = us->cache_salen;
        return 0;
    }

    struct sockaddr_in s4;
    memset(&s4, 0, sizeof(s4));
    if (inet_pton(AF_INET, host, &s4.sin_addr) == 1) {
        s4.sin_family = AF_INET;
        s4.sin_port = htons((uint16_t)port);
        memcpy(out, &s4, sizeof(s4));
        *outlen = sizeof(s4);
    } else {
        struct sockaddr_in6 s6;
        memset(&s6, 0, sizeof(s6));
        if (inet_pton(AF_INET6, host, &s6.sin6_addr) == 1) {
            s6.sin6_family = AF_INET6;
            s6.sin6_port = htons((uint16_t)port);
            memcpy(out, &s6, sizeof(s6));
            *outlen = sizeof(s6);
        } else {
            char pstr[16];
            snprintf(pstr, sizeof(pstr), "%d", port);
            struct addrinfo hints, *res = NULL;
            memset(&hints, 0, sizeof(hints));
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_DGRAM;
            if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res)
                return -1;
            /* Prefer IPv4 if available to match IPv4-only VPS networks */
            struct addrinfo *pick = res;
            for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
                if (ai->ai_family == AF_INET) {
                    pick = ai;
                    break;
                }
            }
            memcpy(out, pick->ai_addr, pick->ai_addrlen);
            *outlen = (socklen_t)pick->ai_addrlen;
            freeaddrinfo(res);
        }
    }

    snprintf(us->cache_host, sizeof(us->cache_host), "%s", host);
    us->cache_port = port;
    us->cache_sa = *out;
    us->cache_salen = *outlen;
    us->cache_ts = ts;
    return 0;
}

static hy2_udp_sess *get_or_create_udp_sess(hy2_conn *c, uint32_t sid)
{
    for (hy2_udp_sess *us = c->udps; us; us = us->next) {
        if (us->sid == sid) {
            us->last_active_ns = now_ns();
            return us;
        }
    }
    if (c->nudps >= HY2_UDP_MAX_SESS) {
        /* Evict oldest UDP session */
        hy2_udp_sess **oldest = &c->udps;
        for (hy2_udp_sess **pp = &c->udps; *pp; pp = &(*pp)->next) {
            if ((*pp)->last_active_ns < (*oldest)->last_active_ns)
                oldest = pp;
        }
        if (*oldest) {
            hy2_udp_sess *ev = *oldest;
            *oldest = ev->next;
            udp_sess_free(ev);
            c->nudps--;
        }
    }
    hy2_udp_sess *us = (hy2_udp_sess *)calloc(1, sizeof(*us));
    if (!us)
        return NULL;
    us->sid = sid;
    us->fd = -1;
    us->last_active_ns = now_ns();
    us->next = c->udps;
    c->udps = us;
    c->nudps++;
    return us;
}

static void dispatch_udp_packet(hy2_conn *c, hy2_udp_sess *us, const char *addr,
                                const uint8_t *payload, size_t plen)
{
    char host[256];
    int port = 0;
    if (nk_parse_hostport(addr, host, &port, 0) != 0 || port <= 0 || port > 65535)
        return;

    int blocked = 0;
    nk_srv_outbound *ob = nk_srv_route_outbound(c->srv->cfg, c->srv->inb, 1, host, port, &blocked);
    if (blocked)
        return;

    struct sockaddr_storage dst;
    socklen_t dstlen = 0;
    if (resolve_udp_target(us, host, port, &dst, &dstlen) != 0)
        return;

    /* Check resolved IP against block rules */
    if (!nk_ip_is_literal(host) && c->srv->cfg->router && nk_router_has_rules(c->srv->cfg->router)) {
        char rip[48];
        sa_to_ip(&dst, rip);
        if (rip[0] && nk_router_match(c->srv->cfg->router, c->srv->inb->tag, 1,
                                      host, rip, port) == NK_ROUTE_BLOCK)
            return;
    }

    if (us->fd < 0 || us->af != dst.ss_family || us->ob != ob) {
        if (us->fd >= 0)
            close(us->fd);
        us->fd = open_udp_socket(ob, dst.ss_family);
        us->af = dst.ss_family;
        us->ob = ob;
        if (us->fd < 0)
            return;
    }

    ssize_t n = sendto(us->fd, payload, plen, NK_MSG_NOSIGNAL | MSG_DONTWAIT,
                       (struct sockaddr *)&dst, dstlen);
    if (n > 0)
        nk_srv_stats_add_traffic(c->srv->cfg->stats, c->srv->inb, ob, c->email, (uint64_t)n, 0);
}

static void queue_udp_reply(hy2_conn *c, hy2_udp_sess *us, const char *addr,
                            const uint8_t *payload, size_t plen)
{
    if (!c->conn || plen == 0)
        return;
    const ngtcp2_transport_params *rp = ngtcp2_conn_get_remote_transport_params2(c->conn);
    size_t max_dg = rp && rp->max_datagram_frame_size > 0
                        ? (size_t)rp->max_datagram_frame_size
                        : 1200;
    if (max_dg > HY2_MAX_DGRAM_FRAME)
        max_dg = HY2_MAX_DGRAM_FRAME;

    uint8_t ahdr[300];
    size_t alen = strlen(addr);
    if (alen == 0 || alen > 272)
        return;
    size_t ah_len = put_varint(ahdr, alen);
    memcpy(ahdr + ah_len, addr, alen);
    ah_len += alen;

    size_t overhead = 8 + ah_len;
    if (max_dg <= overhead + 16)
        return;
    size_t max_chunk = max_dg - overhead;
    unsigned count = (unsigned)((plen + max_chunk - 1) / max_chunk);
    if (count > HY2_UDP_MAX_FRAGS)
        return;
    if (c->dq_count + count > HY2_DGRAM_Q_CAP)
        return;

    uint16_t pid = ++us->next_pkt_id;
    size_t off = 0;
    for (unsigned idx = 0; idx < count; idx++) {
        size_t chunk = plen - off > max_chunk ? max_chunk : plen - off;
        hy2_dgram_item *it = &c->dgram_q[(c->dq_head + c->dq_count) % HY2_DGRAM_Q_CAP];
        memcpy(it->data, &us->sid, 4);
        it->data[4] = (uint8_t)(pid >> 8);
        it->data[5] = (uint8_t)pid;
        it->data[6] = (uint8_t)idx;
        it->data[7] = (uint8_t)count;
        memcpy(it->data + 8, ahdr, ah_len);
        memcpy(it->data + 8 + ah_len, payload + off, chunk);
        it->len = 8 + ah_len + chunk;
        c->dq_count++;
        off += chunk;
    }
    nk_srv_stats_add_traffic(c->srv->cfg->stats, c->srv->inb, us->ob, c->email, 0, (uint64_t)plen);
}

/* ------------------------------------------------------------------ */
/* ngtcp2 callbacks                                                    */
/* ------------------------------------------------------------------ */

static ngtcp2_conn *cb_get_conn(ngtcp2_crypto_conn_ref *ref)
{
    return (ngtcp2_conn *)ref->user_data;
}

static void cb_rand(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx)
{
    (void)rand_ctx;
    (void)nk_rand_bytes(dest, destlen);
}

static int cb_get_new_cid(ngtcp2_conn *conn, ngtcp2_cid *cid,
                          ngtcp2_stateless_reset_token *token, size_t cidlen, void *user_data)
{
    (void)conn;
    hy2_conn *c = (hy2_conn *)user_data;
    cid->datalen = cidlen;
    if (nk_rand_bytes(cid->data, cidlen) != 0 ||
        nk_rand_bytes(token->data, sizeof(token->data)) != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    conn_add_scid(c, cid);
    return 0;
}

static int cb_remove_cid(ngtcp2_conn *conn, const ngtcp2_cid *cid, void *user_data)
{
    (void)conn;
    hy2_conn *c = (hy2_conn *)user_data;
    conn_remove_scid(c, cid);
    return 0;
}

static int cb_handshake_completed(ngtcp2_conn *conn, void *user_data)
{
    hy2_conn *c = (hy2_conn *)user_data;
    if (c->early_data_rx) {
        NK_LOGD("[%s] hy2 0-RTT accepted ip=%s", c->srv->inb->tag, c->client_ip);
    }
    /* Open HTTP/3 server control unidirectional stream + SETTINGS (H3_DATAGRAM=1) */
    int64_t sid = -1;
    if (ngtcp2_conn_open_uni_stream(conn, &sid, NULL) == 0 && sid >= 0) {
        static const uint8_t h3_ctrl[5] = { 0x00, 0x04, 0x02, 0x33, 0x01 };
        c->ctrl_stream = sid;
        memcpy(c->ctrl_buf, h3_ctrl, sizeof(h3_ctrl));
        c->ctrl_len = sizeof(h3_ctrl);
        c->ctrl_sent = 0;
    }
    return 0;
}

static int cb_stream_open(ngtcp2_conn *conn, int64_t stream_id, void *user_data)
{
    hy2_conn *c = (hy2_conn *)user_data;
    /* Only track client-initiated bidirectional streams: (id & 3) == 0 */
    if ((stream_id & 3) != 0)
        return 0;

    hy2_stream *st = (hy2_stream *)calloc(1, sizeof(*st));
    if (!st)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    st->id = stream_id;
    st->conn = c;
    st->remote_fd = -1;
    st->state = c->authed ? HY2_ST_TCP_HDR : HY2_ST_AUTH;
    st->next = c->streams;
    c->streams = st;
    ngtcp2_conn_set_stream_user_data(conn, stream_id, st);
    return 0;
}

static int cb_recv_stream_data(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                               uint64_t offset, const uint8_t *data, size_t datalen,
                               void *user_data, void *stream_user_data)
{
    (void)offset;
    hy2_conn *c = (hy2_conn *)user_data;
    if (flags & NGTCP2_STREAM_DATA_FLAG_0RTT)
        c->early_data_rx = 1;
    int fin = (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0;
    hy2_stream *st = (hy2_stream *)stream_user_data;
    if (!st) {
        /* Unidirectional H3 control / QPACK streams: simply grant flow control */
        if (datalen > 0) {
            ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
            ngtcp2_conn_extend_max_offset(conn, datalen);
        }
        return 0;
    }
    if (st->dead) {
        if (datalen > 0) {
            ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
            ngtcp2_conn_extend_max_offset(conn, datalen);
        }
        return 0;
    }

    if (st->state == HY2_ST_AUTH) {
        if (datalen > 0) {
            if (st->hdr_len + datalen > 16384) {
                st->dead = 1;
                return 0;
            }
            if (st->hdr_len + datalen > st->hdr_cap) {
                size_t ncap = st->hdr_cap ? st->hdr_cap * 2 : 1024;
                while (ncap < st->hdr_len + datalen)
                    ncap *= 2;
                uint8_t *nb = (uint8_t *)realloc(st->hdr_buf, ncap);
                if (!nb) {
                    st->dead = 1;
                    return 0;
                }
                st->hdr_buf = nb;
                st->hdr_cap = ncap;
            }
            memcpy(st->hdr_buf + st->hdr_len, data, datalen);
            st->hdr_len += datalen;
            ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
            ngtcp2_conn_extend_max_offset(conn, datalen);
        }

        char auth_val[1024];
        uint64_t remote_rx = 0;
        int rc = parse_h3_auth_req(st->hdr_buf, st->hdr_len, auth_val, sizeof(auth_val), &remote_rx);
        if (rc == 0 && !fin)
            return 0;

        st->tx_cap = HY2_AUTH_TX_CAP;
        st->tx = (uint8_t *)malloc(st->tx_cap);
        if (!st->tx) {
            st->dead = 1;
            return 0;
        }
        uint8_t resp[HY2_AUTH_TX_CAP];
        size_t rlen = 0;
        if (rc == 1 && nk_srv_hy2_auth(c->srv->inb, auth_val, c->email)) {
            c->authed = 1;
            if (!c->registered) {
                nk_srv_conn_register(c->srv->cfg->stats, &c->active_node, c->email,
                                     c->client_ip, -1, -1);
                c->active_node.drop_flag = &c->dropped;
                c->registered = 1;
            }
            uint64_t brutal_tx = nk_hy2_negotiate_brutal_tx(
                c->srv->inb->hy2_congestion, c->srv->inb->hy2_up_bps,
                remote_rx, 0, 1, c->srv->inb->hy2_ignore_client_bw);
            if (brutal_tx > 0 &&
                nk_hy2_brutal_attach(conn, brutal_tx, c->srv->inb->hy2_brutal_no_loss_comp) == 0) {
                c->brutal_active = 1;
                NK_LOGD("[%s] hy2 brutal CC active tx=%llu B/s (client_rx=%llu B/s%s) user=%s",
                        c->srv->inb->tag, (unsigned long long)brutal_tx,
                        (unsigned long long)remote_rx,
                        c->srv->inb->hy2_brutal_no_loss_comp ? ", no-loss-comp" : "",
                        c->email[0] ? c->email : "-");
            }
            rlen = build_h3_auth_ok(resp, sizeof(resp), c->srv->inb->hy2_down_bps,
                                    c->srv->inb->hy2_ignore_client_bw);
            NK_LOGD("[%s] hy2 authed user=%s ip=%s", c->srv->inb->tag,
                    c->email[0] ? c->email : "-", c->client_ip);
        } else {
            rlen = build_h3_404(resp, sizeof(resp));
            NK_LOGD("[%s] hy2 auth rejected ip=%s (404 masquerade)", c->srv->inb->tag,
                    c->client_ip);
        }
        if (rlen > 0)
            tx_append(st, resp, rlen);
        st->tx_fin = 1;
        st->state = HY2_ST_AUTH_REPLY;
        free(st->hdr_buf);
        st->hdr_buf = NULL;
        st->hdr_len = st->hdr_cap = 0;
        return 0;
    }

    if (st->state == HY2_ST_TCP_HDR) {
        if (datalen > 0) {
            if (st->hdr_len + datalen > 8192) {
                st->dead = 1;
                return 0;
            }
            if (st->hdr_len + datalen > st->hdr_cap) {
                size_t ncap = st->hdr_cap ? st->hdr_cap * 2 : 512;
                while (ncap < st->hdr_len + datalen)
                    ncap *= 2;
                uint8_t *nb = (uint8_t *)realloc(st->hdr_buf, ncap);
                if (!nb) {
                    st->dead = 1;
                    return 0;
                }
                st->hdr_buf = nb;
                st->hdr_cap = ncap;
            }
            memcpy(st->hdr_buf + st->hdr_len, data, datalen);
            st->hdr_len += datalen;
        }
        if (fin)
            st->rx_fin = 1;

        size_t off = 0;
        uint64_t rtype = 0, alen = 0, plen = 0;
        if (!get_varint(st->hdr_buf, st->hdr_len, &off, &rtype)) {
            if (fin)
                st->dead = 1;
            return 0;
        }
        if (rtype != 0x401) {
            st->dead = 1;
            return 0;
        }
        if (!get_varint(st->hdr_buf, st->hdr_len, &off, &alen)) {
            if (fin)
                st->dead = 1;
            return 0;
        }
        if (alen == 0 || alen > 512) {
            st->dead = 1;
            return 0;
        }
        if (st->hdr_len - off < alen) {
            if (fin)
                st->dead = 1;
            return 0;
        }
        char addr[513];
        memcpy(addr, st->hdr_buf + off, (size_t)alen);
        addr[alen] = '\0';
        off += (size_t)alen;

        if (!get_varint(st->hdr_buf, st->hdr_len, &off, &plen)) {
            if (fin)
                st->dead = 1;
            return 0;
        }
        if (plen > 4096) {
            st->dead = 1;
            return 0;
        }
        if (st->hdr_len - off < plen) {
            if (fin)
                st->dead = 1;
            return 0;
        }
        off += (size_t)plen;

        /* Header complete! Grant flow control for header bytes. */
        ngtcp2_conn_extend_max_stream_offset(conn, stream_id, off);
        ngtcp2_conn_extend_max_offset(conn, off);

        char host[256];
        int port = 0;
        if (nk_parse_hostport(addr, host, &port, 0) != 0 || port <= 0 || port > 65535) {
            st->dead = 1;
            return 0;
        }

        size_t extra = st->hdr_len - off;
        if (extra > 0 && up_append(st, st->hdr_buf + off, extra) != 0) {
            st->dead = 1;
            return 0;
        }
        free(st->hdr_buf);
        st->hdr_buf = NULL;
        st->hdr_len = st->hdr_cap = 0;

        st->state = HY2_ST_DIALING;
        start_async_dial(c, st, host, port);
        return 0;
    }

    if (st->state == HY2_ST_DIALING) {
        if (datalen > 0 && up_append(st, data, datalen) != 0)
            st->dead = 1;
        if (fin)
            st->rx_fin = 1;
        return 0;
    }

    if (st->state == HY2_ST_RELAY) {
        if (datalen > 0) {
            if (st->up_len == 0 && st->remote_fd >= 0) {
                ssize_t n = send(st->remote_fd, data, datalen, NK_MSG_NOSIGNAL | MSG_DONTWAIT);
                if (n > 0) {
                    nk_srv_stats_add_traffic(c->srv->cfg->stats, c->srv->inb, st->ob, c->email,
                                             (uint64_t)n, 0);
                    ngtcp2_conn_extend_max_stream_offset(conn, stream_id, (size_t)n);
                    ngtcp2_conn_extend_max_offset(conn, (size_t)n);
                    if ((size_t)n < datalen && up_append(st, data + n, datalen - (size_t)n) != 0)
                        st->dead = 1;
                } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    if (up_append(st, data, datalen) != 0)
                        st->dead = 1;
                } else {
                    st->dead = 1;
                }
            } else {
                if (up_append(st, data, datalen) != 0)
                    st->dead = 1;
            }
        }
        if (fin) {
            st->rx_fin = 1;
            if (st->up_len == 0 && st->remote_fd >= 0 && !st->dead)
                shutdown(st->remote_fd, SHUT_WR);
        }
        return 0;
    }

    /* AUTH_REPLY or CLOSING: just drain */
    if (datalen > 0) {
        ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
        ngtcp2_conn_extend_max_offset(conn, datalen);
    }
    return 0;
}

static int cb_acked_stream_data(ngtcp2_conn *conn, int64_t stream_id, uint64_t offset,
                                uint64_t datalen, void *user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    (void)user_data;
    hy2_stream *st = (hy2_stream *)stream_user_data;
    if (st && offset + datalen > st->tx_ack)
        st->tx_ack = offset + datalen;
    return 0;
}

static int cb_stream_close(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                           uint64_t app_error_code, void *user_data, void *stream_user_data)
{
    (void)conn;
    (void)flags;
    (void)stream_id;
    (void)app_error_code;
    (void)user_data;
    hy2_stream *st = (hy2_stream *)stream_user_data;
    if (st)
        st->dead = 1;
    return 0;
}

static int cb_recv_datagram(ngtcp2_conn *conn, uint32_t flags, const uint8_t *data,
                            size_t datalen, void *user_data)
{
    (void)conn;
    (void)flags;
    hy2_conn *c = (hy2_conn *)user_data;
    if (!c->authed || datalen < 10)
        return 0;

    uint32_t sid;
    memcpy(&sid, data, 4);
    uint16_t pkt_id = (uint16_t)(((uint16_t)data[4] << 8) | data[5]);
    unsigned frag_id = data[6];
    unsigned frag_cnt = data[7];
    if (frag_cnt == 0 || frag_cnt > HY2_UDP_MAX_FRAGS || frag_id >= frag_cnt)
        return 0;

    size_t off = 8;
    uint64_t alen = 0;
    if (!get_varint(data, datalen, &off, &alen) || alen == 0 || alen > 271 ||
        datalen - off < alen)
        return 0;
    char addr[272];
    memcpy(addr, data + off, (size_t)alen);
    addr[alen] = '\0';
    off += (size_t)alen;

    const uint8_t *payload = data + off;
    size_t plen = datalen - off;
    if (plen == 0 || plen > HY2_UDP_MAX_PAYLOAD)
        return 0;

    hy2_udp_sess *us = get_or_create_udp_sess(c, sid);
    if (!us)
        return 0;

    if (frag_cnt == 1) {
        dispatch_udp_packet(c, us, addr, payload, plen);
        return 0;
    }

    if (pkt_id != us->asm_pkt || us->asm_total != frag_cnt) {
        us->asm_pkt = pkt_id;
        us->asm_total = frag_cnt;
        us->asm_mask = 0;
        us->asm_size = 0;
        snprintf(us->asm_addr, sizeof(us->asm_addr), "%s", addr);
    }
    if ((us->asm_mask & (1u << frag_id)) || plen > HY2_UDP_MAX_PAYLOAD - us->asm_size)
        return 0;
    memcpy(us->asm_buf + us->asm_size, payload, plen);
    us->asm_off[frag_id] = us->asm_size;
    us->asm_len[frag_id] = plen;
    us->asm_size += plen;
    us->asm_mask |= (1u << frag_id);

    if (us->asm_mask == ((1u << frag_cnt) - 1u)) {
        uint8_t full[HY2_UDP_MAX_PAYLOAD];
        size_t pos = 0;
        for (unsigned i = 0; i < frag_cnt; i++) {
            memcpy(full + pos, us->asm_buf + us->asm_off[i], us->asm_len[i]);
            pos += us->asm_len[i];
        }
        us->asm_total = 0;
        dispatch_udp_packet(c, us, us->asm_addr, full, pos);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Accept new QUIC connection on Initial packet                        */
/* ------------------------------------------------------------------ */

static hy2_conn *accept_quic_conn(hy2_server *srv, const ngtcp2_version_cid *vc,
                                  const struct sockaddr_storage *remote, socklen_t remote_len,
                                  uint64_t ts)
{
    if (srv->active_conns) {
        int cur = __atomic_add_fetch(srv->active_conns, 1, __ATOMIC_ACQ_REL);
        if (cur > srv->cfg->max_conns) {
            __atomic_sub_fetch(srv->active_conns, 1, __ATOMIC_RELEASE);
            return NULL;
        }
    }

    hy2_conn *c = (hy2_conn *)calloc(1, sizeof(*c));
    if (!c) {
        if (srv->active_conns)
            __atomic_sub_fetch(srv->active_conns, 1, __ATOMIC_RELEASE);
        return NULL;
    }
    c->seq = ++srv->next_seq;
    c->srv = srv;
    c->remote = *remote;
    c->remote_len = remote_len;
    c->ctrl_stream = -1;
    sa_to_ip(remote, c->client_ip);

    ngtcp2_cid scid;
    scid.datalen = HY2_SCID_LEN;
    if (nk_rand_bytes(scid.data, scid.datalen) != 0) {
        conn_destroy(srv, c);
        return NULL;
    }
    ngtcp2_cid dcid;
    ngtcp2_cid_init(&dcid, vc->scid, vc->scidlen);
    ngtcp2_cid_init(&c->orig_dcid, vc->dcid, vc->dcidlen);
    conn_add_scid(c, &scid);

    ngtcp2_path path = {
        .local = { .addr = (struct sockaddr *)&srv->local, .addrlen = srv->local_len },
        .remote = { .addr = (struct sockaddr *)&c->remote, .addrlen = c->remote_len },
    };

    ngtcp2_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    cbs.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    cbs.encrypt = ngtcp2_crypto_encrypt_cb;
    cbs.decrypt = ngtcp2_crypto_decrypt_cb;
    cbs.hp_mask = ngtcp2_crypto_hp_mask_cb;
    cbs.rand = cb_rand;
    cbs.get_new_connection_id2 = cb_get_new_cid;
    cbs.remove_connection_id = cb_remove_cid;
    cbs.update_key = ngtcp2_crypto_update_key_cb;
    cbs.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cbs.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cbs.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    cbs.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    cbs.handshake_completed = cb_handshake_completed;
    cbs.stream_open = cb_stream_open;
    cbs.recv_stream_data = cb_recv_stream_data;
    cbs.acked_stream_data_offset = cb_acked_stream_data;
    cbs.stream_close = cb_stream_close;
    cbs.recv_datagram = cb_recv_datagram;

    size_t mask_oh = nk_udpmask_overhead(srv->mask);
    size_t tx_mtu = HY2_QUIC_TX_MTU > mask_oh + 1200 ? HY2_QUIC_TX_MTU - mask_oh : 1200;
    size_t rx_mtu = HY2_QUIC_MAX_PKT > mask_oh + 1200 ? HY2_QUIC_MAX_PKT - mask_oh : 1200;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = ts;
    settings.handshake_timeout = 10 * NGTCP2_SECONDS;
    settings.cc_algo = (ngtcp2_cc_algo)srv->ctx->cc_algo;
    settings.max_tx_udp_payload_size = tx_mtu;

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_data = 4 * 1024 * 1024;
    params.initial_max_stream_data_bidi_local = 1024 * 1024;
    params.initial_max_stream_data_bidi_remote = 1024 * 1024;
    params.initial_max_stream_data_uni = 65536;
    params.initial_max_streams_bidi = 128;
    params.initial_max_streams_uni = 8;
    params.max_idle_timeout = 60 * NGTCP2_SECONDS;
    params.max_udp_payload_size = rx_mtu;
    params.max_datagram_frame_size = HY2_MAX_DGRAM_FRAME;
    params.original_dcid = c->orig_dcid;
    params.original_dcid_present = 1;
    params.stateless_reset_token_present = 1;
    (void)nk_rand_bytes(params.stateless_reset_token, sizeof(params.stateless_reset_token));

    if (ngtcp2_conn_server_new(&c->conn, &dcid, &scid, &path, vc->version,
                               &cbs, &settings, &params, NULL, c) != 0) {
        conn_destroy(srv, c);
        return NULL;
    }

    c->conn_ref.get_conn = cb_get_conn;
    c->conn_ref.user_data = c->conn;

#ifdef NK_TLS_OPENSSL
    c->ssl = SSL_new(srv->ctx->ssl_ctx);
    if (!c->ssl) {
        conn_destroy(srv, c);
        return NULL;
    }
    SSL_set_accept_state(c->ssl);
    SSL_set_app_data(c->ssl, &c->conn_ref);
    if (ngtcp2_crypto_ossl_configure_server_session(c->ssl) != 0 ||
        ngtcp2_crypto_ossl_ctx_new(&c->ossl_ctx, c->ssl) != 0) {
        conn_destroy(srv, c);
        return NULL;
    }
    SSL_set_quic_tls_early_data_enabled(c->ssl, 1);
    ngtcp2_conn_set_tls_native_handle(c->conn, c->ossl_ctx);
#else
    ngtcp2_crypto_picotls_ctx_init(&c->cptls);
    c->cptls.ptls = ptls_server_new(&srv->ctx->ptls_ctx);
    if (!c->cptls.ptls) {
        conn_destroy(srv, c);
        return NULL;
    }
    *ptls_get_data_ptr(c->cptls.ptls) = &c->conn_ref;
    c->exts[0].type = UINT16_MAX;
    c->exts[1].type = UINT16_MAX;
    c->cptls.handshake_properties.additional_extensions = c->exts;
    if (ngtcp2_crypto_picotls_configure_server_session(&c->cptls) != 0) {
        conn_destroy(srv, c);
        return NULL;
    }
    ngtcp2_conn_set_tls_native_handle(c->conn, &c->cptls);
#endif

    c->next = srv->conns;
    srv->conns = c;
    srv->nconns++;
    return c;
}

/* ------------------------------------------------------------------ */
/* Flush QUIC TX packets for a single connection                       */
/* ------------------------------------------------------------------ */

#ifdef HY2_HAS_MMSG
static int sockaddr_same(const struct sockaddr_storage *a, socklen_t alen,
                         const struct sockaddr_storage *b, socklen_t blen)
{
    return alen == blen && memcmp(a, b, alen) == 0;
}

static void hy2_flush_tx_batch(hy2_server *srv, struct iovec *iov,
                               struct sockaddr_storage *dst, struct mmsghdr *msgs,
                               unsigned count)
{
    for (unsigned i = 0; i < count;) {
        if (!srv->no_gso && i + 1 < count && iov[i].iov_len > 0 && iov[i].iov_len <= 65535 &&
            sockaddr_same(&dst[i], msgs[i].msg_hdr.msg_namelen,
                          &dst[i + 1], msgs[i + 1].msg_hdr.msg_namelen)) {
            size_t seg = iov[i].iov_len;
            unsigned end = i + 1;
            while (end < count &&
                   sockaddr_same(&dst[i], msgs[i].msg_hdr.msg_namelen,
                                 &dst[end], msgs[end].msg_hdr.msg_namelen) &&
                   iov[end].iov_len == seg) {
                end++;
            }
            if (end < count &&
                sockaddr_same(&dst[i], msgs[i].msg_hdr.msg_namelen,
                              &dst[end], msgs[end].msg_hdr.msg_namelen) &&
                iov[end].iov_len > 0 && iov[end].iov_len < seg) {
                end++;
            }
            if (end - i >= 2) {
                uint16_t gso = (uint16_t)seg;
                union {
                    struct cmsghdr align;
                    uint8_t bytes[CMSG_SPACE(sizeof(gso))];
                } ctrl;
                memset(&ctrl, 0, sizeof(ctrl));
                struct msghdr m;
                memset(&m, 0, sizeof(m));
                m.msg_name = &dst[i];
                m.msg_namelen = msgs[i].msg_hdr.msg_namelen;
                m.msg_iov = &iov[i];
                m.msg_iovlen = end - i;
                m.msg_control = ctrl.bytes;
                m.msg_controllen = sizeof(ctrl.bytes);
                struct cmsghdr *h = CMSG_FIRSTHDR(&m);
                h->cmsg_level = IPPROTO_UDP;
                h->cmsg_type = NK_UDP_SEGMENT;
                h->cmsg_len = CMSG_LEN(sizeof(gso));
                memcpy(CMSG_DATA(h), &gso, sizeof(gso));
                if (sendmsg(srv->udp_fd, &m, NK_MSG_NOSIGNAL | MSG_DONTWAIT) >= 0) {
                    i = end;
                    continue;
                }
                if (errno == EINVAL || errno == ENOPROTOOPT || errno == EOPNOTSUPP ||
                    errno == EIO) {
                    srv->no_gso = 1;
                }
            }
        }
        if (count - i == 1) {
            (void)sendto(srv->udp_fd, iov[i].iov_base, iov[i].iov_len,
                         NK_MSG_NOSIGNAL | MSG_DONTWAIT,
                         (struct sockaddr *)&dst[i], msgs[i].msg_hdr.msg_namelen);
            i++;
        } else {
            int n = sendmmsg(srv->udp_fd, msgs + i, count - i,
                             NK_MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n > 0)
                i += (unsigned)n;
            else
                break;
        }
    }
}
#endif

static void conn_write_packets(hy2_server *srv, hy2_conn *c, uint64_t ts)
{
    ngtcp2_path_storage ps;
    ngtcp2_pkt_info pi;
    size_t mask_oh = nk_udpmask_overhead(srv->mask);
    size_t max_pkt = HY2_QUIC_MAX_PKT > mask_oh + 1200 ? HY2_QUIC_MAX_PKT - mask_oh : 1200;
    uint8_t qpkt[HY2_QUIC_MAX_PKT];

#ifdef HY2_HAS_MMSG
    uint8_t tx_bufs[HY2_BATCH_MAX][HY2_WIRE_MAX];
    struct iovec tx_iov[HY2_BATCH_MAX];
    struct sockaddr_storage tx_dst[HY2_BATCH_MAX];
    struct mmsghdr tx_msgs[HY2_BATCH_MAX];
    unsigned tx_n = 0;

    #define HY2_TX_FLUSH()                                                             \
        do {                                                                           \
            if (tx_n > 0) {                                                            \
                hy2_flush_tx_batch(srv, tx_iov, tx_dst, tx_msgs, tx_n);                \
                tx_n = 0;                                                              \
            }                                                                          \
        } while (0)

    #define HY2_TX_QUEUE(len_val, path_ref)                                            \
        do {                                                                           \
            size_t wire_len_ = (size_t)(len_val);                                      \
            if (srv->mask) {                                                           \
                ssize_t enc_ = nk_udpmask_encode(srv->mask, qpkt, wire_len_,           \
                                                 tx_bufs[tx_n], HY2_WIRE_MAX);         \
                if (enc_ <= 0)                                                         \
                    break;                                                             \
                wire_len_ = (size_t)enc_;                                              \
            }                                                                          \
            memcpy(&tx_dst[tx_n], (path_ref).remote.addr, (path_ref).remote.addrlen);  \
            tx_iov[tx_n].iov_base = tx_bufs[tx_n];                                     \
            tx_iov[tx_n].iov_len = wire_len_;                                          \
            memset(&tx_msgs[tx_n], 0, sizeof(tx_msgs[tx_n]));                          \
            tx_msgs[tx_n].msg_hdr.msg_name = &tx_dst[tx_n];                            \
            tx_msgs[tx_n].msg_hdr.msg_namelen = (path_ref).remote.addrlen;             \
            tx_msgs[tx_n].msg_hdr.msg_iov = &tx_iov[tx_n];                             \
            tx_msgs[tx_n].msg_hdr.msg_iovlen = 1;                                      \
            tx_n++;                                                                    \
            if (tx_n == HY2_BATCH_MAX)                                                 \
                HY2_TX_FLUSH();                                                        \
        } while (0)
#else
    uint8_t pkt_single[HY2_WIRE_MAX];
    #define HY2_TX_FLUSH() do { } while (0)
    #define HY2_TX_QUEUE(len_val, path_ref)                                            \
        do {                                                                           \
            size_t wire_len_ = (size_t)(len_val);                                      \
            if (srv->mask) {                                                           \
                ssize_t enc_ = nk_udpmask_encode(srv->mask, qpkt, wire_len_,           \
                                                 pkt_single, HY2_WIRE_MAX);            \
                if (enc_ <= 0)                                                         \
                    break;                                                             \
                wire_len_ = (size_t)enc_;                                              \
            }                                                                          \
            (void)sendto(srv->udp_fd, pkt_single, wire_len_,                           \
                         NK_MSG_NOSIGNAL | MSG_DONTWAIT,                               \
                         (path_ref).remote.addr, (path_ref).remote.addrlen);           \
        } while (0)
#endif

    size_t quantum = ngtcp2_conn_get_send_quantum2(c->conn);
    size_t burst_bytes = 0;
    for (int budget = 0; budget < 64 && !c->dead; budget++) {
        if (c->brutal_active && burst_bytes >= quantum)
            break;
#ifdef HY2_HAS_MMSG
        uint8_t *pkt = srv->mask ? qpkt : tx_bufs[tx_n];
#else
        uint8_t *pkt = srv->mask ? qpkt : pkt_single;
#endif
        ngtcp2_path_storage_zero(&ps);
        ngtcp2_ssize nwrite = 0;

        /* 1. Flush server H3 control stream preface */
        if (c->ctrl_stream >= 0 && c->ctrl_sent < c->ctrl_len) {
            ngtcp2_vec v = { c->ctrl_buf + c->ctrl_sent, c->ctrl_len - c->ctrl_sent };
            ngtcp2_ssize wdatalen = 0;
            nwrite = ngtcp2_conn_writev_stream(c->conn, &ps.path, &pi, pkt, max_pkt,
                                               &wdatalen, NGTCP2_WRITE_STREAM_FLAG_NONE,
                                               c->ctrl_stream, &v, 1, ts);
            if (wdatalen > 0)
                c->ctrl_sent += (size_t)wdatalen;
            if (nwrite > 0) {
                burst_bytes += (size_t)nwrite;
                HY2_TX_QUEUE(nwrite, ps.path);
                continue;
            }
            if (nwrite < 0 && nwrite != NGTCP2_ERR_WRITE_MORE) {
                c->dead = 1;
                break;
            }
            if (nwrite == NGTCP2_ERR_WRITE_MORE)
                continue;
        }

        /* 2. Flush queued outbound UDP datagrams */
        int wrote_any = 0;
        while (c->dq_count > 0) {
            hy2_dgram_item *dg = &c->dgram_q[c->dq_head];
            ngtcp2_vec v = { dg->data, dg->len };
            int accepted = 0;
            ngtcp2_path_storage_zero(&ps);
            nwrite = ngtcp2_conn_writev_datagram(c->conn, &ps.path, &pi, pkt, max_pkt,
                                                 &accepted, NGTCP2_WRITE_DATAGRAM_FLAG_NONE,
                                                 0, &v, 1, ts);
            if (accepted) {
                c->dq_head = (c->dq_head + 1) % HY2_DGRAM_Q_CAP;
                c->dq_count--;
            }
            if (nwrite > 0) {
                burst_bytes += (size_t)nwrite;
                HY2_TX_QUEUE(nwrite, ps.path);
                wrote_any = 1;
                break;
            }
            if (nwrite == NGTCP2_ERR_WRITE_MORE)
                continue;
            if (nwrite == 0)
                break;
            if (nwrite < 0) {
                c->dead = 1;
                break;
            }
        }
        if (c->dead)
            break;
        if (wrote_any)
            continue;

        /* 3. Flush active stream TX buffers */
        for (hy2_stream *st = c->streams; st; st = st->next) {
            if (st->dead)
                continue;
            uint64_t avail = st->tx_end - st->tx_sent;
            int send_fin = st->tx_fin && !st->tx_fin_sent && avail == 0;
            if (avail == 0 && !send_fin)
                continue;

            ngtcp2_vec vecs[2];
            size_t vcnt = 0;
            if (avail > 0 && st->tx && st->tx_cap > 0) {
                size_t pos = (size_t)(st->tx_sent % st->tx_cap);
                size_t first = st->tx_cap - pos;
                if (first > (size_t)avail)
                    first = (size_t)avail;
                vecs[vcnt].base = st->tx + pos;
                vecs[vcnt].len = first;
                vcnt++;
                if ((size_t)avail > first) {
                    vecs[vcnt].base = st->tx;
                    vecs[vcnt].len = (size_t)avail - first;
                    vcnt++;
                }
            }
            uint32_t sflags = NGTCP2_WRITE_STREAM_FLAG_NONE;
            if (st->tx_fin)
                sflags |= NGTCP2_WRITE_STREAM_FLAG_FIN;

            ngtcp2_ssize wdatalen = 0;
            ngtcp2_path_storage_zero(&ps);
            nwrite = ngtcp2_conn_writev_stream(c->conn, &ps.path, &pi, pkt, max_pkt,
                                               &wdatalen, sflags, st->id, vecs, vcnt, ts);
            if (wdatalen > 0)
                st->tx_sent += (uint64_t)wdatalen;
            if ((nwrite > 0 || nwrite == NGTCP2_ERR_WRITE_MORE) &&
                st->tx_fin && st->tx_sent == st->tx_end)
                st->tx_fin_sent = 1;
            if (nwrite > 0) {
                burst_bytes += (size_t)nwrite;
                HY2_TX_QUEUE(nwrite, ps.path);
                wrote_any = 1;
                break;
            }
            if (nwrite == NGTCP2_ERR_WRITE_MORE) {
                wrote_any = 1;
                break;
            }
            if (nwrite < 0 && nwrite != NGTCP2_ERR_STREAM_DATA_BLOCKED &&
                nwrite != NGTCP2_ERR_STREAM_SHUT_WR && nwrite != NGTCP2_ERR_STREAM_NOT_FOUND) {
                c->dead = 1;
                break;
            }
        }
        if (c->dead)
            break;
        if (wrote_any)
            continue;

        /* 4. Flush QUIC handshake / ACK / control packets */
        ngtcp2_path_storage_zero(&ps);
        nwrite = ngtcp2_conn_write_pkt(c->conn, &ps.path, &pi, pkt, max_pkt, ts);
        if (nwrite > 0) {
            burst_bytes += (size_t)nwrite;
            HY2_TX_QUEUE(nwrite, ps.path);
            continue;
        }
        if (nwrite < 0)
            c->dead = 1;
        break;
    }

    HY2_TX_FLUSH();
    if (!c->dead)
        ngtcp2_conn_update_pkt_tx_time(c->conn, ts);
#undef HY2_TX_FLUSH
#undef HY2_TX_QUEUE
}

/* ------------------------------------------------------------------ */
/* UDP bind & main per-inbound event loop                              */
/* ------------------------------------------------------------------ */

static int bind_udp_socket(const char *host, int port, struct sockaddr_storage *local_out,
                           socklen_t *local_len, char *err, size_t errlen)
{
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(host && *host ? host : "0.0.0.0", pstr, &hints, &res) != 0 || !res) {
        snprintf(err, errlen, "resolve %s:%d failed", host ? host : "0.0.0.0", port);
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        int s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0)
            continue;
        int one = 1;
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (ai->ai_family == AF_INET6 && host && !strcmp(host, "::")) {
            int zero = 0;
            (void)setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
        }
        int sbuf = 2 * 1024 * 1024;
        (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF, &sbuf, sizeof(sbuf));
        (void)setsockopt(s, SOL_SOCKET, SO_SNDBUF, &sbuf, sizeof(sbuf));
        if (bind(s, ai->ai_addr, ai->ai_addrlen) == 0) {
            nk_set_nonblock(s, 1);
            *local_len = sizeof(*local_out);
            if (getsockname(s, (struct sockaddr *)local_out, local_len) != 0) {
                memcpy(local_out, ai->ai_addr, ai->ai_addrlen);
                *local_len = (socklen_t)ai->ai_addrlen;
            }
            fd = s;
            break;
        }
        close(s);
    }
    freeaddrinfo(res);
    if (fd < 0)
        snprintf(err, errlen, "udp bind %s:%d: %s", host ? host : "0.0.0.0", port, strerror(errno));
    return fd;
}

typedef struct {
    int kind; /* 1=tcp_stream, 2=udp_sess */
    hy2_conn *conn;
    void *obj;
} poll_tag;

static void hy2_handle_wire_pkt(hy2_server *srv, const uint8_t *wire, size_t wlen,
                                const struct sockaddr_storage *peer, socklen_t peer_len,
                                uint64_t ts)
{
    uint8_t dec[HY2_WIRE_MAX];
    if (wlen == 0 || wlen > HY2_WIRE_MAX)
        return;
    const uint8_t *rbuf = wire;
    size_t r = wlen;
    if (srv->mask) {
        ssize_t n = nk_udpmask_decode(srv->mask, wire, wlen, dec, sizeof(dec));
        if (n <= 0)
            return;
        rbuf = dec;
        r = (size_t)n;
    }
    ngtcp2_version_cid vc;
    if (ngtcp2_pkt_decode_version_cid(&vc, rbuf, r, HY2_SCID_LEN) != 0)
        return;
    hy2_conn *c = find_conn_by_dcid(srv, vc.dcid, vc.dcidlen);
    if (!c) {
        if ((rbuf[0] & 0x80u) && vc.version == NGTCP2_PROTO_VER_V1 && vc.dcidlen >= 8)
            c = accept_quic_conn(srv, &vc, peer, peer_len, ts);
        if (!c)
            return;
    }
    c->remote = *peer;
    c->remote_len = peer_len;
    ngtcp2_path path = {
        .local = { .addr = (struct sockaddr *)&srv->local, .addrlen = srv->local_len },
        .remote = { .addr = (struct sockaddr *)peer, .addrlen = peer_len },
    };
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    int rc = ngtcp2_conn_read_pkt(c->conn, &path, &pi, rbuf, r, ts);
    if (rc != 0) {
        if (rc != NGTCP2_ERR_DRAINING && rc != NGTCP2_ERR_CLOSING)
            NK_LOGD("[%s] hy2 read_pkt err=%d (%s)", srv->inb->tag, rc, ngtcp2_strerror(rc));
        c->dead = 1;
    }
}

void nk_srv_hy2_serve(nk_srv_cfg *cfg, nk_srv_inbound *inb, int *active_conns, volatile int *stop)
{
    hy2_server srv;
    memset(&srv, 0, sizeof(srv));
    srv.cfg = cfg;
    srv.inb = inb;
    srv.ctx = inb->hy2_ctx;
    srv.active_conns = active_conns;
    srv.stop = stop;
    srv.udp_fd = -1;
    srv.wake_pipe[0] = srv.wake_pipe[1] = -1;

    if (inb->nudp_masks > 0) {
        srv.mask = nk_udpmask_new(inb->udp_masks, inb->nudp_masks);
        if (!srv.mask) {
            NK_LOGE("[%s] failed to initialize UDP finalmask", inb->tag);
            return;
        }
    }

    char err[256] = { 0 };
    srv.udp_fd = bind_udp_socket(inb->listen, inb->port, &srv.local, &srv.local_len,
                                 err, sizeof(err));
    if (srv.udp_fd < 0) {
        NK_LOGE("[%s] %s", inb->tag, err);
        nk_udpmask_free(srv.mask);
        return;
    }
#ifdef HY2_HAS_MMSG
    {
        const char *gro_env = getenv("NEKOCORE_UDP_GRO");
        if (!gro_env || strcmp(gro_env, "0") != 0) {
            int one = 1;
            if (setsockopt(srv.udp_fd, IPPROTO_UDP, NK_UDP_GRO, &one, sizeof(one)) == 0)
                srv.gro = 1;
        }
    }
#endif
    if (pipe(srv.wake_pipe) != 0) {
        NK_LOGE("[%s] pipe failed: %s", inb->tag, strerror(errno));
        close(srv.udp_fd);
        nk_udpmask_free(srv.mask);
        return;
    }
    nk_set_nonblock(srv.wake_pipe[0], 1);

    size_t pf_cap = 256;
    struct pollfd *pfds = (struct pollfd *)malloc(pf_cap * sizeof(*pfds));
    poll_tag *ptags = (poll_tag *)malloc(pf_cap * sizeof(*ptags));
#ifdef HY2_HAS_MMSG
    uint8_t *gro_buf = srv.gro ? (uint8_t *)malloc(HY2_GRO_BUF_SZ) : NULL;
    uint8_t (*rx_bufs)[HY2_WIRE_MAX] =
        srv.gro ? NULL : (uint8_t (*)[HY2_WIRE_MAX])malloc(HY2_BATCH_MAX * HY2_WIRE_MAX);
#endif
    if (!pfds || !ptags
#ifdef HY2_HAS_MMSG
        || (srv.gro ? !gro_buf : !rx_bufs)
#endif
    ) {
        free(pfds);
        free(ptags);
#ifdef HY2_HAS_MMSG
        free(gro_buf);
        free(rx_bufs);
#endif
        close(srv.wake_pipe[0]);
        close(srv.wake_pipe[1]);
        close(srv.udp_fd);
        nk_udpmask_free(srv.mask);
        return;
    }

    while (!nk_is_stopped((const int *)stop)) {
        uint64_t ts = now_ns();
        uint64_t next_exp = UINT64_MAX;
        int any_brutal = 0;

        size_t nfds = 0;
        pfds[nfds].fd = srv.udp_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        ptags[nfds].kind = 0;
        nfds++;

        pfds[nfds].fd = srv.wake_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        ptags[nfds].kind = 0;
        nfds++;

        for (hy2_conn *c = srv.conns; c; c = c->next) {
            if (c->dead || __atomic_load_n(&c->dropped, __ATOMIC_ACQUIRE)) {
                c->dead = 1;
                continue;
            }
            uint64_t exp = ngtcp2_conn_get_expiry(c->conn);
            if (exp < next_exp)
                next_exp = exp;
            if (c->brutal_active)
                any_brutal = 1;

            for (hy2_stream *st = c->streams; st; st = st->next) {
                if (st->dead || st->remote_fd < 0 || st->state != HY2_ST_RELAY)
                    continue;
                short ev = 0;
                if (!st->tx_fin && st->tx_cap > (size_t)(st->tx_end - st->tx_ack))
                    ev |= POLLIN;
                if (st->up_len > 0)
                    ev |= POLLOUT;
                if (!ev)
                    continue;
                if (nfds >= pf_cap) {
                    size_t ncap = pf_cap * 2;
                    struct pollfd *np = (struct pollfd *)realloc(pfds, ncap * sizeof(*np));
                    poll_tag *nt = (poll_tag *)realloc(ptags, ncap * sizeof(*nt));
                    if (!np || !nt) {
                        if (np)
                            pfds = np;
                        if (nt)
                            ptags = nt;
                        break;
                    }
                    pfds = np;
                    ptags = nt;
                    pf_cap = ncap;
                }
                pfds[nfds].fd = st->remote_fd;
                pfds[nfds].events = ev;
                pfds[nfds].revents = 0;
                ptags[nfds].kind = 1;
                ptags[nfds].conn = c;
                ptags[nfds].obj = st;
                nfds++;
            }

            for (hy2_udp_sess *us = c->udps; us; us = us->next) {
                if (us->fd < 0)
                    continue;
                if (nfds >= pf_cap) {
                    size_t ncap = pf_cap * 2;
                    struct pollfd *np = (struct pollfd *)realloc(pfds, ncap * sizeof(*np));
                    poll_tag *nt = (poll_tag *)realloc(ptags, ncap * sizeof(*nt));
                    if (!np || !nt) {
                        if (np)
                            pfds = np;
                        if (nt)
                            ptags = nt;
                        break;
                    }
                    pfds = np;
                    ptags = nt;
                    pf_cap = ncap;
                }
                pfds[nfds].fd = us->fd;
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                ptags[nfds].kind = 2;
                ptags[nfds].conn = c;
                ptags[nfds].obj = us;
                nfds++;
            }
        }

        int timeout_ms = 250;
        uint64_t wait_ns = 250ULL * NGTCP2_MILLISECONDS;
        if (next_exp != UINT64_MAX) {
            if (next_exp <= ts) {
                timeout_ms = 0;
                wait_ns = 0;
            } else {
                uint64_t diff_ns = next_exp - ts;
                if (diff_ns < wait_ns) {
                    wait_ns = diff_ns;
                    timeout_ms = (int)((diff_ns + NGTCP2_MILLISECONDS - 1) / NGTCP2_MILLISECONDS);
                }
            }
        }

        int pr;
#ifdef HY2_HAS_MMSG
        if (any_brutal && wait_ns > 0 && wait_ns < 5ULL * NGTCP2_MILLISECONDS) {
            struct timespec pts = {
                .tv_sec = (time_t)(wait_ns / NGTCP2_SECONDS),
                .tv_nsec = (long)(wait_ns % NGTCP2_SECONDS),
            };
            pr = ppoll(pfds, (nfds_t)nfds, &pts, NULL);
        } else
#endif
        {
            (void)any_brutal;
            (void)wait_ns;
            pr = poll(pfds, (nfds_t)nfds, timeout_ms);
        }
        if (pr < 0 && errno == EINTR)
            continue;
        ts = now_ns();

        /* 1. Drain UDP listening socket (UDP GRO or batched recvmmsg on Linux) */
        if (pr > 0 && (pfds[0].revents & POLLIN)) {
#ifdef HY2_HAS_MMSG
            if (srv.gro) {
                for (int round = 0; round < 32; round++) {
                    struct sockaddr_storage peer;
                    union {
                        struct cmsghdr align;
                        uint8_t bytes[CMSG_SPACE(sizeof(int))];
                    } ctrl;
                    struct iovec iov = { gro_buf, HY2_GRO_BUF_SZ };
                    struct msghdr m;
                    memset(&m, 0, sizeof(m));
                    m.msg_name = &peer;
                    m.msg_namelen = sizeof(peer);
                    m.msg_iov = &iov;
                    m.msg_iovlen = 1;
                    m.msg_control = ctrl.bytes;
                    m.msg_controllen = sizeof(ctrl.bytes);
                    ssize_t r = recvmsg(srv.udp_fd, &m, MSG_DONTWAIT);
                    if (r <= 0)
                        break;
                    if (m.msg_flags & (MSG_TRUNC | MSG_CTRUNC))
                        continue;
                    int seg = (int)r;
                    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
                        if (h->cmsg_level == IPPROTO_UDP && h->cmsg_type == NK_UDP_GRO &&
                            h->cmsg_len >= CMSG_LEN(sizeof(seg)))
                            memcpy(&seg, CMSG_DATA(h), sizeof(seg));
                    }
                    if (seg <= 0 || seg > HY2_WIRE_MAX)
                        continue;
                    for (ssize_t off = 0; off < r; off += seg) {
                        size_t plen = (size_t)(r - off < seg ? r - off : seg);
                        hy2_handle_wire_pkt(&srv, gro_buf + off, plen, &peer, m.msg_namelen, ts);
                    }
                }
            } else {
                struct sockaddr_storage rx_peers[HY2_BATCH_MAX];
                struct iovec rx_iov[HY2_BATCH_MAX];
                struct mmsghdr rx_msgs[HY2_BATCH_MAX];
                for (int round = 0; round < 4; round++) {
                    for (unsigned k = 0; k < HY2_BATCH_MAX; k++) {
                        rx_iov[k].iov_base = rx_bufs[k];
                        rx_iov[k].iov_len = HY2_WIRE_MAX;
                        memset(&rx_msgs[k], 0, sizeof(rx_msgs[k]));
                        rx_msgs[k].msg_hdr.msg_name = &rx_peers[k];
                        rx_msgs[k].msg_hdr.msg_namelen = sizeof(rx_peers[k]);
                        rx_msgs[k].msg_hdr.msg_iov = &rx_iov[k];
                        rx_msgs[k].msg_hdr.msg_iovlen = 1;
                    }
                    int got = recvmmsg(srv.udp_fd, rx_msgs, HY2_BATCH_MAX, MSG_DONTWAIT, NULL);
                    if (got <= 0)
                        break;
                    for (int k = 0; k < got; k++) {
                        if (rx_msgs[k].msg_hdr.msg_flags & MSG_TRUNC)
                            continue;
                        hy2_handle_wire_pkt(&srv, rx_bufs[k], rx_msgs[k].msg_len,
                                            &rx_peers[k], rx_msgs[k].msg_hdr.msg_namelen, ts);
                    }
                    if (got < HY2_BATCH_MAX)
                        break;
                }
            }
#else
            uint8_t rbuf[HY2_WIRE_MAX];
            for (int n = 0; n < 128; n++) {
                struct sockaddr_storage peer;
                socklen_t peer_len = sizeof(peer);
                ssize_t r = recvfrom(srv.udp_fd, rbuf, sizeof(rbuf), MSG_DONTWAIT,
                                     (struct sockaddr *)&peer, &peer_len);
                if (r <= 0)
                    break;
                hy2_handle_wire_pkt(&srv, rbuf, (size_t)r, &peer, peer_len, ts);
            }
#endif
        }

        /* 2. Drain async dial completions */
        if (pr > 0 && (pfds[1].revents & POLLIN)) {
            hy2_dial_res res;
            while (read(srv.wake_pipe[0], &res, sizeof(res)) == (ssize_t)sizeof(res))
                handle_dial_result(&srv, &res);
        }

        /* 3. Handle TCP remote sockets and UDP session sockets */
        if (pr > 0) {
            for (size_t i = 2; i < nfds; i++) {
                short rev = pfds[i].revents;
                if (!rev)
                    continue;
                hy2_conn *c = ptags[i].conn;
                if (c->dead)
                    continue;
                if (ptags[i].kind == 1) {
                    hy2_stream *st = (hy2_stream *)ptags[i].obj;
                    if (st->dead || st->remote_fd < 0)
                        continue;
                    if (rev & POLLOUT)
                        stream_flush_up(c, st);
                    if ((rev & (POLLIN | POLLHUP | POLLERR)) && !st->dead && !st->tx_fin) {
                        uint64_t space = st->tx_cap - (size_t)(st->tx_end - st->tx_ack);
                        if (space > 0) {
                            uint8_t tmp[16384];
                            size_t want = space < sizeof(tmp) ? (size_t)space : sizeof(tmp);
                            ssize_t r = recv(st->remote_fd, tmp, want, MSG_DONTWAIT);
                            if (r > 0) {
                                tx_append(st, tmp, (size_t)r);
                                nk_srv_stats_add_traffic(cfg->stats, inb, st->ob, c->email,
                                                         0, (uint64_t)r);
                            } else if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                                st->tx_fin = 1;
                                close(st->remote_fd);
                                st->remote_fd = -1;
                            }
                        }
                    }
                } else if (ptags[i].kind == 2) {
                    hy2_udp_sess *us = (hy2_udp_sess *)ptags[i].obj;
                    if (us->fd < 0)
                        continue;
                    if (rev & POLLIN) {
                        uint8_t ubuf[HY2_UDP_MAX_PAYLOAD];
                        for (int k = 0; k < 16; k++) {
                            struct sockaddr_storage src;
                            socklen_t srclen = sizeof(src);
                            ssize_t r = recvfrom(us->fd, ubuf, sizeof(ubuf), MSG_DONTWAIT,
                                                 (struct sockaddr *)&src, &srclen);
                            if (r <= 0)
                                break;
                            us->last_active_ns = ts;
                            char saddr[272];
                            sa_to_hostport(&src, saddr);
                            if (saddr[0])
                                queue_udp_reply(c, us, saddr, ubuf, (size_t)r);
                        }
                    }
                }
            }
        }

        /* 4. Handle QUIC timers, flush outbound packets, reap dead streams/conns/UDP */
        hy2_conn **pp = &srv.conns;
        while (*pp) {
            hy2_conn *c = *pp;
            if (__atomic_load_n(&c->dropped, __ATOMIC_ACQUIRE))
                c->dead = 1;

            if (!c->dead && ngtcp2_conn_get_expiry(c->conn) <= ts) {
                int rc = ngtcp2_conn_handle_expiry(c->conn, ts);
                if (rc != 0)
                    c->dead = 1;
            }

            if (!c->dead)
                conn_write_packets(&srv, c, ts);

            /* Reap finished / dead streams */
            hy2_stream *st = c->streams;
            while (st) {
                hy2_stream *nxt = st->next;
                int done_auth = (st->state == HY2_ST_AUTH_REPLY || st->state == HY2_ST_CLOSING) &&
                                st->tx_fin_sent && st->tx_ack >= st->tx_end;
                if (st->dead || done_auth) {
                    if (st->dead && !c->dead && c->conn)
                        ngtcp2_conn_shutdown_stream(c->conn, 0, st->id, 0);
                    conn_remove_stream(c, st);
                }
                st = nxt;
            }

            /* Reap idle UDP sessions */
            hy2_udp_sess **upp = &c->udps;
            while (*upp) {
                hy2_udp_sess *us = *upp;
                if (ts > us->last_active_ns && ts - us->last_active_ns > HY2_UDP_IDLE_NS) {
                    *upp = us->next;
                    udp_sess_free(us);
                    c->nudps--;
                } else {
                    upp = &us->next;
                }
            }

            if (c->dead) {
                *pp = c->next;
                srv.nconns--;
                conn_destroy(&srv, c);
            } else {
                pp = &c->next;
            }
        }
    }

    while (srv.conns) {
        hy2_conn *c = srv.conns;
        srv.conns = c->next;
        conn_destroy(&srv, c);
    }
    free(pfds);
    free(ptags);
#ifdef HY2_HAS_MMSG
    free(gro_buf);
    free(rx_bufs);
#endif
    close(srv.wake_pipe[0]);
    close(srv.wake_pipe[1]);
    close(srv.udp_fd);
    nk_udpmask_free(srv.mask);
}

/* ------------------------------------------------------------------ */
/* Shared QUIC TLS attachment helpers for server_h3.c                  */
/* ------------------------------------------------------------------ */

typedef struct {
    ngtcp2_crypto_conn_ref conn_ref;
#ifdef NK_TLS_OPENSSL
    SSL *ssl;
    ngtcp2_crypto_ossl_ctx *ossl_ctx;
#else
    ngtcp2_crypto_picotls_ctx cptls;
    ptls_raw_extension_t exts[2];
#endif
} srv_quic_tls_state;

int nk_srv_quic_cc_algo(const nk_srv_hy2_ctx *ctx)
{
    return ctx ? ctx->cc_algo : NGTCP2_CC_ALGO_BBR;
}

int nk_srv_quic_attach_tls(nk_srv_hy2_ctx *ctx, void *qconn_ptr, void **tls_state_out)
{
    if (!ctx || !qconn_ptr || !tls_state_out)
        return -1;
    ngtcp2_conn *qconn = (ngtcp2_conn *)qconn_ptr;
    srv_quic_tls_state *st = (srv_quic_tls_state *)calloc(1, sizeof(*st));
    if (!st)
        return -1;
    st->conn_ref.get_conn = cb_get_conn;
    st->conn_ref.user_data = qconn;
#ifdef NK_TLS_OPENSSL
    st->ssl = SSL_new(ctx->ssl_ctx);
    if (!st->ssl || ngtcp2_crypto_ossl_configure_server_session(st->ssl) != 0 ||
        ngtcp2_crypto_ossl_ctx_new(&st->ossl_ctx, st->ssl) != 0) {
        nk_srv_quic_detach_tls(st);
        return -1;
    }
    SSL_set_accept_state(st->ssl);
    SSL_set_app_data(st->ssl, &st->conn_ref);
    SSL_set_quic_tls_early_data_enabled(st->ssl, 1);
    ngtcp2_conn_set_tls_native_handle(qconn, st->ossl_ctx);
#else
    st->cptls.ptls = ptls_server_new(&ctx->ptls_ctx);
    if (!st->cptls.ptls) {
        nk_srv_quic_detach_tls(st);
        return -1;
    }
    *ptls_get_data_ptr(st->cptls.ptls) = &st->conn_ref;
    st->exts[0].type = st->exts[1].type = UINT16_MAX;
    st->cptls.handshake_properties.additional_extensions = st->exts;
    if (ngtcp2_crypto_picotls_configure_server_session(&st->cptls) != 0) {
        nk_srv_quic_detach_tls(st);
        return -1;
    }
    ngtcp2_conn_set_tls_native_handle(qconn, &st->cptls);
#endif
    *tls_state_out = st;
    return 0;
}

void nk_srv_quic_detach_tls(void *tls_state)
{
    srv_quic_tls_state *st = (srv_quic_tls_state *)tls_state;
    if (!st)
        return;
#ifdef NK_TLS_OPENSSL
    if (st->ssl) {
        SSL_set_app_data(st->ssl, NULL);
        SSL_free(st->ssl);
    }
    if (st->ossl_ctx)
        ngtcp2_crypto_ossl_ctx_del(st->ossl_ctx);
#else
    ngtcp2_crypto_picotls_deconfigure_session(&st->cptls);
    if (st->cptls.ptls)
        ptls_free(st->cptls.ptls);
#endif
    free(st);
}

#endif /* NK_HY2 */
