/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"

#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* Internal REALITY & ECH stream hooks */
ssize_t nk_srv_reality_stream_read(nk_srv_stream *s, void *buf, size_t len);
int nk_srv_reality_stream_write(nk_srv_stream *s, const void *buf, size_t len);
int nk_srv_reality_stream_pending(const nk_srv_stream *s);
size_t nk_srv_reality_stream_drain_raw(nk_srv_stream *s, void *buf, size_t len);
void nk_srv_reality_stream_free(nk_srv_stream *s);

ssize_t nk_srv_ech_stream_read(nk_srv_stream *s, void *buf, size_t len);
int nk_srv_ech_stream_write(nk_srv_stream *s, const void *buf, size_t len);
int nk_srv_ech_stream_pending(const nk_srv_stream *s);
size_t nk_srv_ech_stream_drain_raw(nk_srv_stream *s, void *buf, size_t len);
void nk_srv_ech_stream_free(nk_srv_stream *s);

#if defined(NK_TLS_MBEDTLS)

#include "mbed_env.h"
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

struct nk_srv_tls_ctx {
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cert;
    mbedtls_pk_context key;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    const char *alpn_list[4];
};

typedef struct {
    mbedtls_ssl_context ssl;
    mbedtls_net_context net;
} srv_tls_conn;

nk_srv_tls_ctx *nk_srv_tls_ctx_new(const nk_srv_inbound *inb, char *err, size_t errlen)
{
    if (!inb->cert_file || !inb->key_file) {
        snprintf(err, errlen, "tls: certificateFile and keyFile are required");
        return NULL;
    }
    nk_srv_tls_ctx *ctx = (nk_srv_tls_ctx *)calloc(1, sizeof(*ctx));
    if (!ctx) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    mbedtls_ssl_config_init(&ctx->conf);
    mbedtls_x509_crt_init(&ctx->cert);
    mbedtls_pk_init(&ctx->key);
    mbedtls_entropy_init(&ctx->entropy);
    mbedtls_ctr_drbg_init(&ctx->drbg);

    int rc = mbedtls_ctr_drbg_seed(&ctx->drbg, mbedtls_entropy_func, &ctx->entropy,
                                   (const unsigned char *)"nekoserver", 10);
    if (rc != 0) {
        snprintf(err, errlen, "tls: drbg seed failed (%d)", rc);
        goto fail;
    }
    rc = mbedtls_x509_crt_parse_file(&ctx->cert, inb->cert_file);
    if (rc != 0) {
        char m[128];
        mbedtls_strerror(rc, m, sizeof(m));
        snprintf(err, errlen, "tls: load cert %s: %s", inb->cert_file, m);
        goto fail;
    }
    rc = mbedtls_pk_parse_keyfile(&ctx->key, inb->key_file, NULL, mbedtls_ctr_drbg_random,
                                  &ctx->drbg);
    if (rc != 0) {
        char m[128];
        mbedtls_strerror(rc, m, sizeof(m));
        snprintf(err, errlen, "tls: load key %s: %s", inb->key_file, m);
        goto fail;
    }
    rc = mbedtls_ssl_config_defaults(&ctx->conf, MBEDTLS_SSL_IS_SERVER,
                                     MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) {
        snprintf(err, errlen, "tls: config defaults failed (%d)", rc);
        goto fail;
    }
    mbedtls_ssl_conf_rng(&ctx->conf, mbedtls_ctr_drbg_random, &ctx->drbg);
    rc = mbedtls_ssl_conf_own_cert(&ctx->conf, &ctx->cert, &ctx->key);
    if (rc != 0) {
        snprintf(err, errlen, "tls: own cert failed (%d)", rc);
        goto fail;
    }

    if (inb->network == NK_NET_GRPC) {
        ctx->alpn_list[0] = "h2";
        ctx->alpn_list[1] = NULL;
    } else if (inb->network == NK_NET_WS || inb->network == NK_NET_HTTPUPGRADE) {
        ctx->alpn_list[0] = "http/1.1";
        ctx->alpn_list[1] = NULL;
    } else {
        ctx->alpn_list[0] = "h2";
        ctx->alpn_list[1] = "http/1.1";
        ctx->alpn_list[2] = NULL;
    }
    mbedtls_ssl_conf_alpn_protocols(&ctx->conf, ctx->alpn_list);
    return ctx;

fail:
    nk_srv_tls_ctx_free(ctx);
    return NULL;
}

void nk_srv_tls_ctx_free(nk_srv_tls_ctx *ctx)
{
    if (!ctx)
        return;
    mbedtls_ssl_config_free(&ctx->conf);
    mbedtls_x509_crt_free(&ctx->cert);
    mbedtls_pk_free(&ctx->key);
    mbedtls_ctr_drbg_free(&ctx->drbg);
    mbedtls_entropy_free(&ctx->entropy);
    free(ctx);
}

nk_srv_stream *nk_srv_tls_accept(nk_srv_tls_ctx *ctx, int fd, int timeout_ms,
                                 char *err, size_t errlen)
{
    srv_tls_conn *c = (srv_tls_conn *)calloc(1, sizeof(*c));
    if (!c) {
        close(fd);
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    mbedtls_ssl_init(&c->ssl);
    c->net.fd = fd;
    if (mbedtls_ssl_setup(&c->ssl, &ctx->conf) != 0) {
        snprintf(err, errlen, "tls: ssl setup failed");
        goto fail;
    }
    if (timeout_ms > 0) {
        struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    mbedtls_ssl_set_bio(&c->ssl, &c->net, mbedtls_net_send, mbedtls_net_recv, NULL);
    int rc;
    while ((rc = mbedtls_ssl_handshake(&c->ssl)) != 0) {
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            char m[128];
            mbedtls_strerror(rc, m, sizeof(m));
            snprintf(err, errlen, "tls: handshake failed: %s", m);
            goto fail;
        }
    }
    if (timeout_ms > 0) {
        struct timeval zero = { 0, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &zero, sizeof(zero));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &zero, sizeof(zero));
    }
    nk_set_nonblock(fd, 1);

    nk_srv_stream *s = (nk_srv_stream *)calloc(1, sizeof(*s));
    if (!s)
        goto fail;
    s->fd = fd;
    s->kind = NK_SRV_STREAM_TLS;
    s->impl = c;
    const char *alpn = mbedtls_ssl_get_alpn_protocol(&c->ssl);
    if (alpn)
        snprintf(s->alpn, sizeof(s->alpn), "%s", alpn);
    pthread_mutex_init(&s->wlock, NULL);
    s->wlock_init = 1;
    return s;

fail:
    mbedtls_ssl_free(&c->ssl);
    free(c);
    close(fd);
    return NULL;
}

static ssize_t tls_stream_read(nk_srv_stream *s, void *buf, size_t len)
{
    srv_tls_conn *c = (srv_tls_conn *)s->impl;
    for (;;) {
        pthread_mutex_lock(&s->wlock);
        int rc = mbedtls_ssl_read(&c->ssl, (unsigned char *)buf, len);
        pthread_mutex_unlock(&s->wlock);
        if (rc > 0)
            return rc;
        if (rc == 0 || rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
            return 0;
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
            struct pollfd p = { s->fd, rc == MBEDTLS_ERR_SSL_WANT_READ ? POLLIN : POLLOUT, 0 };
            int pr = poll(&p, 1, 100);
            if (pr < 0 && errno != EINTR)
                return -1;
            continue;
        }
        return -1;
    }
}

static int tls_stream_write(nk_srv_stream *s, const void *buf, size_t len)
{
    srv_tls_conn *c = (srv_tls_conn *)s->impl;
    const unsigned char *p = (const unsigned char *)buf;
    size_t sent = 0;
    while (sent < len) {
        pthread_mutex_lock(&s->wlock);
        int rc = mbedtls_ssl_write(&c->ssl, p + sent, len - sent);
        pthread_mutex_unlock(&s->wlock);
        if (rc > 0) {
            sent += (size_t)rc;
        } else if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
            struct pollfd pf = { s->fd, rc == MBEDTLS_ERR_SSL_WANT_READ ? POLLIN : POLLOUT, 0 };
            int pr = poll(&pf, 1, 100);
            if (pr < 0 && errno != EINTR)
                return -1;
        } else {
            return -1;
        }
    }
    return 0;
}

static int tls_stream_pending(const nk_srv_stream *s)
{
    const srv_tls_conn *c = (const srv_tls_conn *)s->impl;
    return c && mbedtls_ssl_get_bytes_avail(&c->ssl) > 0;
}

static void tls_stream_free(nk_srv_stream *s)
{
    srv_tls_conn *c = (srv_tls_conn *)s->impl;
    if (!c)
        return;
    mbedtls_ssl_free(&c->ssl);
    free(c);
    s->impl = NULL;
}

#elif defined(NK_TLS_OPENSSL)

#include <openssl/err.h>
#include <openssl/ssl.h>

struct nk_srv_tls_ctx {
    SSL_CTX *ssl_ctx;
    int want_h2;
    int want_h1;
    int exact_records;
};

typedef struct {
    int fd;
    uint8_t rec_hdr[5];
    size_t rec_hdr_pos;
    size_t rec_rem;
} srv_ossl_bio_state;

static int srv_ossl_bio_read(BIO *b, char *buf, int len)
{
    srv_ossl_bio_state *st = (srv_ossl_bio_state *)BIO_get_data(b);
    if (!st || len <= 0)
        return 0;
    BIO_clear_retry_flags(b);
    size_t want = (size_t)len;
    int reading_hdr = 0;
    if (st->rec_rem == 0) {
        reading_hdr = 1;
        size_t need = 5u - st->rec_hdr_pos;
        if (want > need)
            want = need;
    } else if (want > st->rec_rem) {
        want = st->rec_rem;
    }
    ssize_t n = recv(st->fd, buf, want, 0);
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            BIO_set_retry_read(b);
        return -1;
    }
    if (n > 0) {
        if (reading_hdr) {
            memcpy(st->rec_hdr + st->rec_hdr_pos, buf, (size_t)n);
            st->rec_hdr_pos += (size_t)n;
            if (st->rec_hdr_pos == 5u) {
                st->rec_rem = ((size_t)st->rec_hdr[3] << 8) | st->rec_hdr[4];
                st->rec_hdr_pos = 0;
            }
        } else {
            st->rec_rem -= (size_t)n;
        }
    }
    return (int)n;
}

static int srv_ossl_bio_write(BIO *b, const char *buf, int len)
{
    srv_ossl_bio_state *st = (srv_ossl_bio_state *)BIO_get_data(b);
    if (!st || len <= 0)
        return 0;
    BIO_clear_retry_flags(b);
    ssize_t n = send(st->fd, buf, (size_t)len, NK_MSG_NOSIGNAL);
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            BIO_set_retry_write(b);
        return -1;
    }
    return (int)n;
}

static long srv_ossl_bio_ctrl(BIO *b, int cmd, long num, void *ptr)
{
    (void)b;
    (void)num;
    (void)ptr;
    return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}

static int srv_ossl_bio_free(BIO *b)
{
    free(BIO_get_data(b));
    BIO_set_data(b, NULL);
    return 1;
}

static pthread_once_t g_srv_bio_once = PTHREAD_ONCE_INIT;
static BIO_METHOD *g_srv_bio_meth;

static void init_srv_bio_meth(void)
{
    BIO_METHOD *m = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "nk_srv_exact");
    if (m) {
        BIO_meth_set_read(m, srv_ossl_bio_read);
        BIO_meth_set_write(m, srv_ossl_bio_write);
        BIO_meth_set_ctrl(m, srv_ossl_bio_ctrl);
        BIO_meth_set_destroy(m, srv_ossl_bio_free);
        g_srv_bio_meth = m;
    }
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg)
{
    (void)ssl;
    nk_srv_tls_ctx *ctx = (nk_srv_tls_ctx *)arg;
    const unsigned char *p = in, *end = in + inlen;
    const unsigned char *found_h2 = NULL, *found_h1 = NULL;
    while (p < end) {
        unsigned char l = *p++;
        if (p + l > end)
            break;
        if (l == 2 && !memcmp(p, "h2", 2))
            found_h2 = p;
        else if (l == 8 && !memcmp(p, "http/1.1", 8))
            found_h1 = p;
        p += l;
    }
    if (ctx->want_h2 && found_h2) {
        *out = found_h2;
        *outlen = 2;
        return SSL_TLSEXT_ERR_OK;
    }
    if (ctx->want_h1 && found_h1) {
        *out = found_h1;
        *outlen = 8;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

nk_srv_tls_ctx *nk_srv_tls_ctx_new(const nk_srv_inbound *inb, char *err, size_t errlen)
{
    if (!inb->cert_file || !inb->key_file) {
        snprintf(err, errlen, "tls: certificateFile and keyFile are required");
        return NULL;
    }
    nk_srv_tls_ctx *ctx = (nk_srv_tls_ctx *)calloc(1, sizeof(*ctx));
    if (!ctx) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    ctx->ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx->ssl_ctx) {
        snprintf(err, errlen, "tls: SSL_CTX_new failed");
        goto fail;
    }
    SSL_CTX_set_min_proto_version(ctx->ssl_ctx, TLS1_2_VERSION);
    SSL_CTX_set_mode(ctx->ssl_ctx,
                     SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if (nk_prefer_aes()) {
        (void)SSL_CTX_set_ciphersuites(
            ctx->ssl_ctx,
            "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384");
        (void)SSL_CTX_set_cipher_list(
            ctx->ssl_ctx,
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384");
        SSL_CTX_set_options(ctx->ssl_ctx, SSL_OP_CIPHER_SERVER_PREFERENCE
#ifdef SSL_OP_PRIORITIZE_CHACHA
                                              | SSL_OP_PRIORITIZE_CHACHA
#endif
        );
    } else {
        (void)SSL_CTX_set_ciphersuites(
            ctx->ssl_ctx,
            "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384");
        (void)SSL_CTX_set_cipher_list(
            ctx->ssl_ctx,
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384");
        SSL_CTX_set_options(ctx->ssl_ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
    }
#ifdef SSL_OP_ENABLE_KTLS
    {
        const char *ktls = getenv("NEKOCORE_KTLS");
        if (ktls && !strcmp(ktls, "1"))
            SSL_CTX_set_options(ctx->ssl_ctx, SSL_OP_ENABLE_KTLS);
    }
#endif
    if (SSL_CTX_use_certificate_chain_file(ctx->ssl_ctx, inb->cert_file) != 1) {
        snprintf(err, errlen, "tls: cannot load certificate %s", inb->cert_file);
        goto fail;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx->ssl_ctx, inb->key_file, SSL_FILETYPE_PEM) != 1) {
        snprintf(err, errlen, "tls: cannot load private key %s", inb->key_file);
        goto fail;
    }
    if (inb->network == NK_NET_GRPC) {
        ctx->want_h2 = 1;
    } else if (inb->network == NK_NET_WS || inb->network == NK_NET_HTTPUPGRADE) {
        ctx->want_h1 = 1;
    } else {
        ctx->want_h2 = 1;
        ctx->want_h1 = 1;
        if (inb->network == NK_NET_TCP)
            ctx->exact_records = 1;
    }
    SSL_CTX_set_alpn_select_cb(ctx->ssl_ctx, alpn_select_cb, ctx);
    return ctx;

fail:
    nk_srv_tls_ctx_free(ctx);
    return NULL;
}

void nk_srv_tls_ctx_free(nk_srv_tls_ctx *ctx)
{
    if (!ctx)
        return;
    if (ctx->ssl_ctx)
        SSL_CTX_free(ctx->ssl_ctx);
    free(ctx);
}

nk_srv_stream *nk_srv_tls_accept(nk_srv_tls_ctx *ctx, int fd, int timeout_ms,
                                 char *err, size_t errlen)
{
    SSL *ssl = SSL_new(ctx->ssl_ctx);
    if (!ssl) {
        close(fd);
        snprintf(err, errlen, "tls: SSL_new failed");
        return NULL;
    }
    if (timeout_ms > 0) {
        struct timeval tv = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
    if (ctx->exact_records) {
        pthread_once(&g_srv_bio_once, init_srv_bio_meth);
        BIO *bio = g_srv_bio_meth ? BIO_new(g_srv_bio_meth) : NULL;
        srv_ossl_bio_state *bst = (srv_ossl_bio_state *)calloc(1, sizeof(*bst));
        if (!bio || !bst) {
            BIO_free(bio);
            free(bst);
            SSL_free(ssl);
            close(fd);
            snprintf(err, errlen, "tls: BIO alloc failed");
            return NULL;
        }
        bst->fd = fd;
        BIO_set_data(bio, bst);
        BIO_set_init(bio, 1);
        SSL_set_bio(ssl, bio, bio);
    } else {
        SSL_set_fd(ssl, fd);
    }
    if (SSL_accept(ssl) != 1) {
        unsigned long e = ERR_get_error();
        const char *rs = e ? ERR_reason_error_string(e) : NULL;
        snprintf(err, errlen, "tls: handshake failed (%s)", rs ? rs : "io");
        SSL_free(ssl);
        close(fd);
        return NULL;
    }
    if (timeout_ms > 0) {
        struct timeval zero = { 0, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &zero, sizeof(zero));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &zero, sizeof(zero));
    }
    nk_set_nonblock(fd, 1);

    nk_srv_stream *s = (nk_srv_stream *)calloc(1, sizeof(*s));
    if (!s) {
        SSL_free(ssl);
        close(fd);
        return NULL;
    }
    s->fd = fd;
    s->kind = NK_SRV_STREAM_TLS;
    s->impl = ssl;
    const unsigned char *alpn = NULL;
    unsigned int alen = 0;
    SSL_get0_alpn_selected(ssl, &alpn, &alen);
    if (alpn && alen > 0 && alen < sizeof(s->alpn)) {
        memcpy(s->alpn, alpn, alen);
        s->alpn[alen] = '\0';
    }
    pthread_mutex_init(&s->wlock, NULL);
    s->wlock_init = 1;
    return s;
}

static ssize_t tls_stream_read(nk_srv_stream *s, void *buf, size_t len)
{
    SSL *ssl = (SSL *)s->impl;
    for (;;) {
        pthread_mutex_lock(&s->wlock);
        int rc = SSL_read(ssl, buf, (int)len);
        int e = rc > 0 ? 0 : SSL_get_error(ssl, rc);
        pthread_mutex_unlock(&s->wlock);
        if (rc > 0)
            return rc;
        if (e == SSL_ERROR_ZERO_RETURN)
            return 0;
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
            struct pollfd pf = { s->fd, e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, 0 };
            int pr = poll(&pf, 1, 100);
            if (pr < 0 && errno != EINTR)
                return -1;
            continue;
        }
        return -1;
    }
}

static int tls_stream_write(nk_srv_stream *s, const void *buf, size_t len)
{
    SSL *ssl = (SSL *)s->impl;
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        pthread_mutex_lock(&s->wlock);
        int rc = SSL_write(ssl, p + sent, (int)(len - sent));
        int e = rc > 0 ? 0 : SSL_get_error(ssl, rc);
        pthread_mutex_unlock(&s->wlock);
        if (rc > 0) {
            sent += (size_t)rc;
        } else if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
            struct pollfd pf = { s->fd, e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, 0 };
            int pr = poll(&pf, 1, 100);
            if (pr < 0 && errno != EINTR)
                return -1;
        } else {
            return -1;
        }
    }
    return 0;
}

static int tls_stream_pending(const nk_srv_stream *s)
{
    return SSL_pending((SSL *)s->impl) > 0;
}

static void tls_stream_free(nk_srv_stream *s)
{
    if (s->impl) {
        SSL_free((SSL *)s->impl);
        s->impl = NULL;
    }
}

#else
#error "no TLS backend selected"
#endif

/* ------------------------------------------------------------------ */
/* Unified nk_srv_stream operations                                    */
/* ------------------------------------------------------------------ */

nk_srv_stream *nk_srv_plain_wrap(int fd)
{
    nk_srv_stream *s = (nk_srv_stream *)calloc(1, sizeof(*s));
    if (!s) {
        close(fd);
        return NULL;
    }
    s->fd = fd;
    s->kind = NK_SRV_STREAM_PLAIN;
    pthread_mutex_init(&s->wlock, NULL);
    s->wlock_init = 1;
    return s;
}

ssize_t nk_srv_stream_read(nk_srv_stream *s, void *buf, size_t len)
{
    if (!s || len == 0)
        return -1;
    if (s->peek && s->peek_pos < s->peek_len) {
        size_t avail = s->peek_len - s->peek_pos;
        size_t take = avail < len ? avail : len;
        memcpy(buf, s->peek + s->peek_pos, take);
        s->peek_pos += take;
        if (s->peek_pos == s->peek_len) {
            free(s->peek);
            s->peek = NULL;
            s->peek_pos = s->peek_len = 0;
        }
        return (ssize_t)take;
    }
    if (s->kind == NK_SRV_STREAM_REALITY)
        return nk_srv_reality_stream_read(s, buf, len);
    if (s->kind == NK_SRV_STREAM_ECH)
        return nk_srv_ech_stream_read(s, buf, len);
    if (s->kind == NK_SRV_STREAM_TLS)
        return tls_stream_read(s, buf, len);
    for (;;) {
        ssize_t n = recv(s->fd, buf, len, 0);
        if (n < 0 && errno == EINTR)
            continue;
        return n;
    }
}

int nk_srv_stream_write_all(nk_srv_stream *s, const void *buf, size_t len)
{
    if (!s)
        return -1;
    if (len == 0)
        return 0;
    if (s->kind == NK_SRV_STREAM_TLS)
        return tls_stream_write(s, buf, len);
    pthread_mutex_lock(&s->wlock);
    int rc;
    if (s->kind == NK_SRV_STREAM_REALITY)
        rc = nk_srv_reality_stream_write(s, buf, len);
    else if (s->kind == NK_SRV_STREAM_ECH)
        rc = nk_srv_ech_stream_write(s, buf, len);
    else
        rc = nk_write_all(s->fd, buf, len);
    pthread_mutex_unlock(&s->wlock);
    return rc;
}

int nk_srv_stream_pending(const nk_srv_stream *s)
{
    if (!s)
        return 0;
    if (s->peek && s->peek_pos < s->peek_len)
        return 1;
    if (s->kind == NK_SRV_STREAM_REALITY)
        return nk_srv_reality_stream_pending(s);
    if (s->kind == NK_SRV_STREAM_ECH)
        return nk_srv_ech_stream_pending(s);
    if (s->kind == NK_SRV_STREAM_TLS)
        return tls_stream_pending(s);
    return 0;
}

size_t nk_srv_stream_drain_raw(nk_srv_stream *s, void *buf, size_t len)
{
    if (!s || !buf || !len)
        return 0;
    if (s->kind == NK_SRV_STREAM_REALITY)
        return nk_srv_reality_stream_drain_raw(s, buf, len);
    if (s->kind == NK_SRV_STREAM_ECH)
        return nk_srv_ech_stream_drain_raw(s, buf, len);
    return 0;
}

void nk_srv_stream_shutdown(nk_srv_stream *s)
{
    if (s && s->fd >= 0)
        shutdown(s->fd, SHUT_RDWR);
}

void nk_srv_stream_close(nk_srv_stream *s)
{
    if (!s)
        return;
    if (s->kind == NK_SRV_STREAM_REALITY)
        nk_srv_reality_stream_free(s);
    else if (s->kind == NK_SRV_STREAM_ECH)
        nk_srv_ech_stream_free(s);
    else if (s->kind == NK_SRV_STREAM_TLS)
        tls_stream_free(s);
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
    free(s->peek);
    if (s->wlock_init)
        pthread_mutex_destroy(&s->wlock);
    free(s);
}
