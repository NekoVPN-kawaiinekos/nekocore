/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

struct nk_tls_impl {
    SSL *ssl;
    SSL_CTX *ctx;
    int owns_ctx;
    int fd;
    const nk_tcp_frag_spec *frag;
    nk_tcp_frag_state frag_st;
    char cache_key[320];
};

static BIO_METHOD *g_frag_bio_meth;

static int ossl_frag_write(BIO *b, const char *buf, int len)
{
    nk_tls_impl *t = (nk_tls_impl *)BIO_get_data(b);
    if (!t || len <= 0)
        return 0;
    BIO_clear_retry_flags(b);
    ssize_t n = nk_tcp_frag_write(t->fd, &t->frag_st, t->frag, buf, (size_t)len);
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            BIO_set_retry_write(b);
        return -1;
    }
    return (int)n;
}

static int ossl_frag_read(BIO *b, char *buf, int len)
{
    nk_tls_impl *t = (nk_tls_impl *)BIO_get_data(b);
    if (!t || len <= 0)
        return 0;
    BIO_clear_retry_flags(b);
    ssize_t n = recv(t->fd, buf, (size_t)len, 0);
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            BIO_set_retry_read(b);
        return -1;
    }
    return (int)n;
}

static long ossl_frag_ctrl(BIO *b, int cmd, long num, void *ptr)
{
    (void)b;
    (void)num;
    (void)ptr;
    if (cmd == BIO_CTRL_FLUSH)
        return 1;
    return 0;
}

static BIO_METHOD *frag_bio_method(void)
{
    if (!g_frag_bio_meth) {
        BIO_METHOD *m = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "nk_frag");
        if (m) {
            BIO_meth_set_write(m, ossl_frag_write);
            BIO_meth_set_read(m, ossl_frag_read);
            BIO_meth_set_ctrl(m, ossl_frag_ctrl);
            g_frag_bio_meth = m;
        }
    }
    return g_frag_bio_meth;
}

#define NK_SESS_CACHE_CAP 8
#define NK_SESS_PER_KEY 4

typedef struct {
    char key[320];
    SSL_SESSION *sess;
    uint64_t stamp;
} ossl_sess_slot;

static pthread_mutex_t g_sess_lock = PTHREAD_MUTEX_INITIALIZER;
static ossl_sess_slot g_sess_cache[NK_SESS_CACHE_CAP];
static uint64_t g_sess_seq;

static pthread_once_t g_ssl_ctx_once = PTHREAD_ONCE_INIT;
static SSL_CTX *g_shared_ctx;
static int g_ssl_ex_idx = -1;

static SSL_SESSION *sess_cache_pop(const char *key)
{
    if (!key || !*key)
        return NULL;
    SSL_SESSION *found = NULL;
    pthread_mutex_lock(&g_sess_lock);
    int best = -1;
    for (int i = 0; i < NK_SESS_CACHE_CAP; i++) {
        if (g_sess_cache[i].sess && !strcmp(g_sess_cache[i].key, key)) {
            if (best < 0 || g_sess_cache[i].stamp > g_sess_cache[best].stamp)
                best = i;
        }
    }
    if (best >= 0) {
        found = g_sess_cache[best].sess;
        g_sess_cache[best].sess = NULL;
        g_sess_cache[best].key[0] = '\0';
        g_sess_cache[best].stamp = 0;
    }
    pthread_mutex_unlock(&g_sess_lock);
    return found;
}

static int on_new_session(SSL *ssl, SSL_SESSION *sess)
{
    if (g_ssl_ex_idx < 0 || !sess)
        return 0;
    nk_tls_impl *t = (nk_tls_impl *)SSL_get_ex_data(ssl, g_ssl_ex_idx);
    if (!t || !t->cache_key[0])
        return 0;
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
    if (!SSL_SESSION_is_resumable(sess))
        return 0;
#endif
    pthread_mutex_lock(&g_sess_lock);
    int empty = -1, oldest = 0, oldest_same = -1, same_count = 0;
    for (int i = 0; i < NK_SESS_CACHE_CAP; i++) {
        if (!g_sess_cache[i].sess) {
            if (empty < 0)
                empty = i;
            continue;
        }
        if (g_sess_cache[i].stamp < g_sess_cache[oldest].stamp)
            oldest = i;
        if (!strcmp(g_sess_cache[i].key, t->cache_key)) {
            same_count++;
            if (oldest_same < 0 || g_sess_cache[i].stamp < g_sess_cache[oldest_same].stamp)
                oldest_same = i;
        }
    }
    int slot = same_count >= NK_SESS_PER_KEY ? oldest_same : (empty >= 0 ? empty : oldest);
    SSL_SESSION *evict = g_sess_cache[slot].sess;
    snprintf(g_sess_cache[slot].key, sizeof(g_sess_cache[slot].key), "%s", t->cache_key);
    g_sess_cache[slot].sess = sess;
    g_sess_cache[slot].stamp = ++g_sess_seq;
    pthread_mutex_unlock(&g_sess_lock);
    if (evict)
        SSL_SESSION_free(evict);
    return 1; /* ownership transferred to cache */
}

static void configure_session_cache(SSL_CTX *ctx)
{
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    SSL_CTX_sess_set_new_cb(ctx, on_new_session);
}

static void init_shared_ctx(void)
{
    g_ssl_ex_idx = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
        return;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY);
    configure_session_cache(ctx);
    if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
        SSL_CTX_free(ctx);
        return;
    }
    g_shared_ctx = ctx;
}

static void tls_error(char *err, size_t errlen, const char *what)
{
    unsigned long e = ERR_get_error();
    if (e)
        snprintf(err, errlen, "%s: %s", what, ERR_error_string(e, NULL));
    else
        snprintf(err, errlen, "%s: TLS error", what);
}

nk_tls_impl *nk_tls_lib_connect(int fd, const nk_tls_cfg *cfg, char *err, size_t errlen)
{
    nk_tls_impl *t = (nk_tls_impl *)calloc(1, sizeof(*t));
    if (!t) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    pthread_once(&g_ssl_ctx_once, init_shared_ctx);
    if (!cfg->ca_file || !*cfg->ca_file) {
        if (g_shared_ctx) {
            t->ctx = g_shared_ctx;
            t->owns_ctx = 0;
        }
    }
    if (!t->ctx) {
        t->ctx = SSL_CTX_new(TLS_client_method());
        if (!t->ctx) {
            tls_error(err, errlen, "SSL_CTX_new");
            free(t);
            return NULL;
        }
        t->owns_ctx = 1;
        SSL_CTX_set_min_proto_version(t->ctx, TLS1_2_VERSION);
        SSL_CTX_set_mode(t->ctx, SSL_MODE_AUTO_RETRY);
        configure_session_cache(t->ctx);
        if (cfg->verify) {
            if (cfg->ca_file && *cfg->ca_file) {
                if (SSL_CTX_load_verify_locations(t->ctx, cfg->ca_file, NULL) != 1) {
                    tls_error(err, errlen, "load CA file");
                    goto fail;
                }
            } else if (SSL_CTX_set_default_verify_paths(t->ctx) != 1) {
                tls_error(err, errlen, "default CA paths");
                goto fail;
            }
        }
    }

    t->ssl = SSL_new(t->ctx);
    if (!t->ssl) {
        tls_error(err, errlen, "SSL_new");
        goto fail;
    }
    SSL_set_verify(t->ssl, cfg->verify ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, NULL);
    if (cfg->max_tls12)
        SSL_set_max_proto_version(t->ssl, TLS1_2_VERSION);
    if (cfg->alpn && *cfg->alpn) {
        unsigned char wire[256];
        size_t o = 0;
        const char *p = cfg->alpn;
        while (*p && o + 1 < sizeof(wire)) {
            const char *comma = strchr(p, ',');
            size_t n = comma ? (size_t)(comma - p) : strlen(p);
            if (n > 255 || o + 1 + n > sizeof(wire))
                break;
            wire[o++] = (unsigned char)n;
            memcpy(wire + o, p, n);
            o += n;
            p += n;
            if (*p == ',')
                p++;
        }
        SSL_set_alpn_protos(t->ssl, wire, (unsigned)o);
    }
    t->fd = fd;
    t->frag = cfg->tcp_frag;
    if (t->frag && t->frag->enabled) {
        BIO_METHOD *bm = frag_bio_method();
        BIO *bio = bm ? BIO_new(bm) : NULL;
        if (!bio) {
            tls_error(err, errlen, "BIO_new");
            goto fail;
        }
        BIO_set_data(bio, t);
        BIO_set_init(bio, 1);
        SSL_set_bio(t->ssl, bio, bio);
    } else {
        SSL_set_fd(t->ssl, fd);
    }
    if (cfg->sni && *cfg->sni)
        SSL_set_tlsext_host_name(t->ssl, cfg->sni);
    if (cfg->verify && cfg->sni && *cfg->sni) {
        X509_VERIFY_PARAM *param = SSL_get0_param(t->ssl);
        X509_VERIFY_PARAM_set1_host(param, cfg->sni, 0);
    }
    if (cfg->sni && *cfg->sni && g_ssl_ex_idx >= 0) {
        snprintf(t->cache_key, sizeof(t->cache_key), "%d|%s|%s|%s", cfg->verify ? 1 : 0, cfg->sni,
                 cfg->alpn ? cfg->alpn : "", cfg->ca_file ? cfg->ca_file : "");
        SSL_set_ex_data(t->ssl, g_ssl_ex_idx, t);
        SSL_SESSION *cached = sess_cache_pop(t->cache_key);
        if (cached) {
            SSL_set_session(t->ssl, cached);
            SSL_SESSION_free(cached);
        }
    }

    if (SSL_connect(t->ssl) != 1) {
        tls_error(err, errlen, "handshake");
        goto fail;
    }
    return t;

fail:
    if (t->ssl) {
        if (g_ssl_ex_idx >= 0)
            SSL_set_ex_data(t->ssl, g_ssl_ex_idx, NULL);
        SSL_free(t->ssl);
    }
    if (t->owns_ctx && t->ctx)
        SSL_CTX_free(t->ctx);
    free(t);
    return NULL;
}

ssize_t nk_tls_lib_read(nk_tls_impl *t, void *buf, size_t len)
{
    if (!t)
        return -1;
    for (;;) {
        int n = SSL_read(t->ssl, buf, (int)len);
        if (n > 0)
            return n;
        int e = SSL_get_error(t->ssl, n);
        if (e == SSL_ERROR_ZERO_RETURN)
            return 0;
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
            continue;
        return -1;
    }
}

ssize_t nk_tls_lib_write(nk_tls_impl *t, const void *buf, size_t len)
{
    if (!t)
        return -1;
    for (;;) {
        int n = SSL_write(t->ssl, buf, (int)len);
        if (n > 0)
            return n;
        int e = SSL_get_error(t->ssl, n);
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE)
            continue;
        return -1;
    }
}

void nk_tls_lib_close(nk_tls_impl *t)
{
    if (!t)
        return;
    if (t->ssl) {
        if (g_ssl_ex_idx >= 0)
            SSL_set_ex_data(t->ssl, g_ssl_ex_idx, NULL);
        SSL_shutdown(t->ssl);
        SSL_free(t->ssl);
    }
    if (t->owns_ctx && t->ctx)
        SSL_CTX_free(t->ctx);
    free(t);
}

const char *nk_tls_lib_backend(void)
{
    return "openssl/" OPENSSL_VERSION_TEXT;
}
