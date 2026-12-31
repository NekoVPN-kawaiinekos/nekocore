/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <limits.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

struct nk_tls_impl {
    SSL *ssl;
    SSL_CTX *ctx;
    int owns_ctx;
    int fd;
    int handshake_done;
    pthread_mutex_t io_lock;
    pthread_cond_t write_cond;
    int io_lock_init;
    int write_pending;
    int exact_records;
    int suppress_close_notify;
    uint8_t rec_hdr[5];
    size_t rec_hdr_pos;
    size_t rec_rem;
    const nk_tcp_frag_spec *frag;
    nk_tcp_frag_state frag_st;
    char cache_key[65]; /* SHA-256 hex digest of (verify, sni, alpn, ca_file) */
};

static BIO_METHOD *g_frag_bio_meth;

static int ossl_frag_write(BIO *b, const char *buf, int len)
{
    nk_tls_impl *t = (nk_tls_impl *)BIO_get_data(b);
    if (!t || len <= 0)
        return 0;
    BIO_clear_retry_flags(b);
    ssize_t n;
    if (t->handshake_done && (!t->frag || t->frag->tlshello))
        n = send(t->fd, buf, (size_t)len, NK_MSG_NOSIGNAL);
    else
        n = nk_tcp_frag_write(t->fd, &t->frag_st, t->frag, buf, (size_t)len);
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
    size_t want = (size_t)len;
    int reading_hdr = 0;
    if (t->exact_records) {
        if (t->rec_rem == 0) {
            reading_hdr = 1;
            size_t need = 5u - t->rec_hdr_pos;
            if (want > need)
                want = need;
        } else if (want > t->rec_rem) {
            want = t->rec_rem;
        }
    }
    ssize_t n = recv(t->fd, buf, want, 0);
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
            BIO_set_retry_read(b);
        return -1;
    }
    if (n > 0 && t->exact_records) {
        if (reading_hdr) {
            memcpy(t->rec_hdr + t->rec_hdr_pos, buf, (size_t)n);
            t->rec_hdr_pos += (size_t)n;
            if (t->rec_hdr_pos == 5u) {
                t->rec_rem = ((size_t)t->rec_hdr[3] << 8) | t->rec_hdr[4];
                t->rec_hdr_pos = 0;
            }
        } else {
            t->rec_rem -= (size_t)n;
        }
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
    return g_frag_bio_meth;
}

#define NK_SESS_CACHE_CAP 8
#define NK_SESS_PER_KEY 4

typedef struct {
    char key[65];
    SSL_SESSION *sess;
    uint64_t stamp;
} ossl_sess_slot;

static void make_cache_key(char out[65], const nk_tls_cfg *cfg)
{
    out[0] = '\0';
    if (!cfg->verify || !cfg->sni || !*cfg->sni)
        return;
    const char *sni = cfg->sni;
    const char *alpn = cfg->alpn ? cfg->alpn : "";
    const char *ca = cfg->ca_file ? cfg->ca_file : "";
    size_t sl = strlen(sni), al = strlen(alpn), cl = strlen(ca);
    size_t total = 2 + 1 + sl + 1 + al + 1 + cl;
    uint8_t stack_buf[512];
    uint8_t *buf = total <= sizeof(stack_buf) ? stack_buf : (uint8_t *)malloc(total);
    if (!buf)
        return;
    size_t o = 0;
    buf[o++] = '1';
    buf[o++] = cfg->max_tls12 ? '2' : '3';
    buf[o++] = '\0';
    memcpy(buf + o, sni, sl);
    o += sl;
    buf[o++] = '\0';
    memcpy(buf + o, alpn, al);
    o += al;
    buf[o++] = '\0';
    memcpy(buf + o, ca, cl);
    o += cl;
    uint8_t digest[32];
    int ok = nk_sha256(buf, o, digest) == 0;
    if (buf != stack_buf)
        free(buf);
    if (!ok)
        return;
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 15];
    }
    out[64] = '\0';
}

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

static void configure_client_ciphers(SSL_CTX *ctx)
{
    if (nk_prefer_aes()) {
        (void)SSL_CTX_set_ciphersuites(
            ctx,
            "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384");
        (void)SSL_CTX_set_cipher_list(
            ctx,
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384");
    } else {
        (void)SSL_CTX_set_ciphersuites(
            ctx,
            "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384");
        (void)SSL_CTX_set_cipher_list(
            ctx,
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384");
    }
}

static void init_shared_ctx(void)
{
    g_ssl_ex_idx = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    BIO_METHOD *m = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "nk_frag");
    if (m) {
        BIO_meth_set_write(m, ossl_frag_write);
        BIO_meth_set_read(m, ossl_frag_read);
        BIO_meth_set_ctrl(m, ossl_frag_ctrl);
        g_frag_bio_meth = m;
    }
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
        return;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY | SSL_MODE_ENABLE_PARTIAL_WRITE |
                              SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    configure_client_ciphers(ctx);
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
    if (e) {
        char ebuf[128];
        ERR_error_string_n(e, ebuf, sizeof(ebuf));
        snprintf(err, errlen, "%s: %s", what, ebuf);
    } else {
        snprintf(err, errlen, "%s: TLS error", what);
    }
}

static int tls_poll_wait(int fd, short events)
{
    struct timeval tv;
    socklen_t tvlen = sizeof(tv);
    int opt = (events & POLLOUT) ? SO_SNDTIMEO : SO_RCVTIMEO;
    int timeout_ms = -1;
    if (getsockopt(fd, SOL_SOCKET, opt, &tv, &tvlen) == 0 &&
        (tv.tv_sec > 0 || tv.tv_usec > 0)) {
        int64_t ms = (int64_t)tv.tv_sec * 1000 + (tv.tv_usec + 999) / 1000;
        timeout_ms = ms > INT_MAX ? INT_MAX : (int)ms;
    }
    struct pollfd pfd = { fd, events, 0 };
    for (;;) {
        int r = poll(&pfd, 1, timeout_ms);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        return 0;
    }
}

nk_tls_impl *nk_tls_lib_connect(int fd, const nk_tls_cfg *cfg, char *err, size_t errlen)
{
    if (cfg->verify && (!cfg->sni || !*cfg->sni)) {
        snprintf(err, errlen, "tls: verification requires a server hostname");
        return NULL;
    }
    nk_tls_impl *t = (nk_tls_impl *)calloc(1, sizeof(*t));
    if (!t) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    if (pthread_mutex_init(&t->io_lock, NULL) != 0) {
        free(t);
        snprintf(err, errlen, "tls: mutex init failed");
        return NULL;
    }
    if (pthread_cond_init(&t->write_cond, NULL) != 0) {
        pthread_mutex_destroy(&t->io_lock);
        free(t);
        snprintf(err, errlen, "tls: cond init failed");
        return NULL;
    }
    t->io_lock_init = 1;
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
        SSL_CTX_set_mode(t->ctx, SSL_MODE_AUTO_RETRY | SSL_MODE_ENABLE_PARTIAL_WRITE |
                                     SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
        configure_client_ciphers(t->ctx);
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
            if (n > 0 && n <= 255 && o + 1 + n <= sizeof(wire)) {
                wire[o++] = (unsigned char)n;
                memcpy(wire + o, p, n);
                o += n;
            }
            p = comma ? comma + 1 : p + strlen(p);
        }
        if (o > 0)
            SSL_set_alpn_protos(t->ssl, wire, (unsigned)o);
    }
    t->fd = fd;
    t->exact_records = cfg->exact_records ? 1 : 0;
    t->frag = cfg->tcp_frag;
    if ((t->frag && t->frag->enabled) || t->exact_records) {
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
#if defined(__linux__) && defined(SSL_OP_ENABLE_KTLS)
        /* OpenSSL owns the record sequence, rekeying and userspace fallback. */
        const char *ktls = getenv("NEKOCORE_KTLS");
        if (ktls && !strcmp(ktls, "1"))
            SSL_set_options(t->ssl, SSL_OP_ENABLE_KTLS);
#endif
        SSL_set_fd(t->ssl, fd);
    }
    int is_ip = cfg->sni && *cfg->sni && nk_ip_is_literal(cfg->sni);
    if (cfg->sni && *cfg->sni && !is_ip)
        SSL_set_tlsext_host_name(t->ssl, cfg->sni);
    if (cfg->verify) {
        X509_VERIFY_PARAM *param = SSL_get0_param(t->ssl);
        int ok = is_ip ? X509_VERIFY_PARAM_set1_ip_asc(param, cfg->sni)
                       : X509_VERIFY_PARAM_set1_host(param, cfg->sni, 0);
        if (ok != 1) {
            tls_error(err, errlen, "set verify target");
            goto fail;
        }
    }
    if (cfg->verify && cfg->sni && *cfg->sni && g_ssl_ex_idx >= 0) {
        make_cache_key(t->cache_key, cfg);
        if (t->cache_key[0]) {
            SSL_set_ex_data(t->ssl, g_ssl_ex_idx, t);
            SSL_SESSION *cached = sess_cache_pop(t->cache_key);
            if (cached) {
                SSL_set_session(t->ssl, cached);
                SSL_SESSION_free(cached);
            }
        }
    }

    ERR_clear_error();
    for (;;) {
        int rc = SSL_connect(t->ssl);
        if (rc == 1)
            break;
        int e = SSL_get_error(t->ssl, rc);
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
            if (tls_poll_wait(t->fd, e == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN) != 0) {
                snprintf(err, errlen, "handshake: timeout or I/O error");
                goto fail;
            }
            continue;
        }
        tls_error(err, errlen, "handshake");
        goto fail;
    }
    t->handshake_done = 1;
    if (nk_set_nonblock(t->fd, 1) != 0) {
        snprintf(err, errlen, "tls: cannot set nonblock");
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
    if (t->io_lock_init) {
        pthread_cond_destroy(&t->write_cond);
        pthread_mutex_destroy(&t->io_lock);
    }
    free(t);
    return NULL;
}

ssize_t nk_tls_lib_read(nk_tls_impl *t, void *buf, size_t len)
{
    if (!t)
        return -1;
    if (len == 0)
        return 0;
    int chunk = len > (size_t)INT_MAX ? INT_MAX : (int)len;
    for (;;) {
        pthread_mutex_lock(&t->io_lock);
        while (t->write_pending)
            pthread_cond_wait(&t->write_cond, &t->io_lock);
        ERR_clear_error();
        int n = SSL_read(t->ssl, buf, chunk);
        if (n > 0) {
            pthread_mutex_unlock(&t->io_lock);
            return n;
        }
        int e = SSL_get_error(t->ssl, n);
        pthread_mutex_unlock(&t->io_lock);
        if (e == SSL_ERROR_ZERO_RETURN)
            return 0;
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
            if (tls_poll_wait(t->fd, e == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN) != 0)
                return -1;
            continue;
        }
        return -1;
    }
}

ssize_t nk_tls_lib_write(nk_tls_impl *t, const void *buf, size_t len)
{
    if (!t)
        return -1;
    if (len == 0)
        return 0;
    int chunk = len > (size_t)INT_MAX ? INT_MAX : (int)len;
    int pending = 0;
    for (;;) {
        pthread_mutex_lock(&t->io_lock);
        ERR_clear_error();
        int n = SSL_write(t->ssl, buf, chunk);
        if (n > 0) {
            if (pending) {
                t->write_pending = 0;
                pthread_cond_broadcast(&t->write_cond);
            }
            pthread_mutex_unlock(&t->io_lock);
            return n;
        }
        int e = SSL_get_error(t->ssl, n);
        if (e == SSL_ERROR_WANT_WRITE) {
            if (!pending) {
                t->write_pending = 1;
                pending = 1;
            }
            pthread_mutex_unlock(&t->io_lock);
            if (tls_poll_wait(t->fd, POLLOUT) != 0) {
                pthread_mutex_lock(&t->io_lock);
                t->write_pending = 0;
                pthread_cond_broadcast(&t->write_cond);
                pthread_mutex_unlock(&t->io_lock);
                return -1;
            }
            continue;
        }
        if (e == SSL_ERROR_WANT_READ) {
            pthread_mutex_unlock(&t->io_lock);
            if (tls_poll_wait(t->fd, POLLIN) != 0) {
                if (pending) {
                    pthread_mutex_lock(&t->io_lock);
                    t->write_pending = 0;
                    pthread_cond_broadcast(&t->write_cond);
                    pthread_mutex_unlock(&t->io_lock);
                }
                return -1;
            }
            continue;
        }
        if (pending) {
            t->write_pending = 0;
            pthread_cond_broadcast(&t->write_cond);
        }
        pthread_mutex_unlock(&t->io_lock);
        return -1;
    }
}

int nk_tls_lib_pending(const nk_tls_impl *t)
{
    if (!t || !t->ssl)
        return 0;
    nk_tls_impl *mt = (nk_tls_impl *)t;
    pthread_mutex_lock(&mt->io_lock);
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
    int has = SSL_has_pending(mt->ssl) > 0;
#else
    int has = SSL_pending(mt->ssl) > 0;
#endif
    pthread_mutex_unlock(&mt->io_lock);
    return has;
}

int nk_tls_lib_is_tls13(const nk_tls_impl *t)
{
    if (!t || !t->ssl)
        return 0;
#ifdef TLS1_3_VERSION
    return SSL_version(t->ssl) == TLS1_3_VERSION;
#else
    return 0;
#endif
}

void nk_tls_lib_suppress_close_notify(nk_tls_impl *t)
{
    if (!t)
        return;
    pthread_mutex_lock(&t->io_lock);
    t->suppress_close_notify = 1;
    pthread_mutex_unlock(&t->io_lock);
}

void nk_tls_lib_close(nk_tls_impl *t)
{
    if (!t)
        return;
    pthread_mutex_lock(&t->io_lock);
    if (t->ssl) {
        if (g_ssl_ex_idx >= 0)
            SSL_set_ex_data(t->ssl, g_ssl_ex_idx, NULL);
        if (!t->suppress_close_notify)
            SSL_shutdown(t->ssl);
        SSL_free(t->ssl);
        t->ssl = NULL;
    }
    pthread_mutex_unlock(&t->io_lock);
    if (t->owns_ctx && t->ctx)
        SSL_CTX_free(t->ctx);
    pthread_cond_destroy(&t->write_cond);
    pthread_mutex_destroy(&t->io_lock);
    free(t);
}

const char *nk_tls_lib_backend(void)
{
    return "openssl/" OPENSSL_VERSION_TEXT;
}

int nk_x509_verify_chain_and_sig(const uint8_t **certs, const size_t *cert_lens, size_t ncerts,
                                 const char *sni, const char *ca_file, int verify,
                                 uint16_t sig_alg, const uint8_t *msg, size_t msg_len,
                                 const uint8_t *sig, size_t sig_len, char *err, size_t errlen)
{
    if (!certs || !cert_lens || ncerts == 0 || !msg || !sig) {
        snprintf(err, errlen, "tls13: missing certificate or signature");
        return -1;
    }

    int rc = -1;
    X509 *leaf = NULL;
    STACK_OF(X509) *untrusted = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *sctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *mctx = NULL;

    const unsigned char *p = certs[0];
    leaf = d2i_X509(NULL, &p, (long)cert_lens[0]);
    if (!leaf) {
        snprintf(err, errlen, "tls13: cannot parse leaf certificate");
        goto done;
    }

    if (verify) {
        store = X509_STORE_new();
        if (!store) {
            snprintf(err, errlen, "tls13: out of memory");
            goto done;
        }
        if (ca_file && *ca_file) {
            if (X509_STORE_load_locations(store, ca_file, NULL) != 1) {
                snprintf(err, errlen, "tls13: cannot load CA file %s", ca_file);
                goto done;
            }
        } else if (X509_STORE_set_default_paths(store) != 1) {
            snprintf(err, errlen, "tls13: cannot load system CA store");
            goto done;
        }
        untrusted = sk_X509_new_null();
        if (!untrusted) {
            snprintf(err, errlen, "tls13: out of memory");
            goto done;
        }
        for (size_t i = 1; i < ncerts; i++) {
            const unsigned char *cp = certs[i];
            X509 *ic = d2i_X509(NULL, &cp, (long)cert_lens[i]);
            if (!ic || !sk_X509_push(untrusted, ic)) {
                X509_free(ic);
                snprintf(err, errlen, "tls13: cannot parse intermediate certificate");
                goto done;
            }
        }
        sctx = X509_STORE_CTX_new();
        if (!sctx || X509_STORE_CTX_init(sctx, store, leaf, untrusted) != 1) {
            snprintf(err, errlen, "tls13: X509_STORE_CTX init failed");
            goto done;
        }
        X509_STORE_CTX_set_purpose(sctx, X509_PURPOSE_SSL_SERVER);
        if (sni && *sni) {
            X509_VERIFY_PARAM *param = X509_STORE_CTX_get0_param(sctx);
            int hok = nk_ip_is_literal(sni)
                          ? X509_VERIFY_PARAM_set1_ip_asc(param, sni)
                          : X509_VERIFY_PARAM_set1_host(param, sni, strlen(sni));
            if (hok != 1) {
                snprintf(err, errlen, "tls13: cannot configure hostname check");
                goto done;
            }
        }
        if (X509_verify_cert(sctx) != 1) {
            int verr = X509_STORE_CTX_get_error(sctx);
            snprintf(err, errlen, "tls13: certificate verify failed (%s)",
                     X509_verify_cert_error_string(verr));
            goto done;
        }
    }

    pkey = X509_get_pubkey(leaf);
    if (!pkey) {
        snprintf(err, errlen, "tls13: certificate has no public key");
        goto done;
    }
    mctx = EVP_MD_CTX_new();
    if (!mctx) {
        snprintf(err, errlen, "tls13: out of memory");
        goto done;
    }

    if (sig_alg == 0x0807) { /* ed25519 */
        if (EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pkey) != 1 ||
            EVP_DigestVerify(mctx, sig, sig_len, msg, msg_len) != 1) {
            snprintf(err, errlen, "tls13: Ed25519 CertificateVerify failed");
            goto done;
        }
    } else if (sig_alg == 0x0403 || sig_alg == 0x0503) { /* ECDSA P-256 / P-384 */
        const EVP_MD *md = sig_alg == 0x0403 ? EVP_sha256() : EVP_sha384();
        int want_bits = sig_alg == 0x0403 ? 256 : 384;
        if (EVP_PKEY_base_id(pkey) != EVP_PKEY_EC || EVP_PKEY_bits(pkey) != want_bits ||
            EVP_DigestVerifyInit(mctx, NULL, md, NULL, pkey) != 1 ||
            EVP_DigestVerify(mctx, sig, sig_len, msg, msg_len) != 1) {
            snprintf(err, errlen, "tls13: ECDSA CertificateVerify failed (0x%04x)", sig_alg);
            goto done;
        }
    } else if (sig_alg == 0x0804 || sig_alg == 0x0805 || sig_alg == 0x0806) { /* RSA-PSS */
        const EVP_MD *md = sig_alg == 0x0804 ? EVP_sha256()
                         : sig_alg == 0x0805 ? EVP_sha384()
                                             : EVP_sha512();
        EVP_PKEY_CTX *pctx = NULL;
        if (EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA ||
            EVP_DigestVerifyInit(mctx, &pctx, md, NULL, pkey) != 1 ||
            EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0 ||
            EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) <= 0 ||
            EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md) <= 0 ||
            EVP_DigestVerify(mctx, sig, sig_len, msg, msg_len) != 1) {
            snprintf(err, errlen, "tls13: RSA-PSS CertificateVerify failed (0x%04x)", sig_alg);
            goto done;
        }
    } else {
        snprintf(err, errlen, "tls13: unsupported CertificateVerify scheme 0x%04x", sig_alg);
        goto done;
    }

    rc = 0;

done:
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    X509_STORE_CTX_free(sctx);
    X509_STORE_free(store);
    sk_X509_pop_free(untrusted, X509_free);
    X509_free(leaf);
    return rc;
}
