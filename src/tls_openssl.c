#include "nk_internal.h"

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <unistd.h>

struct nk_tls_impl {
    SSL *ssl;
    SSL_CTX *ctx;
    int owns_ctx;
};

static pthread_once_t g_ssl_ctx_once = PTHREAD_ONCE_INIT;
static SSL_CTX *g_shared_ctx;

static void init_shared_ctx(void)
{
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx)
        return;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY);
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
    if (!cfg->ca_file || !*cfg->ca_file) {
        pthread_once(&g_ssl_ctx_once, init_shared_ctx);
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
    SSL_set_fd(t->ssl, fd);
    if (cfg->sni && *cfg->sni)
        SSL_set_tlsext_host_name(t->ssl, cfg->sni);
    if (cfg->verify && cfg->sni && *cfg->sni) {
        X509_VERIFY_PARAM *param = SSL_get0_param(t->ssl);
        X509_VERIFY_PARAM_set1_host(param, cfg->sni, 0);
    }

    if (SSL_connect(t->ssl) != 1) {
        tls_error(err, errlen, "handshake");
        goto fail;
    }
    return t;

fail:
    if (t->ssl)
        SSL_free(t->ssl);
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
