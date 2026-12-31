/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

/* TLS dispatch: REALITY (custom TLS 1.3) or the platform TLS library. */

struct nk_tls {
    int is_reality;
    union {
        nk_tls_impl *lib;
        nk_reality *reality;
    } u;
};

nk_tls *nk_tls_connect_ex(int fd, const nk_tls_cfg *cfg, int *ech_retry,
                          char *err, size_t errlen)
{
    if (ech_retry)
        *ech_retry = 0;
    nk_tls *t = (nk_tls *)calloc(1, sizeof(*t));
    if (!t) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    if (cfg->reality_pubkey) {
        t->is_reality = 1;
        t->u.reality = nk_reality_connect(fd, cfg, err, errlen);
        if (!t->u.reality) {
            free(t);
            return NULL;
        }
    } else if (cfg->ech_config && *cfg->ech_config) {
        t->is_reality = 1;
        t->u.reality = nk_tls13_ech_connect(fd, cfg, ech_retry, err, errlen);
        if (!t->u.reality) {
            free(t);
            return NULL;
        }
    } else {
        t->u.lib = nk_tls_lib_connect(fd, cfg, err, errlen);
        if (!t->u.lib) {
            free(t);
            return NULL;
        }
    }
    return t;
}

nk_tls *nk_tls_connect(int fd, const nk_tls_cfg *cfg, char *err, size_t errlen)
{
    return nk_tls_connect_ex(fd, cfg, NULL, err, errlen);
}

ssize_t nk_tls_read(nk_tls *t, void *buf, size_t len)
{
    if (!t)
        return -1;
    return t->is_reality ? nk_reality_read(t->u.reality, buf, len)
                         : nk_tls_lib_read(t->u.lib, buf, len);
}

ssize_t nk_tls_write(nk_tls *t, const void *buf, size_t len)
{
    if (!t)
        return -1;
    return t->is_reality ? nk_reality_write(t->u.reality, buf, len)
                         : nk_tls_lib_write(t->u.lib, buf, len);
}

int nk_tls_pending(const nk_tls *t)
{
    if (!t)
        return 0;
    return t->is_reality ? nk_reality_pending(t->u.reality)
                         : nk_tls_lib_pending(t->u.lib);
}

int nk_tls_is_tls13(const nk_tls *t)
{
    if (!t)
        return 0;
    return t->is_reality ? 1 : nk_tls_lib_is_tls13(t->u.lib);
}

void nk_tls_suppress_close_notify(nk_tls *t)
{
    if (!t || t->is_reality)
        return;
    nk_tls_lib_suppress_close_notify(t->u.lib);
}

size_t nk_tls_drain_raw(nk_tls *t, void *buf, size_t len)
{
    if (!t || !buf || !len)
        return 0;
    return t->is_reality ? nk_reality_drain_raw(t->u.reality, buf, len) : 0;
}

void nk_tls_close(nk_tls *t)
{
    if (!t)
        return;
    if (t->is_reality)
        nk_reality_close(t->u.reality);
    else
        nk_tls_lib_close(t->u.lib);
    free(t);
}

const char *nk_tls_backend(void)
{
    return nk_tls_lib_backend();
}
