#include "nk_internal.h"
#include "mbed_env.h"

#include <errno.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#if defined(__ANDROID__) && __ANDROID_API__ < 21
#include <mbedtls/platform.h>
#endif
#if defined(__ANDROID__) && (__ANDROID_API__ < 21 || defined(NK_ANDROID_LEGACY_CA))
#include <sys/system_properties.h>
#endif
#ifdef NK_ANDROID_LEGACY_CA
#include "android_ca.h"
#endif
#include <mbedtls/ssl.h>
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
#include <psa/crypto.h>
#if !defined(MBEDTLS_THREADING_C)
#error "TLS 1.3 requires a thread-safe mbedTLS build for parallel XHTTP connections"
#endif
#endif
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

struct nk_tls_impl {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
    int fd;
    const char *alpn[8];
    char alpn_buf[8][32];
    int alpn_count;
};

static mbedtls_entropy_context g_entropy;
static mbedtls_ctr_drbg_context g_ctr_drbg;
static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static int g_seed_ok;

/* Each XHTTP session opens two TLS connections. Keep one read-only copy of
 * the platform roots for the process. User-specified bundles stay per client. */
static pthread_once_t system_ca_once = PTHREAD_ONCE_INIT;
static mbedtls_x509_crt system_ca;
static int system_ca_ready;

static void load_system_ca(void)
{
    static const char *bundles[] = {
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
    };
    mbedtls_x509_crt_init(&system_ca);
    for (size_t i = 0; i < sizeof(bundles) / sizeof(bundles[0]); i++) {
        struct stat st;
        if (stat(bundles[i], &st) != 0)
            continue;
        int rc = S_ISDIR(st.st_mode)
            ? mbedtls_x509_crt_parse_path(&system_ca, bundles[i])
            : mbedtls_x509_crt_parse_file(&system_ca, bundles[i]);
        if (rc == 0 && system_ca.raw.p) {
            system_ca_ready = 1;
            break;
        }
        mbedtls_x509_crt_free(&system_ca);
        mbedtls_x509_crt_init(&system_ca);
    }
#ifdef NK_ANDROID_LEGACY_CA
    /* Both the XHTTP transport and the probe use the shared store. The
     * binary can run on a much newer Android version than its NDK target. */
    char version[PROP_VALUE_MAX];
    if (__system_property_get("ro.build.version.sdk", version) > 0) {
        int sdk = atoi(version);
        if (sdk >= 19 && sdk < 25 &&
            mbedtls_x509_crt_parse_der(&system_ca, legacy_ca, sizeof(legacy_ca)) == 0)
            system_ca_ready = 1;
    }
#endif
}

static void drbg_init(void)
{
#if defined(__ANDROID__) && __ANDROID_API__ < 21 && defined(MBEDTLS_PLATFORM_HAVE_DEV_RANDOM)
    /* On old kernels without getrandom(), /dev/random can stall the entire
     * TUN loop during PSA initialization. Keep the library default at boot
     * and select the kernel CSPRNG for interactive use after Android starts. */
    char boot[PROP_VALUE_MAX];
    if (__system_property_get("sys.boot_completed", boot) > 0 && !strcmp(boot, "1"))
        mbedtls_platform_dev_random = "/dev/urandom";
#endif
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
    /* Upload and download can enter their first handshake simultaneously. */
    if (psa_crypto_init() != PSA_SUCCESS)
        return;
#endif
    mbedtls_entropy_init(&g_entropy);
    mbedtls_ctr_drbg_init(&g_ctr_drbg);
    if (mbedtls_ctr_drbg_seed(&g_ctr_drbg, mbedtls_entropy_func, &g_entropy,
                             (const unsigned char *)"nekocore", 8) == 0)
        g_seed_ok = 1;
}

mbedtls_ctr_drbg_context *nk_mbed_rng(void)
{
    pthread_once(&g_once, drbg_init);
    return g_seed_ok ? &g_ctr_drbg : NULL;
}

mbedtls_x509_crt *nk_mbed_system_ca(void)
{
    pthread_once(&system_ca_once, load_system_ca);
    return system_ca_ready ? &system_ca : NULL;
}

static int bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    int fd = *(int *)ctx;
    for (;;) {
        ssize_t n = send(fd, buf, len, NK_MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return MBEDTLS_ERR_SSL_WANT_WRITE;
            return MBEDTLS_ERR_NET_SEND_FAILED;
        }
        return (int)n;
    }
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    int fd = *(int *)ctx;
    for (;;) {
        ssize_t n = recv(fd, buf, len, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return MBEDTLS_ERR_SSL_WANT_READ;
            return MBEDTLS_ERR_NET_RECV_FAILED;
        }
        if (n == 0)
            return MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
        return (int)n;
    }
}

static void mbed_error(char *err, size_t errlen, const char *what, int rc)
{
    char detail[128];
    mbedtls_strerror(rc, detail, sizeof(detail));
    snprintf(err, errlen, "%s: %s (-0x%04x)", what, detail, -rc);
}

nk_tls_impl *nk_tls_lib_connect(int fd, const nk_tls_cfg *cfg, char *err, size_t errlen)
{
    mbedtls_ctr_drbg_context *rng = nk_mbed_rng();
    if (!rng) {
        snprintf(err, errlen, "mbedtls: cannot seed RNG");
        return NULL;
    }

    nk_tls_impl *t = (nk_tls_impl *)calloc(1, sizeof(*t));
    if (!t) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    t->fd = fd;
    mbedtls_ssl_init(&t->ssl);
    mbedtls_ssl_config_init(&t->conf);
    mbedtls_x509_crt_init(&t->ca);

    int rc = mbedtls_ssl_config_defaults(&t->conf, MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc) {
        mbed_error(err, errlen, "config_defaults", rc);
        goto fail;
    }
    mbedtls_ssl_conf_rng(&t->conf, mbedtls_ctr_drbg_random, rng);
#if defined(MBEDTLS_SSL_VERSION_TLS1_2)
    mbedtls_ssl_conf_min_tls_version(&t->conf, MBEDTLS_SSL_VERSION_TLS1_2);
#else
    mbedtls_ssl_conf_min_version(&t->conf, MBEDTLS_SSL_MAJOR_VERSION_3,
                                MBEDTLS_SSL_MINOR_VERSION_3);
#endif

    if (cfg->verify) {
        mbedtls_ssl_conf_authmode(&t->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        if (cfg->ca_file && *cfg->ca_file) {
            rc = mbedtls_x509_crt_parse_file(&t->ca, cfg->ca_file);
            if (rc) {
                mbed_error(err, errlen, "load CA file", rc);
                goto fail;
            }
            mbedtls_ssl_conf_ca_chain(&t->conf, &t->ca, NULL);
        } else {
            mbedtls_x509_crt *roots = nk_mbed_system_ca();
            if (!roots) {
                snprintf(err, errlen, "mbedtls: no usable CA bundle found");
                goto fail;
            }
            mbedtls_ssl_conf_ca_chain(&t->conf, roots, NULL);
        }
    } else {
        mbedtls_ssl_conf_authmode(&t->conf, MBEDTLS_SSL_VERIFY_NONE);
    }

    if (cfg->alpn && *cfg->alpn) {
        const char *p = cfg->alpn;
        while (*p && t->alpn_count < 7) {
            const char *comma = strchr(p, ',');
            size_t n = comma ? (size_t)(comma - p) : strlen(p);
            if (n >= sizeof(t->alpn_buf[0]))
                n = sizeof(t->alpn_buf[0]) - 1;
            memcpy(t->alpn_buf[t->alpn_count], p, n);
            t->alpn_buf[t->alpn_count][n] = '\0';
            t->alpn[t->alpn_count] = t->alpn_buf[t->alpn_count];
            t->alpn_count++;
            p += n;
            if (*p == ',')
                p++;
        }
        t->alpn[t->alpn_count] = NULL;
        mbedtls_ssl_conf_alpn_protocols(&t->conf, t->alpn);
    }

    rc = mbedtls_ssl_setup(&t->ssl, &t->conf);
    if (rc) {
        mbed_error(err, errlen, "ssl_setup", rc);
        goto fail;
    }
    if (cfg->sni && *cfg->sni) {
        rc = mbedtls_ssl_set_hostname(&t->ssl, cfg->sni);
        if (rc) {
            mbed_error(err, errlen, "set_hostname", rc);
            goto fail;
        }
    }
    mbedtls_ssl_set_bio(&t->ssl, &t->fd, bio_send, bio_recv, NULL);

    for (;;) {
        rc = mbedtls_ssl_handshake(&t->ssl);
        if (rc == 0)
            break;
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE)
            continue;
        uint32_t flags = mbedtls_ssl_get_verify_result(&t->ssl);
        if (rc == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED && flags && flags != UINT32_MAX) {
            char detail[192] = { 0 };
            mbedtls_x509_crt_verify_info(detail, sizeof(detail), "", flags);
            detail[strcspn(detail, "\r\n")] = '\0';
            snprintf(err, errlen, "TLS certificate verification failed (0x%x): %s",
                     (unsigned)flags, detail);
        } else {
            mbed_error(err, errlen, "handshake", rc);
        }
        goto fail;
    }
    return t;

fail:
    mbedtls_ssl_free(&t->ssl);
    mbedtls_ssl_config_free(&t->conf);
    mbedtls_x509_crt_free(&t->ca);
    free(t);
    return NULL;
}

ssize_t nk_tls_lib_read(nk_tls_impl *t, void *buf, size_t len)
{
    if (!t)
        return -1;
    for (;;) {
        int rc = mbedtls_ssl_read(&t->ssl, (unsigned char *)buf, len);
        if (rc > 0)
            return rc;
        if (rc == 0 || rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
            return 0;
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE)
            continue;
        return -1;
    }
}

ssize_t nk_tls_lib_write(nk_tls_impl *t, const void *buf, size_t len)
{
    if (!t)
        return -1;
    for (;;) {
        int rc = mbedtls_ssl_write(&t->ssl, (const unsigned char *)buf, len);
        if (rc > 0)
            return rc;
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE)
            continue;
        return -1;
    }
}

void nk_tls_lib_close(nk_tls_impl *t)
{
    if (!t)
        return;
    mbedtls_ssl_close_notify(&t->ssl);
    mbedtls_ssl_free(&t->ssl);
    mbedtls_ssl_config_free(&t->conf);
    mbedtls_x509_crt_free(&t->ca);
    free(t);
}

const char *nk_tls_lib_backend(void)
{
    return "mbedtls/" MBEDTLS_VERSION_STRING;
}
