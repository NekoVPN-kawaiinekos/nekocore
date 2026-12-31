/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"
#include "mbed_env.h"

#include <errno.h>
#include <limits.h>
#include <mbedtls/ecp.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/md.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/oid.h>
#include <mbedtls/pk.h>
#if (defined(__ANDROID__) && __ANDROID_API__ < 21) || defined(NK_ANDROID_MUSL)
#include <mbedtls/platform.h>
#endif
#if defined(__ANDROID__) && (__ANDROID_API__ < 21 || defined(NK_ANDROID_LEGACY_CA))
#include <sys/system_properties.h>
#endif
#ifdef NK_ANDROID_LEGACY_CA
#include "android_ca.h"
#endif
#include <mbedtls/ssl.h>
#include <mbedtls/version.h>
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
#include <psa/crypto.h>
#endif
#if !defined(MBEDTLS_THREADING_C)
#error "nekocore requires a thread-safe mbedTLS build (MBEDTLS_THREADING_C)"
#endif
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

/* mbedTLS borrows the array. Preserve every enabled fallback and its order. */
static pthread_once_t suites_once = PTHREAD_ONCE_INIT;
static int suites[256];

static void order_suites(void)
{
    const int *defaults = mbedtls_ssl_list_ciphersuites();
    int aes = nk_prefer_aes();
    int preferred[] = {
        aes ? MBEDTLS_TLS1_3_AES_128_GCM_SHA256 : MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256,
        aes ? MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            : MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        aes ? MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            : MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
    };
    size_t count = 0;
    while (defaults[count]) {
        if (count + 1 >= sizeof(suites) / sizeof(*suites))
            return;
        ++count;
    }
    memcpy(suites, defaults, count * sizeof(*suites));
    size_t front = 0;
    for (size_t i = 0; i < sizeof(preferred) / sizeof(*preferred); ++i) {
        for (size_t j = front; j < count; ++j) {
            if (suites[j] == preferred[i]) {
                memmove(suites + front + 1, suites + front, (j - front) * sizeof(*suites));
                suites[front++] = preferred[i];
                break;
            }
        }
    }
}

struct nk_tls_impl {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt ca;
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
    const char *alpn[8];
    char alpn_buf[8][32];
    int alpn_count;
    char cache_key[65];
};

#if defined(MBEDTLS_SSL_SESSION_TICKETS)
#define NK_SESS_CACHE_CAP 8
#define NK_SESS_PER_KEY 4

typedef struct {
    char key[65];
    mbedtls_ssl_session *sess;
    uint64_t stamp;
} mbed_sess_slot;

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
static mbed_sess_slot g_sess_cache[NK_SESS_CACHE_CAP];
static uint64_t g_sess_seq;

static mbedtls_ssl_session *sess_cache_pop(const char *key)
{
    if (!key || !*key)
        return NULL;
    mbedtls_ssl_session *found = NULL;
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

static void sess_cache_put(const char *key, mbedtls_ssl_session *sess)
{
    if (!key || !*key || !sess) {
        if (sess) {
            mbedtls_ssl_session_free(sess);
            free(sess);
        }
        return;
    }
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
        if (!strcmp(g_sess_cache[i].key, key)) {
            same_count++;
            if (oldest_same < 0 || g_sess_cache[i].stamp < g_sess_cache[oldest_same].stamp)
                oldest_same = i;
        }
    }
    int slot = same_count >= NK_SESS_PER_KEY ? oldest_same : (empty >= 0 ? empty : oldest);
    mbedtls_ssl_session *evict = g_sess_cache[slot].sess;
    snprintf(g_sess_cache[slot].key, sizeof(g_sess_cache[slot].key), "%s", key);
    g_sess_cache[slot].sess = sess;
    g_sess_cache[slot].stamp = ++g_sess_seq;
    pthread_mutex_unlock(&g_sess_lock);
    if (evict) {
        mbedtls_ssl_session_free(evict);
        free(evict);
    }
}

static void save_session(nk_tls_impl *t)
{
    if (!t->cache_key[0])
        return;
    mbedtls_ssl_session *sess = (mbedtls_ssl_session *)calloc(1, sizeof(*sess));
    if (!sess)
        return;
    mbedtls_ssl_session_init(sess);
    if (mbedtls_ssl_get_session(&t->ssl, sess) == 0) {
        sess_cache_put(t->cache_key, sess);
    } else {
        mbedtls_ssl_session_free(sess);
        free(sess);
    }
}
#endif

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
        if (rc >= 0 && system_ca.raw.p) {
            system_ca_ready = 1;
            break;
        }
        mbedtls_x509_crt_free(&system_ca);
        mbedtls_x509_crt_init(&system_ca);
    }
#ifdef NK_ANDROID_LEGACY_CA
#ifdef NK_ANDROID_MUSL
    /* Static musl builds lack Bionic's __system_property_get; inspect
     * /system/build.prop so newer Android versions do not trust legacy_ca. */
    {
        int sdk = 0;
        FILE *fp = fopen("/system/build.prop", "r");
        if (fp) {
            char line[256];
            while (fgets(line, sizeof(line), fp)) {
                if (strncmp(line, "ro.build.version.sdk=", 21) == 0) {
                    sdk = atoi(line + 21);
                    break;
                }
            }
            fclose(fp);
        }
        if ((sdk == 0 || (sdk >= 14 && sdk < 25)) &&
            mbedtls_x509_crt_parse_der(&system_ca, legacy_ca, sizeof(legacy_ca)) == 0)
            system_ca_ready = 1;
    }
#else
    /* Both the XHTTP transport and the probe use the shared store. The
     * binary can run on a much newer Android version than its NDK target. */
    char version[PROP_VALUE_MAX];
    if (__system_property_get("ro.build.version.sdk", version) > 0) {
        int sdk = atoi(version);
        if (sdk >= 14 && sdk < 25 &&
            mbedtls_x509_crt_parse_der(&system_ca, legacy_ca, sizeof(legacy_ca)) == 0)
            system_ca_ready = 1;
    }
#endif
#endif
}

static void drbg_init(void)
{
#if defined(NK_ANDROID_MUSL) && defined(MBEDTLS_PLATFORM_HAVE_DEV_RANDOM)
    /* Old Android kernels lack getrandom() and can stall on /dev/random. */
    mbedtls_platform_dev_random = "/dev/urandom";
#elif defined(__ANDROID__) && __ANDROID_API__ < 21 && defined(MBEDTLS_PLATFORM_HAVE_DEV_RANDOM)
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
    nk_tls_impl *t = (nk_tls_impl *)ctx;
    for (;;) {
        ssize_t n;
        if (t->handshake_done && (!t->frag || t->frag->tlshello))
            n = send(t->fd, buf, len, NK_MSG_NOSIGNAL);
        else
            n = nk_tcp_frag_write(t->fd, &t->frag_st, t->frag, buf, len);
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
    nk_tls_impl *t = (nk_tls_impl *)ctx;
    size_t want = len;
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
    for (;;) {
        ssize_t n = recv(t->fd, buf, want, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return MBEDTLS_ERR_SSL_WANT_READ;
            return MBEDTLS_ERR_NET_RECV_FAILED;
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
        /* Return 0 on raw TCP EOF so mbedTLS reports CONN_EOF instead of
         * forging an authenticated TLS close_notify alert. */
        return (int)n;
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

static void mbed_error(char *err, size_t errlen, const char *what, int rc)
{
    char detail[128];
    mbedtls_strerror(rc, detail, sizeof(detail));
    snprintf(err, errlen, "%s: %s (-0x%04x)", what, detail, -rc);
}

nk_tls_impl *nk_tls_lib_connect(int fd, const nk_tls_cfg *cfg, char *err, size_t errlen)
{
    if (cfg->verify && (!cfg->sni || !*cfg->sni)) {
        snprintf(err, errlen, "mbedtls: verification requires a server hostname");
        return NULL;
    }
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
    if (pthread_mutex_init(&t->io_lock, NULL) != 0) {
        free(t);
        snprintf(err, errlen, "mbedtls: mutex init failed");
        return NULL;
    }
    if (pthread_cond_init(&t->write_cond, NULL) != 0) {
        pthread_mutex_destroy(&t->io_lock);
        free(t);
        snprintf(err, errlen, "mbedtls: cond init failed");
        return NULL;
    }
    t->io_lock_init = 1;
    t->fd = fd;
    t->exact_records = cfg->exact_records ? 1 : 0;
    t->frag = cfg->tcp_frag;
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
    pthread_once(&suites_once, order_suites);
    if (suites[0])
        mbedtls_ssl_conf_ciphersuites(&t->conf, suites);
    mbedtls_ssl_conf_rng(&t->conf, mbedtls_ctr_drbg_random, rng);
#if defined(MBEDTLS_SSL_SESSION_TICKETS)
    mbedtls_ssl_conf_session_tickets(&t->conf, MBEDTLS_SSL_SESSION_TICKETS_ENABLED);
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
    mbedtls_ssl_conf_tls13_enable_signal_new_session_tickets(
        &t->conf, MBEDTLS_SSL_TLS1_3_SIGNAL_NEW_SESSION_TICKETS_ENABLED);
#endif
#endif
#if defined(MBEDTLS_VERSION_NUMBER) && MBEDTLS_VERSION_NUMBER >= 0x03000000
    mbedtls_ssl_conf_min_tls_version(&t->conf, MBEDTLS_SSL_VERSION_TLS1_2);
    if (cfg->max_tls12)
        mbedtls_ssl_conf_max_tls_version(&t->conf, MBEDTLS_SSL_VERSION_TLS1_2);
#else
    mbedtls_ssl_conf_min_version(&t->conf, MBEDTLS_SSL_MAJOR_VERSION_3,
                                MBEDTLS_SSL_MINOR_VERSION_3);
    if (cfg->max_tls12)
        mbedtls_ssl_conf_max_version(&t->conf, MBEDTLS_SSL_MAJOR_VERSION_3,
                                    MBEDTLS_SSL_MINOR_VERSION_3);
#endif

    if (cfg->verify) {
        mbedtls_ssl_conf_authmode(&t->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        if (cfg->ca_file && *cfg->ca_file) {
            rc = mbedtls_x509_crt_parse_file(&t->ca, cfg->ca_file);
            if (rc < 0 || !t->ca.raw.p) {
                mbed_error(err, errlen, "load CA file", rc < 0 ? rc : MBEDTLS_ERR_X509_CERT_UNKNOWN_FORMAT);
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
            size_t raw_n = comma ? (size_t)(comma - p) : strlen(p);
            if (raw_n > 0) {
                size_t n = raw_n < sizeof(t->alpn_buf[0]) ? raw_n : sizeof(t->alpn_buf[0]) - 1;
                memcpy(t->alpn_buf[t->alpn_count], p, n);
                t->alpn_buf[t->alpn_count][n] = '\0';
                t->alpn[t->alpn_count] = t->alpn_buf[t->alpn_count];
                t->alpn_count++;
            }
            p = comma ? comma + 1 : p + strlen(p);
        }
        if (t->alpn_count > 0) {
            t->alpn[t->alpn_count] = NULL;
            mbedtls_ssl_conf_alpn_protocols(&t->conf, t->alpn);
        }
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
#if defined(MBEDTLS_SSL_SESSION_TICKETS)
    if (cfg->verify && cfg->sni && *cfg->sni) {
        make_cache_key(t->cache_key, cfg);
        if (t->cache_key[0]) {
            mbedtls_ssl_session *cached = sess_cache_pop(t->cache_key);
            if (cached) {
                mbedtls_ssl_set_session(&t->ssl, cached);
                mbedtls_ssl_session_free(cached);
                free(cached);
            }
        }
    }
#endif
    mbedtls_ssl_set_bio(&t->ssl, t, bio_send, bio_recv, NULL);

    for (;;) {
        rc = mbedtls_ssl_handshake(&t->ssl);
        if (rc == 0)
            break;
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (tls_poll_wait(t->fd, rc == MBEDTLS_ERR_SSL_WANT_WRITE ? POLLOUT : POLLIN) != 0) {
                snprintf(err, errlen, "handshake: timeout or I/O error");
                goto fail;
            }
            continue;
        }
#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_PROTO_TLS1_3)
        if (rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            save_session(t);
            continue;
        }
#endif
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
#if defined(MBEDTLS_SSL_SESSION_TICKETS)
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
    if (mbedtls_ssl_get_version_number(&t->ssl) < MBEDTLS_SSL_VERSION_TLS1_3)
#endif
        save_session(t);
#endif
    t->handshake_done = 1;
    if (nk_set_nonblock(t->fd, 1) != 0) {
        snprintf(err, errlen, "mbedtls: cannot set nonblock");
        goto fail;
    }
    return t;

fail:
    mbedtls_ssl_free(&t->ssl);
    mbedtls_ssl_config_free(&t->conf);
    mbedtls_x509_crt_free(&t->ca);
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
    for (;;) {
        pthread_mutex_lock(&t->io_lock);
        while (t->write_pending)
            pthread_cond_wait(&t->write_cond, &t->io_lock);
        int rc = mbedtls_ssl_read(&t->ssl, (unsigned char *)buf, len);
#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_PROTO_TLS1_3)
        if (rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            save_session(t);
            pthread_mutex_unlock(&t->io_lock);
            continue;
        }
#endif
        pthread_mutex_unlock(&t->io_lock);
        if (rc > 0)
            return rc;
        if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
            return 0;
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (tls_poll_wait(t->fd, rc == MBEDTLS_ERR_SSL_WANT_WRITE ? POLLOUT : POLLIN) != 0)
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
    int pending = 0;
    for (;;) {
        pthread_mutex_lock(&t->io_lock);
        int rc = mbedtls_ssl_write(&t->ssl, (const unsigned char *)buf, len);
#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_PROTO_TLS1_3)
        if (rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            save_session(t);
            pthread_mutex_unlock(&t->io_lock);
            continue;
        }
#endif
        if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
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
        if (rc == MBEDTLS_ERR_SSL_WANT_READ) {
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
        return rc > 0 ? rc : -1;
    }
}

int nk_tls_lib_pending(const nk_tls_impl *t)
{
    if (!t)
        return 0;
    nk_tls_impl *mt = (nk_tls_impl *)t;
    pthread_mutex_lock(&mt->io_lock);
    int has = mbedtls_ssl_get_bytes_avail(&mt->ssl) > 0;
    pthread_mutex_unlock(&mt->io_lock);
    return has;
}

int nk_tls_lib_is_tls13(const nk_tls_impl *t)
{
    if (!t)
        return 0;
#if defined(MBEDTLS_SSL_PROTO_TLS1_3) && defined(MBEDTLS_VERSION_NUMBER) && MBEDTLS_VERSION_NUMBER >= 0x03000000
    return mbedtls_ssl_get_version_number(&t->ssl) == MBEDTLS_SSL_VERSION_TLS1_3;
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
    if (!t->suppress_close_notify)
        mbedtls_ssl_close_notify(&t->ssl);
    mbedtls_ssl_free(&t->ssl);
    pthread_mutex_unlock(&t->io_lock);
    mbedtls_ssl_config_free(&t->conf);
    mbedtls_x509_crt_free(&t->ca);
    pthread_cond_destroy(&t->write_cond);
    pthread_mutex_destroy(&t->io_lock);
    free(t);
}

const char *nk_tls_lib_backend(void)
{
    return "mbedtls/" MBEDTLS_VERSION_STRING;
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
    mbedtls_x509_crt chain;
    mbedtls_x509_crt custom;
    mbedtls_x509_crt_init(&chain);
    mbedtls_x509_crt_init(&custom);

    for (size_t i = 0; i < ncerts; i++) {
        if (mbedtls_x509_crt_parse_der(&chain, certs[i], cert_lens[i]) != 0) {
            snprintf(err, errlen, "tls13: cannot parse certificate #%zu", i);
            goto done;
        }
    }

    if (verify) {
        mbedtls_x509_crt *roots = NULL;
        if (ca_file && *ca_file) {
            if (mbedtls_x509_crt_parse_file(&custom, ca_file) < 0 || !custom.raw.p) {
                snprintf(err, errlen, "tls13: cannot load CA file %s", ca_file);
                goto done;
            }
            roots = &custom;
        } else {
            roots = nk_mbed_system_ca();
            if (!roots) {
                snprintf(err, errlen, "tls13: no system CA bundle found");
                goto done;
            }
        }
        uint32_t flags = 0;
        const char *cn = (sni && *sni) ? sni : NULL;
        if (mbedtls_x509_crt_check_key_usage(&chain, MBEDTLS_X509_KU_DIGITAL_SIGNATURE) != 0 ||
            mbedtls_x509_crt_check_extended_key_usage(&chain, MBEDTLS_OID_SERVER_AUTH,
                                                      MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH)) != 0 ||
            mbedtls_x509_crt_verify(&chain, roots, NULL, cn, &flags, NULL, NULL) != 0) {
            snprintf(err, errlen, "tls13: certificate verify failed (flags 0x%x)", (unsigned)flags);
            goto done;
        }
    }

    mbedtls_md_type_t md_type = MBEDTLS_MD_NONE;
    int is_ecdsa = 0;
    int is_pss = 0;
    mbedtls_ecp_group_id want_grp = MBEDTLS_ECP_DP_NONE;
    if (sig_alg == 0x0403) {
        md_type = MBEDTLS_MD_SHA256;
        is_ecdsa = 1;
        want_grp = MBEDTLS_ECP_DP_SECP256R1;
    } else if (sig_alg == 0x0503) {
        md_type = MBEDTLS_MD_SHA384;
        is_ecdsa = 1;
        want_grp = MBEDTLS_ECP_DP_SECP384R1;
    } else if (sig_alg == 0x0804) {
        md_type = MBEDTLS_MD_SHA256;
        is_pss = 1;
    } else if (sig_alg == 0x0805) {
        md_type = MBEDTLS_MD_SHA384;
        is_pss = 1;
    } else if (sig_alg == 0x0806) {
        md_type = MBEDTLS_MD_SHA512;
        is_pss = 1;
    } else {
        snprintf(err, errlen, "tls13: unsupported CertificateVerify scheme 0x%04x", sig_alg);
        goto done;
    }

    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(md_type);
    unsigned char hash[MBEDTLS_MD_MAX_SIZE];
    if (!info || mbedtls_md(info, msg, msg_len, hash) != 0) {
        snprintf(err, errlen, "tls13: CertificateVerify hash failed");
        goto done;
    }
    size_t hlen = mbedtls_md_get_size(info);

    if (is_ecdsa) {
        if (!mbedtls_pk_can_do(&chain.pk, MBEDTLS_PK_ECDSA)) {
            snprintf(err, errlen, "tls13: leaf cert key is not ECDSA");
            goto done;
        }
        mbedtls_ecp_group grp;
        mbedtls_ecp_group_init(&grp);
        int grc = mbedtls_ecp_export(mbedtls_pk_ec(chain.pk), &grp, NULL, NULL);
        int match = (grc == 0 && grp.id == want_grp);
        mbedtls_ecp_group_free(&grp);
        if (!match || mbedtls_pk_verify(&chain.pk, md_type, hash, hlen, sig, sig_len) != 0) {
            snprintf(err, errlen, "tls13: ECDSA CertificateVerify failed (0x%04x)", sig_alg);
            goto done;
        }
    } else if (is_pss) {
        mbedtls_pk_rsassa_pss_options opts = { md_type, (int)hlen };
        if (mbedtls_pk_verify_ext(MBEDTLS_PK_RSASSA_PSS, &opts, &chain.pk, md_type,
                                  hash, hlen, sig, sig_len) != 0) {
            snprintf(err, errlen, "tls13: RSA-PSS CertificateVerify failed (0x%04x)", sig_alg);
            goto done;
        }
    }

    rc = 0;

done:
    mbedtls_x509_crt_free(&custom);
    mbedtls_x509_crt_free(&chain);
    return rc;
}
