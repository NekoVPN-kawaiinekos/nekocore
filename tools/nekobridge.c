/* SPDX-License-Identifier: MPL-2.0 */
/* Explicit, single-site HTTPS proxy for TLS 1.2 clients. No TUN, certificate
 * generation or destination selection from client-controlled headers. */
#include "nk_internal.h"
#include "mbed_env.h"

#include <errno.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/oid.h>
#include <mbedtls/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <strings.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#if !defined(MBEDTLS_SSL_PROTO_TLS1_3) || !defined(MBEDTLS_THREADING_C)
#error "nekobridge requires mbedTLS 3.6 with TLS 1.3 and threading"
#endif

#define WORKERS 16
#define SETUP_MS 10000
#define IDLE_MS 60000

static struct {
    char host[256], authority[264];
    int port, via, listener;
    mbedtls_ssl_config local, remote;
    mbedtls_x509_crt cert, ca;
    mbedtls_pk_context key;
} site;

static int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int wait_for(struct pollfd *fds, int count, int64_t end)
{
    for (;;) {
        int left = (int)(end - now_ms());
        if (left <= 0)
            return -1;
        int n = poll(fds, count, left);
        if (n >= 0 || errno != EINTR)
            return n > 0 ? 0 : -1;
    }
}

static short want(int rc)
{
    return rc == MBEDTLS_ERR_SSL_WANT_READ ? POLLIN :
           rc == MBEDTLS_ERR_SSL_WANT_WRITE ? POLLOUT : 0;
}

static void tls_error(const char *where, int rc)
{
    char msg[160];
    mbedtls_strerror(rc, msg, sizeof(msg));
    fprintf(stderr, "nekobridge: %s: %s\n", where, msg);
}

/* Read only the proxy handshake. Never forward the browser's proxy headers. */
static int read_head(int fd, int response)
{
    char buf[8193];
    size_t used = 0;
    int64_t end = now_ms() + SETUP_MS;
    struct pollfd p = {fd, POLLIN, 0};
    for (;;) {
        if (used == sizeof(buf) - 1 || wait_for(&p, 1, end))
            return -1;
        ssize_t n = recv(fd, buf + used, sizeof(buf) - 1 - used, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        if (n <= 0 || memchr(buf + used, '\0', n))
            return -1;
        used += n;
        buf[used] = 0;
        char *tail = strstr(buf, "\r\n\r\n");
        if (!tail)
            continue;
        if (tail + 4 != buf + used)
            return -1;
        *strstr(buf, "\r\n") = 0;
        if (response)
            return !strncmp(buf, "HTTP/1.1 200 ", 13) || !strncmp(buf, "HTTP/1.0 200 ", 13) ? 0 : -1;
        if (strncmp(buf, "CONNECT ", 8))
            return -1;
        char *version = strchr(buf + 8, ' ');
        if (!version || (strcmp(version, " HTTP/1.1") && strcmp(version, " HTTP/1.0")))
            return -1;
        *version = 0;
        return strcasecmp(buf + 8, site.authority) ? -1 : 0;
    }
}

typedef struct {
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    unsigned char data[4096];
    size_t pos, len;
} endpoint;

static int handshake(endpoint *ep, int remote)
{
    int fd = ep->net.fd;
    if (nk_set_nonblock(fd, 1))
        return -1;
    nk_set_nodelay(fd);
    int rc = mbedtls_ssl_setup(&ep->ssl, remote ? &site.remote : &site.local);
    if (!rc && remote)
        rc = mbedtls_ssl_set_hostname(&ep->ssl, site.host);
    if (rc)
        return -1;
    mbedtls_ssl_set_bio(&ep->ssl, &ep->net, mbedtls_net_send, mbedtls_net_recv, NULL);
    int64_t end = now_ms() + SETUP_MS;
    while ((rc = mbedtls_ssl_handshake(&ep->ssl)) != 0) {
        struct pollfd p = {fd, want(rc), 0};
        if (!p.events) {
            tls_error(remote ? "upstream TLS" : "local TLS", rc);
            return -1;
        }
        if (wait_for(&p, 1, end))
            return -1;
    }
    return 0;
}

static void send_close_notify(endpoint *ep)
{
    int64_t end = now_ms() + 1000;
    for (;;) {
        int rc = mbedtls_ssl_close_notify(&ep->ssl);
        if (rc == 0)
            return;
        short ev = want(rc);
        if (!ev)
            return;
        struct pollfd p = {ep->net.fd, ev, 0};
        if (wait_for(&p, 1, end))
            return;
    }
}

/* A single worker owns both TLS contexts. Drain buffered records before
 * polling and retain the exact write arguments across WANT_READ/WANT_WRITE. */
static void relay(endpoint ep[2])
{
    int64_t end = now_ms() + IDLE_MS;
    int first = 0;
    for (;;) {
        struct pollfd p[2] = {{ep[0].net.fd, 0, 0}, {ep[1].net.fd, 0, 0}};
        int progress = 0;
        /* Give each direction first use of its socket on alternate passes, and
         * allow reading into an empty buffer even while the opposite direction
         * is backpressured on write so early responses cannot deadlock uploads. */
        for (int j = 0; j < 2; j++) {
            int i = first ^ j;
            endpoint *to = &ep[i], *from = &ep[1 - i];
            if (from->len) {
                int rc = mbedtls_ssl_write(&to->ssl, from->data + from->pos, from->len);
                if (rc > 0) {
                    from->pos += (size_t)rc;
                    from->len -= (size_t)rc;
                    progress = 1;
                } else {
                    short ev = want(rc);
                    if (!ev)
                        return;
                    p[i].events |= ev;
                }
            }
            if (!to->len) {
                int rc = mbedtls_ssl_read(&to->ssl, to->data, sizeof(to->data));
                if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                    send_close_notify(from);
                    return;
                }
                if (rc > 0) {
                    to->len = (size_t)rc;
                    to->pos = 0;
                    progress = 1;
                } else {
                    short ev = want(rc);
                    if (!ev)
                        return;
                    p[i].events |= ev;
                }
            }
        }
        if (progress) {
            first ^= 1;
            end = now_ms() + IDLE_MS;
        } else {
            /* Ignore a hangup on the source while its last chunk drains. */
            for (int i = 0; i < 2; i++)
                if (!p[i].events)
                    p[i].fd = -1;
            if (wait_for(p, 2, end))
                return;
        }
    }
}

static void set_setup_timeout(int fd)
{
    struct timeval tv = { SETUP_MS / 1000, (SETUP_MS % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

static void serve(int client)
{
    static const char denied[] = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    static const char failed[] = "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    static const char ok[] = "HTTP/1.1 200 Connection established\r\n\r\n";
    set_setup_timeout(client);
    if (read_head(client, 0)) {
        nk_write_all(client, denied, sizeof(denied) - 1);
        return;
    }
    char err[256];
    int upstream = site.via ? nk_tcp_connect("127.0.0.1", site.via, SETUP_MS, err, sizeof(err))
                            : nk_tcp_connect(site.host, site.port, SETUP_MS, err, sizeof(err));
    endpoint ep[2] = {0};
    ep[0].net.fd = client;
    ep[1].net.fd = upstream;
    mbedtls_ssl_init(&ep[0].ssl);
    mbedtls_ssl_init(&ep[1].ssl);
    if (upstream < 0)
        goto bad_gateway;
    set_setup_timeout(upstream);
    if (site.via) {
        char req[640];
        int n = snprintf(req, sizeof(req), "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n",
                         site.authority, site.authority);
        if (n < 0 || (size_t)n >= sizeof(req) || nk_write_all(upstream, req, n) || read_head(upstream, 1))
            goto bad_gateway;
    }
    /* Fail before answering CONNECT if origin authentication fails. */
    if (handshake(&ep[1], 1))
        goto bad_gateway;
    if (!nk_write_all(client, ok, sizeof(ok) - 1) && !handshake(&ep[0], 0))
        relay(ep);
    goto done;

bad_gateway:
    nk_write_all(client, failed, sizeof(failed) - 1);
done:
    mbedtls_ssl_free(&ep[0].ssl);
    mbedtls_ssl_free(&ep[1].ssl);
    if (upstream >= 0)
        close(upstream);
}

static void *worker(void *unused)
{
    for (;;) {
        int client = accept(site.listener, NULL, NULL);
        if (client < 0) {
            if (errno != EINTR)
                sleep(1);
            continue;
        }
        serve(client);
        close(client);
    }
    return NULL;
}

static int check_sni(void *ctx, mbedtls_ssl_context *ssl, const unsigned char *name, size_t len)
{
    /* A legacy client may omit SNI. If supplied, it must agree with CONNECT. */
    return len == strlen(site.host) && !strncasecmp((const char *)name, site.host, len) ? 0 : -1;
}

static int setup(const char *cert, const char *key, const char *ca)
{
    static const char *alpn[] = {"http/1.1", NULL};
    mbedtls_ctr_drbg_context *rng = nk_mbed_rng();
    if (!rng)
        return -1;
    mbedtls_x509_crt_init(&site.cert);
    mbedtls_x509_crt_init(&site.ca);
    mbedtls_pk_init(&site.key);
    mbedtls_ssl_config_init(&site.local);
    mbedtls_ssl_config_init(&site.remote);
    int rc;
    if ((rc = mbedtls_x509_crt_parse_file(&site.cert, cert)) ||
        (rc = mbedtls_pk_parse_keyfile(&site.key, key, NULL, mbedtls_ctr_drbg_random, rng)) ||
        (rc = mbedtls_pk_check_pair(&site.cert.pk, &site.key, mbedtls_ctr_drbg_random, rng)) ||
        (rc = mbedtls_ssl_config_defaults(&site.local, MBEDTLS_SSL_IS_SERVER,
                                          MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)) ||
        (rc = mbedtls_ssl_config_defaults(&site.remote, MBEDTLS_SSL_IS_CLIENT,
                                          MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT)) ||
        (rc = mbedtls_ssl_conf_own_cert(&site.local, &site.cert, &site.key)) ||
        (rc = mbedtls_ssl_conf_alpn_protocols(&site.local, alpn)) ||
        (rc = mbedtls_ssl_conf_alpn_protocols(&site.remote, alpn)) ||
        (ca && (rc = mbedtls_x509_crt_parse_file(&site.ca, ca)))) {
        tls_error("setup", rc);
        return -1;
    }
    /* Preflight our own server identity. Only the browser has its trust
     * anchors, so this check is for name, lifetime and key suitability. */
    uint32_t flags = 0;
    rc = mbedtls_x509_crt_verify(&site.cert, NULL, NULL, site.host, &flags, NULL, NULL);
    if ((rc && rc != MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) ||
        (flags & ~MBEDTLS_X509_BADCERT_NOT_TRUSTED) ||
        mbedtls_x509_crt_get_ca_istrue(&site.cert) == 1 ||
        mbedtls_x509_crt_check_key_usage(&site.cert, MBEDTLS_X509_KU_DIGITAL_SIGNATURE) ||
        mbedtls_x509_crt_check_extended_key_usage(&site.cert, MBEDTLS_OID_SERVER_AUTH,
                                                 MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH))) {
        fprintf(stderr, "nekobridge: local certificate is unsuitable for this site\n");
        return -1;
    }
    mbedtls_x509_crt *roots = ca ? &site.ca : nk_mbed_system_ca();
    if (!roots)
        return -1;
    mbedtls_ssl_conf_rng(&site.local, mbedtls_ctr_drbg_random, rng);
    mbedtls_ssl_conf_rng(&site.remote, mbedtls_ctr_drbg_random, rng);
    mbedtls_ssl_conf_sni(&site.local, check_sni, NULL);
    mbedtls_ssl_conf_min_tls_version(&site.local, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_min_tls_version(&site.remote, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_authmode(&site.remote, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&site.remote, roots, NULL);
    return 0;
}

static int port_number(const char *arg)
{
    if (!*arg || strlen(arg) > 5 || strspn(arg, "0123456789") != strlen(arg))
        return -1;
    int n = atoi(arg);
    return n > 0 && n <= 65535 ? n : -1;
}

static int dns_name(const char *name)
{
    if (strlen(name) > 253 || strspn(name, ".0123456789") == strlen(name))
        return 0;
    for (;;) {
        size_t len = strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-");
        if (!len || len > 63 || *name == '-' || name[len - 1] == '-')
            return 0;
        if (name[len] != '.')
            return name[len] == 0;
        name += len + 1;
    }
}

int main(int argc, char **argv)
{
    int port = 38810;
    const char *target = NULL, *cert = NULL, *key = NULL, *ca = NULL;
    for (int i = 1; i < argc; i += 2) {
        const char *arg = argv[i];
        if (i + 1 == argc)
            goto usage;
        const char *v = argv[i + 1];
        if (!strcmp(arg, "--site"))
            target = v;
        else if (!strcmp(arg, "--cert"))
            cert = v;
        else if (!strcmp(arg, "--key"))
            key = v;
        else if (!strcmp(arg, "--ca"))
            ca = v;
        else if (!strcmp(arg, "--port"))
            port = port_number(v);
        else if (!strcmp(arg, "--via"))
            site.via = port_number(v);
        else
            goto usage;
    }
    if (!target || !cert || !key || port < 1 || site.via < 0 || site.via == port ||
        nk_parse_hostport(target, site.host, &site.port, 443) || !dns_name(site.host))
        goto usage;
    snprintf(site.authority, sizeof(site.authority), "%s:%d", site.host, site.port);
    signal(SIGPIPE, SIG_IGN);
    if (setup(cert, key, ca)) {
        fprintf(stderr, "nekobridge: could not initialize TLS\n");
        return 1;
    }
    char err[160];
    site.listener = nk_tcp_listen("127.0.0.1", port, err, sizeof(err));
    if (site.listener < 0) {
        fprintf(stderr, "nekobridge: %s\n", err);
        return 1;
    }
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) || pthread_attr_setstacksize(&attr, 96 * 1024))
        return 1;
    for (int i = 1; i < WORKERS; i++) {
        pthread_t thread;
        if (pthread_create(&thread, &attr, worker, NULL))
            return 1;
        pthread_detach(thread);
    }
    pthread_attr_destroy(&attr);
    fprintf(stderr, "nekobridge: listening on 127.0.0.1:%d\n", port);
    worker(NULL);
    return 0;

usage:
    fprintf(stderr, "usage: nekobridge --site name[:port] --cert site.pem --key site.key\n"
                    "                  [--port 38810] [--ca upstream.pem] [--via local-http-port]\n");
    return 1;
}
