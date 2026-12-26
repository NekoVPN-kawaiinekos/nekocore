/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>

/* Tiny HTTPS/HTTP GET used by the `sub` command. */

typedef struct {
    char scheme[8];
    char host[256];
    char authority[264];
    int port;
    char path[1024];
} fetch_url;

static int split_url(const char *url, fetch_url *u)
{
    memset(u, 0, sizeof(*u));
    if (!url || nk_has_ctl_or_space(url))
        return -1;
    const char *sep = strstr(url, "://");
    if (!sep)
        return -1;
    size_t sl = (size_t)(sep - url);
    if (sl >= sizeof(u->scheme))
        return -1;
    memcpy(u->scheme, url, sl);
    const char *p = sep + 3;
    size_t alen = strcspn(p, "/?#");
    if (!alen || alen >= sizeof(u->authority) ||
        (strcmp(u->scheme, "https") && strcmp(u->scheme, "http")))
        return -1;
    memcpy(u->authority, p, alen);
    int def = !strcmp(u->scheme, "https") ? 443 : 80;
    if (nk_parse_hostport(u->authority, u->host, &u->port, def) != 0)
        return -1;
    if (u->port < 1 || u->port > 65535 || !u->host[0])
        return -1;
    p += alen;
    size_t len = strcspn(p, "#");
    if (len + (*p != '/') >= sizeof(u->path))
        return -1;
    snprintf(u->path, sizeof(u->path), "%s%.*s", *p == '/' ? "" : "/", (int)len, p);
    return 0;
}

int nk_fetch_url(const char *url, const char *ua, int insecure, const char *ca_file,
                 const nk_sub_device *device, FILE *out, char *err, size_t errlen)
{
    fetch_url u;
    if (split_url(url, &u) != 0) {
        snprintf(err, errlen, "invalid subscription URL");
        return -1;
    }
    if (ua && nk_has_ctl(ua)) {
        snprintf(err, errlen, "invalid user-agent");
        return -1;
    }
    if (device && (nk_has_ctl(device->hwid) || nk_has_ctl(device->version) ||
                   nk_has_ctl(device->model) || nk_has_ctl_or_space(device->connect_host))) {
        snprintf(err, errlen, "invalid device header");
        return -1;
    }
    int https = !strcmp(u.scheme, "https");

    if (device && (!https || insecure || u.port != 443 ||
                   (strcasecmp(u.host, "sub.kawaiinekos.com") && strcasecmp(u.host, "sub.kawaiinekos.cfd")))) {
        snprintf(err, errlen, "invalid device subscription endpoint");
        return -1;
    }

    nk_hconn c;
    nk_tls_cfg tls;
    memset(&tls, 0, sizeof(tls));
    tls.sni = u.host;
    tls.alpn = "http/1.1";
    tls.verify = !insecure;
    tls.ca_file = ca_file;
    const char *dial = (device && device->connect_host[0]) ? device->connect_host : u.host;
    if (nk_hconn_open(&c, dial, u.port, https ? &tls : NULL, 0, err, errlen) < 0)
        return -1;
    {
        struct timeval tv = { 15, 0 };
        setsockopt(c.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(c.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    int rc = -1;
    if (nk_hconn_printf(&c, err, errlen,
                        "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\n"
                        "Connection: close\r\n",
                        u.path, u.authority, ua ? ua : "nekocore/" NK_VERSION) < 0)
        goto out;
    if (device && nk_hconn_printf(&c, err, errlen,
                                  "x-hwid: %s\r\nx-device-os: Android\r\n"
                                  "x-ver-os: %s\r\nx-device-model: %s\r\nAccept-Encoding: identity\r\n",
                                  device->hwid, device->version, device->model) < 0)
        goto out;
    if (nk_hconn_write(&c, "\r\n", 2, err, errlen) < 0)
        goto out;
    int status = nk_http1_response(&c, device ? out : NULL, err, errlen);
    if (status < 0)
        goto out;
    if (status != 200) {
        snprintf(err, errlen, "HTTP %d for %s", status, u.authority);
        goto out;
    }
    unsigned char buf[8192];
    size_t total = 0;
    ssize_t n;
    while ((n = nk_hconn_read_body(&c, buf, sizeof(buf))) > 0) {
        total += (size_t)n;
        if (total > (16u << 20)) {
            snprintf(err, errlen, "subscription response too large");
            goto out;
        }
        if (fwrite(buf, 1, (size_t)n, out) != (size_t)n) {
            snprintf(err, errlen, "write output: %s", strerror(errno));
            goto out;
        }
    }
    if (n < 0) {
        snprintf(err, errlen, "read body failed");
        goto out;
    }
    rc = 0;
out:
    nk_hconn_close(&c);
    return rc;
}

/* First-party JSON API helper for legacy Android devices whose JVM lacks TLS 1.2.
 * Writes a 2-byte big-endian HTTP status followed by the decoded response body. */
int nk_fetch_api(const char *path, const char *connect_host, const char *bearer,
                 const char *method, const void *body, size_t body_len, FILE *out,
                 char *err, size_t errlen)
{
    if (!path || !*path || strlen(path) > 512 || nk_has_ctl_or_space(path) ||
        strchr(path, '#') || strstr(path, "..") || path[0] == '/') {
        snprintf(err, errlen, "invalid API path");
        return -1;
    }
    int is_post = method && !strcmp(method, "POST");
    if (!is_post && (!method || strcmp(method, "GET"))) {
        snprintf(err, errlen, "invalid API method");
        return -1;
    }
    if (bearer && nk_has_ctl(bearer)) {
        snprintf(err, errlen, "invalid bearer token");
        return -1;
    }
    if (connect_host && nk_has_ctl_or_space(connect_host)) {
        snprintf(err, errlen, "invalid connect host");
        return -1;
    }
    static const char *api_host = "app.kawaiinekos.com";
    const char *dial = (connect_host && *connect_host) ? connect_host : api_host;

    nk_hconn c;
    nk_tls_cfg tls;
    memset(&tls, 0, sizeof(tls));
    tls.sni = api_host;
    tls.alpn = "http/1.1";
    tls.verify = 1;
    if (nk_hconn_open(&c, dial, 443, &tls, 0, err, errlen) < 0)
        return -1;
    {
        struct timeval tv = { 15, 0 };
        setsockopt(c.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(c.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    int rc = -1;
    if (nk_hconn_printf(&c, err, errlen,
                        "%s /api/%s HTTP/1.1\r\nHost: %s\r\nAccept: application/json\r\n"
                        "Accept-Encoding: identity\r\nConnection: close\r\n",
                        is_post ? "POST" : "GET", path, api_host) < 0)
        goto out;
    if (bearer && *bearer &&
        nk_hconn_printf(&c, err, errlen, "Authorization: Bearer %s\r\n", bearer) < 0)
        goto out;
    if (is_post &&
        nk_hconn_printf(&c, err, errlen,
                        "Content-Type: application/json; charset=utf-8\r\n"
                        "Content-Length: %zu\r\n",
                        body_len) < 0)
        goto out;
    if (nk_hconn_write(&c, "\r\n", 2, err, errlen) < 0)
        goto out;
    if (is_post && body_len > 0 && nk_hconn_write(&c, body, body_len, err, errlen) < 0)
        goto out;

    int status = nk_http1_response(&c, NULL, err, errlen);
    if (status < 0)
        goto out;
    fputc((status >> 8) & 255, out);
    fputc(status & 255, out);

    unsigned char buf[4096];
    size_t total = 0;
    ssize_t n;
    while ((n = nk_hconn_read_body(&c, buf, sizeof(buf))) > 0) {
        total += (size_t)n;
        if (total > 524288) {
            snprintf(err, errlen, "API response too large");
            goto out;
        }
        if (fwrite(buf, 1, (size_t)n, out) != (size_t)n) {
            snprintf(err, errlen, "write output: %s", strerror(errno));
            goto out;
        }
    }
    if (n < 0) {
        snprintf(err, errlen, "read body failed");
        goto out;
    }
    rc = 0;
out:
    nk_hconn_close(&c);
    return rc;
}
