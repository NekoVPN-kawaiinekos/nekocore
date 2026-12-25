#include "nk_internal.h"

#include <errno.h>
#include <strings.h>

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
    const char *sep = strstr(url, "://");
    if (!sep)
        return -1;
    size_t sl = (size_t)(sep - url);
    if (sl >= sizeof(u->scheme))
        return -1;
    memcpy(u->scheme, url, sl);
    const char *p = sep + 3;
    size_t alen = strcspn(p, "/?#");
    if (alen >= sizeof(u->authority) || strpbrk(p, "\r\n") ||
        (strcmp(u->scheme, "https") && strcmp(u->scheme, "http")))
        return -1;
    memcpy(u->authority, p, alen);
    int def = !strcmp(u->scheme, "https") ? 443 : 80;
    if (nk_parse_hostport(u->authority, u->host, &u->port, def) != 0)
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
    if (nk_hconn_open(&c, u.host, u.port, https ? &tls : NULL, 0, err, errlen) < 0)
        return -1;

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
    ssize_t n;
    while ((n = nk_hconn_read_body(&c, buf, sizeof(buf))) > 0) {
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
