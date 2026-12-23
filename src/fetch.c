#include "nk_internal.h"

#include <errno.h>

/* Tiny HTTPS/HTTP GET used by the `sub` command. */

typedef struct {
    char scheme[8];
    char host[256];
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
    const char *slash = strchr(p, '/');
    const char *hostend = slash ? slash : p + strlen(p);
    const char *colon = NULL;
    for (const char *q = p; q < hostend; q++)
        if (*q == ':')
            colon = q;
    if (colon) {
        size_t hl = (size_t)(colon - p);
        if (hl >= sizeof(u->host))
            return -1;
        memcpy(u->host, p, hl);
        u->port = atoi(colon + 1);
    } else {
        size_t hl = (size_t)(hostend - p);
        if (hl >= sizeof(u->host))
            return -1;
        memcpy(u->host, p, hl);
    }
    if (!strcmp(u->scheme, "https"))
        u->port = u->port ? u->port : 443;
    else
        u->port = u->port ? u->port : 80;
    snprintf(u->path, sizeof(u->path), "%s", slash ? slash : "/");
    return 0;
}

int nk_fetch_url(const char *url, const char *ua, int insecure, const char *ca_file,
                 FILE *out, char *err, size_t errlen)
{
    fetch_url u;
    if (split_url(url, &u) != 0) {
        snprintf(err, errlen, "invalid URL '%s'", url);
        return -1;
    }
    int https = !strcmp(u.scheme, "https");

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
                        "Connection: close\r\n\r\n",
                        u.path, u.host, ua ? ua : "nekocore/" NK_VERSION) < 0)
        goto out;
    int status = nk_hconn_read_response(&c, err, errlen);
    if (status < 0)
        goto out;
    if (status != 200) {
        snprintf(err, errlen, "HTTP %d for %s", status, url);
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
