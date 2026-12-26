/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <netinet/in.h>

static int read_exact(int fd, void *buf, size_t len)
{
    return nk_read_full(fd, buf, len);
}

int nk_socks5_greeting(int fd, const char *user, const char *pass, char *err, size_t errlen)
{
    unsigned char buf[258];
    int want_auth = (user && *user) || (pass && *pass);
    if (read_exact(fd, buf, 2) < 0) {
        snprintf(err, errlen, "socks5: connection closed during greeting");
        return -1;
    }
    if (buf[0] != 5) {
        snprintf(err, errlen, "socks5: bad version %u", buf[0]);
        return -1;
    }
    size_t nm = buf[1];
    if (nm > sizeof(buf) || read_exact(fd, buf, nm) < 0) {
        snprintf(err, errlen, "socks5: short greeting");
        return -1;
    }
    int have = 0;
    for (size_t i = 0; i < nm; i++)
        if (buf[i] == (want_auth ? 2 : 0))
            have = 1;
    if (!have) {
        unsigned char rej[2] = { 5, 0xFF };
        nk_write_all(fd, rej, 2);
        snprintf(err, errlen, "socks5: no acceptable auth method");
        return -1;
    }
    unsigned char ok[2] = { 5, (unsigned char)(want_auth ? 2 : 0) };
    if (nk_write_all(fd, ok, 2) < 0) {
        snprintf(err, errlen, "socks5: write failed");
        return -1;
    }
    if (!want_auth)
        return 0;

    /* RFC 1929 */
    unsigned char a[513];
    memset(a, 0, sizeof(a));
    if (read_exact(fd, a, 2) < 0 || a[0] != 1)
        goto authfail;
    size_t ulen = a[1];
    if (read_exact(fd, a, ulen) < 0)
        goto authfail;
    a[ulen] = '\0';
    unsigned char plen = 0;
    if (read_exact(fd, &plen, 1) < 0 || read_exact(fd, a + ulen + 1, plen) < 0)
        goto authfail;
    a[ulen + 1 + plen] = '\0';
    {
        const char *exp_u = user ? user : "";
        const char *exp_p = pass ? pass : "";
        size_t exp_ul = strlen(exp_u);
        size_t exp_pl = strlen(exp_p);
        int u_ok = (ulen == exp_ul) && (nk_ct_memcmp(a, exp_u, exp_ul) == 0);
        int p_ok = (plen == exp_pl) && (nk_ct_memcmp(a + ulen + 1, exp_p, exp_pl) == 0);
        nk_memzero(a, sizeof(a));
        if (!u_ok || !p_ok)
            goto authfail;
    }
    {
        unsigned char good[2] = { 1, 0 };
        if (nk_write_all(fd, good, 2) < 0) {
            snprintf(err, errlen, "socks5: write failed");
            return -1;
        }
    }
    return 0;
authfail: {
        nk_memzero(a, sizeof(a));
        unsigned char bad[2] = { 1, 1 };
        nk_write_all(fd, bad, 2);
        snprintf(err, errlen, "socks5: authentication failed");
        return -1;
    }
}

int nk_socks5_request(int fd, int *cmd, char host[256], int *port, char *err, size_t errlen)
{
    unsigned char buf[4];
    if (read_exact(fd, buf, 4) < 0) {
        snprintf(err, errlen, "socks5: connection closed");
        return -1;
    }
    if (buf[0] != 5) {
        snprintf(err, errlen, "socks5: bad request version");
        return -1;
    }
    *cmd = buf[1];
    if (buf[3] == 1) {
        unsigned char a[4];
        if (read_exact(fd, a, 4) < 0)
            goto shortread;
        snprintf(host, 256, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
    } else if (buf[3] == 3) {
        unsigned char l;
        if (read_exact(fd, &l, 1) < 0 || l == 0 || read_exact(fd, host, l) < 0)
            goto shortread;
        for (size_t i = 0; i < l; i++) {
            unsigned char ch = (unsigned char)host[i];
            if (ch <= 0x20 || ch >= 0x7f || ch == '/' || ch == '\\') {
                snprintf(err, errlen, "socks5: invalid domain byte");
                return -1;
            }
        }
        host[l] = '\0';
    } else if (buf[3] == 4) {
        unsigned char a[16];
        if (read_exact(fd, a, 16) < 0)
            goto shortread;
        inet_ntop(AF_INET6, a, host, 256);
    } else {
        snprintf(err, errlen, "socks5: bad address type");
        return -1;
    }
    unsigned char pb[2];
    if (read_exact(fd, pb, 2) < 0)
        goto shortread;
    *port = (pb[0] << 8) | pb[1];
    if (*cmd == 1 && *port == 0) {
        snprintf(err, errlen, "socks5: invalid port 0");
        return -1;
    }
    return 0;

shortread:
    snprintf(err, errlen, "socks5: connection closed during request");
    return -1;
}

int nk_socks5_reply(int fd, int rep, const char *bind_host, int bind_port, char *err,
                    size_t errlen)
{
    unsigned char out[10 + 16];
    size_t o = 0;
    out[o++] = 5;
    out[o++] = (unsigned char)rep;
    out[o++] = 0;

    struct in_addr v4;
    struct in6_addr v6;
    if (bind_host && inet_pton(AF_INET6, bind_host, &v6) == 1) {
        out[o++] = 4;
        memcpy(out + o, &v6, 16);
        o += 16;
    } else if (bind_host && inet_pton(AF_INET, bind_host, &v4) == 1) {
        out[o++] = 1;
        memcpy(out + o, &v4, 4);
        o += 4;
    } else {
        out[o++] = 1;
        memset(out + o, 0, 4);
        o += 4;
    }
    out[o++] = (unsigned char)((bind_port >> 8) & 0xFF);
    out[o++] = (unsigned char)(bind_port & 0xFF);
    if (nk_write_all(fd, out, o) < 0) {
        snprintf(err, errlen, "socks5: write failed");
        return -1;
    }
    return 0;
}
