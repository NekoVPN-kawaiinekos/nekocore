/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <strings.h>

/* VLESS over gRPC (HTTP/2 duplex stream).
 * Single mode: POST /<serviceName>/Tun       (protobuf Hunk { bytes data = 1; })
 * Multi mode:  POST /<serviceName>/TunMulti  (protobuf MultiHunk { repeated bytes data = 1; })
 */

struct nk_grpc {
    const nk_outbound *ob;
    nk_tls_cfg tls;
    nk_hconn c;
    int open;
    /* gRPC + protobuf reader state */
    uint32_t msg_left;   /* remaining bytes in current gRPC frame */
    uint32_t hunk_left;  /* remaining bytes in current protobuf field 1 */
    uint8_t *wbuf;
    size_t wcap;
};

static int read_exact(nk_hconn *c, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        ssize_t n = nk_hconn_read_body(c, buf + got, len - got);
        if (n <= 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

static size_t put_varint(uint8_t *out, uint64_t v)
{
    size_t n = 0;
    while (v >= 0x80u) {
        out[n++] = (uint8_t)((v & 0x7fu) | 0x80u);
        v >>= 7;
    }
    out[n++] = (uint8_t)v;
    return n;
}

static int read_varint_msg(nk_grpc *g, uint64_t *val)
{
    uint64_t v = 0;
    unsigned shift = 0;
    for (int i = 0; i < 10; i++) {
        if (g->msg_left == 0)
            return -1;
        uint8_t b;
        if (read_exact(&g->c, &b, 1) != 0)
            return -1;
        g->msg_left--;
        if (i == 9 && b > 1)
            return -1;
        v |= (uint64_t)(b & 0x7fu) << shift;
        if (!(b & 0x80u)) {
            *val = v;
            return 0;
        }
        shift += 7;
    }
    return -1;
}

static void format_authority(const char *host, char *out, size_t cap)
{
    struct in6_addr v6;
    const char *h = host && *host ? host : "";
    if (inet_pton(AF_INET6, h, &v6) == 1)
        snprintf(out, cap, "[%s]", h);
    else
        snprintf(out, cap, "%s", h);
}

nk_grpc *nk_grpc_new(const nk_outbound *ob, const nk_tls_cfg *tls)
{
    nk_grpc *g = (nk_grpc *)calloc(1, sizeof(*g));
    if (!g)
        return NULL;
    g->ob = ob;
    g->tls = *tls;
    g->tls.alpn = "h2";
    g->c.fd = -1;
    return g;
}

void nk_grpc_free(nk_grpc *g)
{
    if (!g)
        return;
    nk_hconn_close(&g->c);
    free(g->wbuf);
    free(g);
}

int nk_grpc_fd(const nk_grpc *g)
{
    return g && g->c.fd >= 0 ? g->c.fd : -1;
}

int nk_grpc_open(nk_grpc *g, char *err, size_t errlen)
{
    const char *svc = g->ob->grpc_service && *g->ob->grpc_service ? g->ob->grpc_service : "GunService";
    while (*svc == '/')
        svc++;
    const char *raw_auth = g->ob->grpc_authority && *g->ob->grpc_authority ? g->ob->grpc_authority
                           : g->ob->sni && *g->ob->sni                     ? g->ob->sni
                                                                           : g->ob->addr;
    char auth[272], head[2048];
    format_authority(raw_auth, auth, sizeof(auth));
    if (nk_has_ctl_or_space(svc) || nk_has_ctl_or_space(auth)) {
        snprintf(err, errlen, "grpc: invalid control/space character in service or authority");
        return -1;
    }

    const nk_tls_cfg *tcfg = g->ob->security == NK_SEC_NONE ? NULL : &g->tls;
    if (nk_hconn_open(&g->c, g->ob->addr, g->ob->port, tcfg, 1, err, errlen) < 0)
        return -1;
    g->c.label = "grpc";
    if (nk_h2_enable_duplex(&g->c) != 0) {
        snprintf(err, errlen, "grpc: cannot enable duplex HTTP/2");
        return -1;
    }

    int n = snprintf(head, sizeof(head),
                     "POST /%s/%s HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "Content-Type: application/grpc\r\n"
                     "TE: trailers\r\n"
                     "User-Agent: grpc-go/1.60.0\r\n\r\n",
                     svc, g->ob->grpc_multi ? "TunMulti" : "Tun", auth);
    if (n < 0 || (size_t)n >= sizeof(head)) {
        snprintf(err, errlen, "grpc: request headers too large");
        return -1;
    }
    if (nk_hconn_send_head(&g->c, head, (size_t)n, 1, err, errlen) < 0)
        return -1;
    g->open = 1;
    return 0;
}

int nk_grpc_write(nk_grpc *g, const void *data, size_t len, char *err, size_t errlen)
{
    if (!g || !g->open) {
        snprintf(err, errlen, "grpc not open");
        return -1;
    }
    if (!len)
        return 0;
    if (len > UINT32_MAX - 16u) {
        snprintf(err, errlen, "grpc frame too large");
        return -1;
    }
    uint8_t var[10];
    size_t vlen = put_varint(var, (uint64_t)len);
    size_t pb_len = 1 + vlen + len;
    size_t need = 5 + pb_len;
    if (need > g->wcap) {
        size_t ncap = need < 4096 ? 4096 : need;
        uint8_t *nb = (uint8_t *)realloc(g->wbuf, ncap);
        if (!nb) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        g->wbuf = nb;
        g->wcap = ncap;
    }
    g->wbuf[0] = 0; /* uncompressed */
    g->wbuf[1] = (uint8_t)(pb_len >> 24);
    g->wbuf[2] = (uint8_t)(pb_len >> 16);
    g->wbuf[3] = (uint8_t)(pb_len >> 8);
    g->wbuf[4] = (uint8_t)(pb_len & 0xffu);
    g->wbuf[5] = 0x0a; /* protobuf field 1, wire type 2 (bytes) */
    memcpy(g->wbuf + 6, var, vlen);
    memcpy(g->wbuf + 6 + vlen, data, len);
    return nk_hconn_write(&g->c, g->wbuf, need, err, errlen);
}

static ssize_t grpc_read_payload(nk_grpc *g, void *buf, size_t len)
{
    int empty_frames = 0;
    for (;;) {
        if (g->hunk_left > 0) {
            size_t want = len < g->hunk_left ? len : g->hunk_left;
            ssize_t n = nk_hconn_read_body(&g->c, buf, want);
            if (n <= 0)
                return -1; /* premature EOF mid-message is an error */
            g->hunk_left -= (uint32_t)n;
            g->msg_left -= (uint32_t)n;
            return n;
        }
        if (g->msg_left == 0) {
            uint8_t fh[5];
            ssize_t first = nk_hconn_read_body(&g->c, fh, 1);
            if (first <= 0)
                return first;
            if (read_exact(&g->c, fh + 1, 4) != 0)
                return -1;
            if (fh[0] != 0)
                return -1; /* compressed gRPC frames unsupported */
            uint32_t mlen = ((uint32_t)fh[1] << 24) | ((uint32_t)fh[2] << 16) |
                            ((uint32_t)fh[3] << 8) | fh[4];
            if (mlen > 16u * 1024u * 1024u)
                return -1;
            if (mlen == 0 && ++empty_frames > 32)
                return -1;
            g->msg_left = mlen;
            continue;
        }
        /* Parse next protobuf field inside gRPC message */
        uint64_t tag = 0;
        if (read_varint_msg(g, &tag) != 0)
            return -1;
        uint64_t field = tag >> 3;
        uint64_t wtype = tag & 7u;
        if (field == 1 && wtype == 2) {
            uint64_t flen = 0;
            if (read_varint_msg(g, &flen) != 0 || flen > g->msg_left)
                return -1;
            g->hunk_left = (uint32_t)flen;
            continue;
        }
        /* Skip unknown protobuf fields safely */
        if (wtype == 0) {
            uint64_t dummy;
            if (read_varint_msg(g, &dummy) != 0)
                return -1;
        } else if (wtype == 1 || wtype == 5) {
            size_t skip = wtype == 1 ? 8 : 4;
            uint8_t tmp[8];
            if (skip > g->msg_left || read_exact(&g->c, tmp, skip) != 0)
                return -1;
            g->msg_left -= (uint32_t)skip;
        } else if (wtype == 2) {
            uint64_t slen = 0;
            if (read_varint_msg(g, &slen) != 0 || slen > g->msg_left)
                return -1;
            uint8_t tmp[256];
            while (slen > 0) {
                size_t step = slen < sizeof(tmp) ? (size_t)slen : sizeof(tmp);
                if (read_exact(&g->c, tmp, step) != 0)
                    return -1;
                slen -= step;
                g->msg_left -= (uint32_t)step;
            }
        } else {
            return -1;
        }
    }
}

int nk_grpc_wait_headers(nk_grpc *g, char *err, size_t errlen)
{
    int status = nk_hconn_read_response(&g->c, err, errlen);
    return status < 0 ? -1 : 0;
}

int nk_grpc_begin_down(nk_grpc *g, char *err, size_t errlen)
{
    if (nk_grpc_wait_headers(g, err, errlen) < 0)
        return -1;
    uint8_t hdr[2];
    size_t got = 0;
    while (got < 2) {
        ssize_t n = grpc_read_payload(g, hdr + got, 2 - got);
        if (n <= 0) {
            snprintf(err, errlen, "vless: empty response");
            return -1;
        }
        got += (size_t)n;
    }
    if (hdr[0] != 0) {
        snprintf(err, errlen, "vless: unexpected response version %u", hdr[0]);
        return -1;
    }
    size_t skip = hdr[1];
    uint8_t tmp[256];
    while (skip > 0) {
        ssize_t n = grpc_read_payload(g, tmp, skip < sizeof(tmp) ? skip : sizeof(tmp));
        if (n <= 0) {
            snprintf(err, errlen, "vless: truncated response");
            return -1;
        }
        skip -= (size_t)n;
    }
    return 0;
}

ssize_t nk_grpc_read(nk_grpc *g, void *buf, size_t len)
{
    if (!g || !g->open)
        return -1;
    return grpc_read_payload(g, buf, len);
}
