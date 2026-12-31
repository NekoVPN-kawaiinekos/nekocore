/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <unistd.h>

typedef struct {
    nk_hconn stream;
    nk_tls_cfg tls;
} raw_link;

struct nk_link {
    raw_link *raw;
    nk_vision_link *vision;
    nk_xhttp *xh;
    nk_ws *ws;
    nk_grpc *grpc;
    nk_h2mux *h2mux;
    nk_h2mux_stream *ms;
    nk_smux_pool *smux;
    nk_smux_stream *smux_s;
    nk_anytls_pool *anytls;
    nk_anytls_stream *anytls_s;
    nk_venc_client *venc;
    nk_venc_conn *venc_conn;
    int venc_hdr_waited;
    const nk_outbound *ob;
    nk_hy2 *hy2;
    nk_dnstt *dnstt;
    nk_wg *wg;
    int fd, udp, dnstt_vless;
};

nk_link *nk_link_new(const nk_outbound *ob, const nk_tls_cfg *tls, int h2)
{
    nk_link *x = calloc(1, sizeof(*x));
    if (!x)
        return NULL;
    x->fd = -1;
    x->ob = ob;
    x->hy2 = tls->hy2;
    x->dnstt = tls->dnstt;
    x->wg = tls->wg;
    x->dnstt_vless = x->dnstt && ob->uuid && *ob->uuid;
    x->h2mux = (tls->h2mux && nk_h2mux_is_stream_one(tls->h2mux)) ? tls->h2mux : NULL;
    x->smux = tls->smux;
    x->anytls = tls->anytls;
    x->venc = tls->venc;
    if (x->smux || x->anytls) {
        /* Pooled sing-mux (smux v2) / AnyTLS handles streams directly. */
    } else if (ob->network == NK_NET_TCP && nk_vision_is_flow(ob->flow)) {
        if (!(x->vision = nk_vision_link_new(ob, tls))) {
            free(x);
            return NULL;
        }
    } else if (ob->network == NK_NET_TCP) {
        x->raw = calloc(1, sizeof(*x->raw));
        if (!x->raw) {
            free(x);
            return NULL;
        }
        x->raw->stream.fd = -1;
        x->raw->tls = *tls;
    } else if (ob->network == NK_NET_WS || ob->network == NK_NET_HTTPUPGRADE) {
        if (!(x->ws = nk_ws_new(ob, tls))) {
            free(x);
            return NULL;
        }
    } else if (ob->network == NK_NET_GRPC) {
        if (!(x->grpc = nk_grpc_new(ob, tls))) {
            free(x);
            return NULL;
        }
    } else if (!x->hy2 && !x->dnstt && !x->wg && !x->h2mux && !(x->xh = nk_xhttp_new(ob, tls, h2))) {
        free(x);
        return NULL;
    }
    return x;
}

static ssize_t link_raw_read(void *ctx, void *buf, size_t len)
{
    nk_link *x = (nk_link *)ctx;
    char err[256] = { 0 };
    if (!x->venc_hdr_waited) {
        x->venc_hdr_waited = 1;
        if (x->ms && nk_h2mux_wait_headers(x->ms, err, sizeof(err)) < 0)
            return -1;
        if (x->grpc && nk_grpc_wait_headers(x->grpc, err, sizeof(err)) < 0)
            return -1;
        if (x->xh && nk_xhttp_wait_headers(x->xh, err, sizeof(err)) < 0)
            return -1;
    }
    if (x->raw)
        return nk_hconn_read_body(&x->raw->stream, buf, len);
    if (x->ms)
        return nk_h2mux_read(x->ms, buf, len);
    if (x->ws)
        return nk_ws_read(x->ws, buf, len);
    if (x->grpc)
        return nk_grpc_read(x->grpc, buf, len);
    if (x->xh)
        return nk_xhttp_read(x->xh, buf, len);
    if (x->dnstt_vless) {
        ssize_t n;
        do {
            n = recv(x->fd, buf, len, 0);
        } while (n < 0 && errno == EINTR);
        return n;
    }
    return -1;
}

static int link_raw_write_all(void *ctx, const void *buf, size_t len)
{
    nk_link *x = (nk_link *)ctx;
    char err[256] = { 0 };
    if (x->raw)
        return nk_hconn_write(&x->raw->stream, buf, len, err, sizeof(err));
    if (x->ms)
        return nk_h2mux_write(x->ms, buf, len, err, sizeof(err));
    if (x->ws)
        return nk_ws_write(x->ws, buf, len, err, sizeof(err));
    if (x->grpc)
        return nk_grpc_write(x->grpc, buf, len, err, sizeof(err));
    if (x->xh)
        return nk_xhttp_post(x->xh, buf, len, err, sizeof(err));
    if (x->dnstt_vless)
        return nk_write_all(x->fd, buf, len);
    return -1;
}

static int link_venc_read_vless_resp(nk_venc_conn *vc, char *err, size_t errlen)
{
    uint8_t head[2];
    size_t got = 0;
    while (got < 2) {
        ssize_t n = nk_venc_conn_read(vc, head + got, 2 - got);
        if (n <= 0) {
            snprintf(err, errlen, "VLESS response header: stream closed");
            return -1;
        }
        got += (size_t)n;
    }
    if (head[0] != 0) {
        snprintf(err, errlen, "VLESS response version %u unsupported", head[0]);
        return -1;
    }
    size_t addon = head[1];
    while (addon) {
        uint8_t tmp[64];
        size_t want = addon > sizeof(tmp) ? sizeof(tmp) : addon;
        ssize_t n = nk_venc_conn_read(vc, tmp, want);
        if (n <= 0) {
            snprintf(err, errlen, "VLESS response addons truncated");
            return -1;
        }
        addon -= (size_t)n;
    }
    return 0;
}

int nk_link_open(nk_link *x, const char *host, int port, int udp, uint8_t header[320],
                 size_t *hlen, char *err, size_t errlen)
{
#ifdef NK_HY2
    if (x->hy2) {
        *hlen = 0;
        x->udp = udp;
        x->fd = nk_hy2_open(x->hy2, host, port, udp);
        if (x->fd >= 0)
            return 0;
        snprintf(err, errlen, "cannot allocate Hysteria 2 flow");
        return -1;
    }
#endif
    if (x->wg) {
        *hlen = 0;
        x->udp = udp;
        x->fd = nk_wg_open(x->wg, host, port, udp);
        if (x->fd >= 0)
            return 0;
        snprintf(err, errlen, "cannot open WireGuard stream");
        return -1;
    }
    if (x->dnstt && !x->dnstt_vless) {
        if (udp) {
            snprintf(err, errlen, "standalone dnstt/noizdns is TCP-only");
            return -1;
        }
        *hlen = 0;
        x->fd = nk_dnstt_open(x->dnstt, host, port);
        if (x->fd >= 0)
            return 0;
        snprintf(err, errlen, "cannot open dnstt stream");
        return -1;
    }
    if (x->anytls) {
        *hlen = 0;
        x->udp = udp;
        x->anytls_s = nk_anytls_pool_open(x->anytls, host, port, udp, err, errlen);
        return x->anytls_s ? 0 : -1;
    }
    if (x->smux) {
        *hlen = 0;
        x->udp = udp;
        x->smux_s = nk_smux_pool_open(x->smux, host, port, udp, err, errlen);
        return x->smux_s ? 0 : -1;
    }
    uint8_t uuid[16];
    if (!x->ob->uuid || nk_uuid_parse(x->ob->uuid, uuid)) {
        snprintf(err, errlen, "invalid VLESS request");
        return -1;
    }
    if (x->vision) {
        *hlen = 0;
        x->udp = udp;
        return nk_vision_link_open(x->vision, x->ob, uuid, host, port, udp, err, errlen);
    }
    if (!(*hlen = nk_vless_build_request(header, 320, uuid, udp ? 2 : 1, host, port))) {
        snprintf(err, errlen, "invalid VLESS request");
        return -1;
    }
    int rc = 0;
    if (x->dnstt) {
        x->fd = nk_dnstt_open(x->dnstt, host, port);
        if (x->fd < 0) {
            snprintf(err, errlen, "cannot open dnstt VLESS stream");
            return -1;
        }
    } else if (x->raw) {
        const nk_tls_cfg *tls = x->ob->security == NK_SEC_NONE ? NULL : &x->raw->tls;
        nk_hconn *c = &x->raw->stream;
        if (nk_hconn_open_raw(c, x->ob->addr, x->ob->port, tls, err, errlen) < 0)
            return -1;
    } else if (x->ws) {
        rc = nk_ws_open(x->ws, err, errlen);
    } else if (x->grpc) {
        rc = nk_grpc_open(x->grpc, err, errlen);
    } else if (x->h2mux) {
        x->ms = nk_h2mux_open(x->h2mux, err, errlen);
        rc = x->ms ? 0 : -1;
    } else {
        rc = nk_xhttp_open_down(x->xh, err, errlen);
    }
    if (rc < 0)
        return -1;

    if (x->venc) {
        nk_venc_io io;
        io.ctx = x;
        io.read = link_raw_read;
        io.write_all = link_raw_write_all;
        x->venc_conn = nk_venc_client_handshake(x->venc, io, err, errlen);
        if (!x->venc_conn)
            return -1;
    }

    if (x->raw && !udp) {
        /* Server-first TCP protocols need the destination before any payload.
         * UDP keeps the request and its first length-prefixed datagram together. */
        if (nk_link_post(x, header, *hlen, err, errlen) < 0)
            return -1;
        *hlen = 0;
    }
    return 0;
}

void nk_link_abort(nk_link *x)
{
    if (!x)
        return;
    if (x->vision) {
        nk_vision_link_abort(x->vision);
        return;
    }
    if (x->ms) {
        nk_h2mux_abort(x->ms);
        return;
    }
    if (x->anytls_s) {
        nk_anytls_stream_abort(x->anytls_s);
        return;
    }
    if (x->smux_s) {
        nk_smux_stream_abort(x->smux_s);
        return;
    }
    if (x->xh) {
        nk_xhttp_abort(x->xh);
        return;
    }
    int fd = nk_link_down_fd(x);
    if (fd >= 0)
        shutdown(fd, SHUT_RDWR);
}

void nk_link_free(nk_link *x)
{
    if (!x)
        return;
    if (x->venc_conn)
        nk_venc_conn_free(x->venc_conn);
    if (x->fd >= 0)
        close(x->fd);
    if (x->vision)
        nk_vision_link_free(x->vision);
    if (x->raw) {
        nk_hconn_close(&x->raw->stream);
        free(x->raw);
    }
    if (x->ms)
        nk_h2mux_close(x->ms);
    if (x->anytls_s)
        nk_anytls_stream_close(x->anytls_s);
    if (x->smux_s)
        nk_smux_stream_close(x->smux_s);
    if (x->ws)
        nk_ws_free(x->ws);
    if (x->grpc)
        nk_grpc_free(x->grpc);
    if (x->xh)
        nk_xhttp_free(x->xh);
    free(x);
}

int nk_link_down_fd(const nk_link *x)
{
    if (x->vision)
        return nk_vision_link_fd(x->vision);
    if (x->raw)
        return x->raw->stream.fd;
    if (x->ms || x->smux_s || x->anytls_s)
        return -1;
    if (x->ws)
        return nk_ws_fd(x->ws);
    if (x->grpc)
        return nk_grpc_fd(x->grpc);
    return x->xh ? nk_xhttp_down_fd(x->xh) : x->fd;
}

int nk_link_packet_size(const nk_link *x)
{
    if (x->h2mux)
        return nk_h2mux_packet_size(x->h2mux);
    return x->xh ? nk_xhttp_packet_size(x->xh) : 16384;
}

int nk_link_begin_down(nk_link *x, char *err, size_t errlen)
{
    if (x->venc_conn)
        return link_venc_read_vless_resp(x->venc_conn, err, errlen);
    if (x->vision)
        return nk_vision_link_begin_down(x->vision, err, errlen);
    if (x->raw)
        return nk_vless_read_response(&x->raw->stream, err, errlen);
    if (x->ms)
        return nk_h2mux_begin_down(x->ms, err, errlen);
    if (x->anytls_s)
        return nk_anytls_stream_begin_down(x->anytls_s, err, errlen);
    if (x->smux_s)
        return nk_smux_stream_begin_down(x->smux_s, err, errlen);
    if (x->ws)
        return nk_ws_begin_down(x->ws, err, errlen);
    if (x->grpc)
        return nk_grpc_begin_down(x->grpc, err, errlen);
    if (x->dnstt_vless) {
        uint8_t hdr[2];
        if (nk_read_full(x->fd, hdr, 2) != 0 || hdr[0] != 0) {
            snprintf(err, errlen, "dnstt vless: invalid response");
            return -1;
        }
        uint8_t skip[256];
        if (hdr[1] && nk_read_full(x->fd, skip, hdr[1]) != 0) {
            snprintf(err, errlen, "dnstt vless: truncated response");
            return -1;
        }
        return 0;
    }
    return x->xh ? nk_xhttp_begin_down(x->xh, err, errlen) : 0;
}

ssize_t nk_link_read(nk_link *x, void *buf, size_t len)
{
    if (x->venc_conn)
        return nk_venc_conn_read(x->venc_conn, buf, len);
    if (x->vision)
        return nk_vision_link_read(x->vision, buf, len);
    if (x->raw)
        return nk_hconn_read_body(&x->raw->stream, buf, len);
    if (x->ms)
        return nk_h2mux_read(x->ms, buf, len);
    if (x->anytls_s)
        return nk_anytls_stream_read(x->anytls_s, buf, len);
    if (x->smux_s)
        return nk_smux_stream_read(x->smux_s, buf, len);
    if (x->ws)
        return nk_ws_read(x->ws, buf, len);
    if (x->grpc)
        return nk_grpc_read(x->grpc, buf, len);
    if (x->xh)
        return nk_xhttp_read(x->xh, buf, len);
    if (!x->udp) {
        ssize_t n;
        do {
            n = recv(x->fd, buf, len, 0);
        } while (n < 0 && errno == EINTR);
        return n;
    }
    /* Both UDP consumers accept a two-byte length followed by the datagram. */
    if (len <= 2)
        return -1;
    uint8_t *b = buf;
    for (;;) {
        ssize_t n;
        do {
            n = recv(x->fd, b + 2, len - 2, MSG_TRUNC);
        } while (n < 0 && errno == EINTR);
        if (n <= 0)
            return -1;
        if ((size_t)n > len - 2)
            continue; /* drop oversized datagram without killing UDP session */
        b[0] = (uint8_t)(n >> 8);
        b[1] = (uint8_t)n;
        return n + 2;
    }
}

int nk_link_post(nk_link *x, const void *data, size_t len, char *err, size_t errlen)
{
    if (x->venc_conn)
        return nk_venc_conn_write(x->venc_conn, data, len, err, errlen);
    if (x->vision)
        return nk_vision_link_write(x->vision, data, len, err, errlen);
    if (x->raw)
        return nk_hconn_write(&x->raw->stream, data, len, err, errlen);
    if (x->ms)
        return nk_h2mux_write(x->ms, data, len, err, errlen);
    if (x->anytls_s)
        return nk_anytls_stream_write(x->anytls_s, data, len, err, errlen);
    if (x->smux_s)
        return nk_smux_stream_write(x->smux_s, data, len, err, errlen);
    if (x->ws)
        return nk_ws_write(x->ws, data, len, err, errlen);
    if (x->grpc)
        return nk_grpc_write(x->grpc, data, len, err, errlen);
    if (x->xh)
        return nk_xhttp_post(x->xh, data, len, err, errlen);
    if (!nk_write_all(x->fd, data, len))
        return 0;
    snprintf(err, errlen, "%s stream: %s",
             x->wg ? "WireGuard" : (x->dnstt ? "dnstt" : "Hysteria 2"), strerror(errno));
    return -1;
}

int nk_link_post_udp(nk_link *x, uint8_t *scratch, const uint8_t *header, size_t hlen,
                     const uint8_t *data, size_t len)
{
    if (x->vision) {
        char err[256];
        if (nk_vision_link_post_udp(x->vision, data, len, err, sizeof(err)) != 0) {
            NK_LOGW("udp up: %s", err);
            return -1;
        }
        return 0;
    }
    if (x->xh && !x->venc_conn)
        return nk_vless_post_udp(x->xh, scratch, header, hlen, data, len);
    if (x->venc_conn || x->raw || x->ms || x->smux_s || x->anytls_s || x->ws || x->grpc || x->dnstt_vless) {
        size_t max = (size_t)nk_link_packet_size(x);
        if (len > 65535 || hlen + 2 > max)
            return -1;
        memcpy(scratch, header, hlen);
        scratch[hlen++] = (uint8_t)(len >> 8);
        scratch[hlen++] = (uint8_t)len;
        size_t take = len < max - hlen ? len : max - hlen;
        memcpy(scratch + hlen, data, take);
        char err[256];
        const uint8_t *chunk = scratch;
        for (;;) {
            if (nk_link_post(x, chunk, hlen + take, err, sizeof(err)) != 0) {
                NK_LOGW("udp up: %s", err);
                return -1;
            }
            len -= take;
            if (!len)
                return 0;
            data += take;
            chunk = data;
            hlen = 0;
            take = len < max ? len : max;
        }
    }
    return len && len <= 4094 && send(x->fd, data, len, NK_MSG_NOSIGNAL) == (ssize_t)len ? 0 : -1;
}
