/* SPDX-License-Identifier: MPL-2.0 */
#ifdef NK_HY2
#include "hy2_wire.h"
#include <inttypes.h>
#include <nghttp3/nghttp3.h>
#include <strings.h>

/* All outbound lengths fit the two-byte QUIC varint form. */
static size_t put_int(uint8_t *out, size_t n)
{
    if (n < 64) {
        out[0] = (uint8_t)n;
        return 1;
    }
    out[0] = 0x40 | (uint8_t)(n >> 8);
    out[1] = (uint8_t)n;
    return 2;
}

static int get_int(const uint8_t *in, size_t len, size_t *off, uint64_t *n)
{
    if (*off >= len)
        return 0;
    size_t width = 1u << (in[*off] >> 6);
    if (len - *off < width)
        return 0;
    *n = in[(*off)++] & 63;
    while (--width)
        *n = (*n << 8) | in[(*off)++];
    return 1;
}

/* Static-only QPACK. Literal field lines with literal names, never indexed. */
static size_t prefix(uint8_t *p, unsigned mask, unsigned bits, size_t n)
{
    if (n < mask) {
        *p = (uint8_t)(bits | n);
        return 1;
    }
    size_t i = 1;
    *p = (uint8_t)(bits | mask);
    n -= mask;
    while (n >= 128) {
        p[i++] = (uint8_t)(n | 128);
        n >>= 7;
    }
    p[i++] = (uint8_t)n;
    return i;
}

static size_t literal(uint8_t *p, const char *name, const char *value)
{
    size_t n = strlen(name), v = strlen(value);
    size_t pos = prefix(p, 7, 0x30, n);
    memcpy(p + pos, name, n);
    pos += n;
    pos += prefix(p + pos, 127, 0, v);
    memcpy(p + pos, value, v);
    return pos + v;
}

static void fill_ascii_pad(uint8_t *dst, size_t len)
{
    static const char alpha[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    uint8_t rnd[256];
    size_t pos = 0;
    while (pos < len) {
        size_t chunk = len - pos > sizeof(rnd) ? sizeof(rnd) : len - pos;
        if (nk_rand_bytes(rnd, chunk) != 0) {
            memset(dst + pos, 'x', chunk);
        } else {
            for (size_t i = 0; i < chunk; i++)
                dst[pos + i] = (uint8_t)alpha[rnd[i] % (sizeof(alpha) - 1)];
        }
        pos += chunk;
    }
}

size_t hy2_auth_request(uint8_t buf[HY2_AUTH_CAP], const char *auth, uint64_t rx_bps)
{
    if (!auth || !*auth || strlen(auth) > 1024 || nk_has_ctl(auth))
        return 0;
    size_t plen = (size_t)nk_range_rand(64, 256);
    char pad[257];
    char rx_str[32];
    snprintf(rx_str, sizeof(rx_str), "%" PRIu64, rx_bps);
    fill_ascii_pad((uint8_t *)pad, plen);
    pad[plen] = 0;
    buf[0] = 1; /* HEADERS */
    buf[3] = buf[4] = 0; /* required insert count and base */
    size_t n = 5;
    n += literal(buf + n, ":method", "POST");
    n += literal(buf + n, ":scheme", "https");
    n += literal(buf + n, ":authority", "hysteria");
    n += literal(buf + n, ":path", "/auth");
    n += literal(buf + n, "hysteria-auth", auth);
    n += literal(buf + n, "hysteria-cc-rx", rx_str);
    n += literal(buf + n, "hysteria-padding", pad);
    put_int(buf + 1, n - 3);
    return n;
}

static int equal(nghttp3_rcbuf *s, const char *value)
{
    nghttp3_vec v = nghttp3_rcbuf_get_buf(s);
    return v.len == strlen(value) && !strncasecmp((const char *)v.base, value, v.len);
}

static int parse_u64_buf(const uint8_t *p, size_t len, uint64_t *out)
{
    if (!len || len > 20)
        return 0;
    uint64_t v = 0;
    for (size_t i = 0; i < len; i++) {
        if (p[i] < '0' || p[i] > '9')
            return 0;
        uint64_t d = (uint64_t)(p[i] - '0');
        if (v > (UINT64_MAX - d) / 10ULL)
            return 0;
        v = v * 10ULL + d;
    }
    *out = v;
    return 1;
}

/* Return 0 for an incomplete frame, 1 for accepted and -1 for rejection. */
int hy2_auth_reply(const uint8_t *buf, size_t len, int *udp, uint64_t *remote_rx, int *remote_auto)
{
    uint64_t type, size;
    size_t off = 0;
    if (!get_int(buf, len, &off, &type) || !get_int(buf, len, &off, &size))
        return 0;
    if (type != 1 || size > 16384)
        return -1;
    if (size > len - off)
        return 0;
    nghttp3_qpack_decoder *dec = NULL;
    nghttp3_qpack_stream_context *s = NULL;
    int rc = -1, status = 0;
    *udp = 0;
    if (remote_rx)
        *remote_rx = 0;
    if (remote_auto)
        *remote_auto = 0;
    if (nghttp3_qpack_decoder_new(&dec, 0, 0, nghttp3_mem_default()) ||
        nghttp3_qpack_stream_context_new(&s, 0, nghttp3_mem_default()))
        goto out;
    for (;;) {
        nghttp3_qpack_nv nv;
        uint8_t flags = 0;
        nghttp3_ssize used = nghttp3_qpack_decoder_read_request(dec, s, &nv, &flags,
                                                               buf + off, (size_t)size, 1);
        if (used < 0 || (uint64_t)used > size || (flags & NGHTTP3_QPACK_DECODE_FLAG_BLOCKED))
            break;
        size -= (size_t)used;
        off += (size_t)used;
        if (flags & NGHTTP3_QPACK_DECODE_FLAG_EMIT) {
            if (equal(nv.name, ":status"))
                status = !status && equal(nv.value, "233") ? 1 : -1;
            else if (equal(nv.name, "hysteria-udp"))
                *udp = equal(nv.value, "true") || equal(nv.value, "1");
            else if (equal(nv.name, "hysteria-cc-rx")) {
                if (equal(nv.value, "auto")) {
                    if (remote_auto)
                        *remote_auto = 1;
                    if (remote_rx)
                        *remote_rx = 0;
                } else {
                    nghttp3_vec v = nghttp3_rcbuf_get_buf(nv.value);
                    uint64_t rx = 0;
                    if (parse_u64_buf(v.base, v.len, &rx)) {
                        if (remote_rx)
                            *remote_rx = rx;
                        if (remote_auto)
                            *remote_auto = 0;
                    }
                }
            }
            nghttp3_rcbuf_decref(nv.name);
            nghttp3_rcbuf_decref(nv.value);
        }
        if (flags & NGHTTP3_QPACK_DECODE_FLAG_FINAL) {
            if (status == 1 && !size)
                rc = 1;
            break;
        }
        if (!used && !flags)
            break;
    }
out:
    if (s)
        nghttp3_qpack_stream_context_del(s);
    if (dec)
        nghttp3_qpack_decoder_del(dec);
    return rc;
}

size_t hy2_put_address(uint8_t *buf, const char *address)
{
    size_t n = strlen(address);
    size_t off = put_int(buf, n);
    memcpy(buf + off, address, n);
    return off + n;
}

int hy2_get_address(const uint8_t *buf, size_t len)
{
    size_t off = 0;
    uint64_t size;
    if (!get_int(buf, len, &off, &size) || !size || size > 2048 || size > len - off)
        return -1;
    return (int)(off + size);
}

size_t hy2_tcp_request(uint8_t *buf, const char *address)
{
    size_t n = put_int(buf, 0x401);
    n += hy2_put_address(buf + n, address);
    n += put_int(buf + n, 64);
    fill_ascii_pad(buf + n, 64);
    return n + 64;
}

int hy2_tcp_reply(const uint8_t *buf, size_t len)
{
    if (!len)
        return 0;
    if (buf[0])
        return -1;
    size_t off = 1;
    for (unsigned i = 0; i < 2; ++i) {
        uint64_t n;
        if (!get_int(buf, len, &off, &n))
            return 0;
        if (n > (i ? 4096u : 2048u))
            return -1;
        if (n > len - off)
            return 0;
        off += (size_t)n;
    }
    return (int)off;
}
#endif
