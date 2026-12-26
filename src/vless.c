/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>

#define VLESS_CMD_TCP 1
#define VLESS_CMD_UDP 2

size_t nk_vless_build_request(unsigned char *buf, size_t cap, const uint8_t uuid[16],
                              int command, const char *host, int port)
{
    if (!buf || !uuid || !host || !*host || port < 1 || port > 65535 ||
        cap < 1 + 16 + 1 + 1 + 2 + 1 + 1 + 255)
        return 0;
    size_t o = 0;
    buf[o++] = 0; /* version */
    memcpy(buf + o, uuid, 16);
    o += 16;
    buf[o++] = 0; /* addons length */
    buf[o++] = (unsigned char)command;
    buf[o++] = (unsigned char)((port >> 8) & 0xFF);
    buf[o++] = (unsigned char)(port & 0xFF);

    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, host, &v4) == 1) {
        buf[o++] = 1;
        memcpy(buf + o, &v4, 4);
        o += 4;
    } else if (inet_pton(AF_INET6, host, &v6) == 1) {
        buf[o++] = 3;
        memcpy(buf + o, &v6, 16);
        o += 16;
    } else {
        size_t n = strlen(host);
        if (n == 0 || n > 255 || o + 2 + n > cap)
            return 0;
        buf[o++] = 2;
        buf[o++] = (unsigned char)n;
        memcpy(buf + o, host, n);
        o += n;
    }
    return o;
}

/* One VLESS datagram can span several XHTTP uploads. The caller provides
 * one post-sized scratch buffer. Only the first chunk needs a copy. */
int nk_vless_post_udp(nk_xhttp *xh, uint8_t *scratch, const uint8_t *header, size_t hlen,
                      const uint8_t *data, size_t len)
{
    size_t max = (size_t)nk_xhttp_packet_size(xh);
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
        if (nk_xhttp_post(xh, chunk, hlen + take, err, sizeof(err)) != 0) {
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

int nk_vless_read_response(nk_hconn *c, char *err, size_t errlen)
{
    unsigned char head[2];
    size_t got = 0;
    while (got < 2) {
        ssize_t n = nk_hconn_read_body(c, head + got, 2 - got);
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
        unsigned char tmp[64];
        size_t want = addon > sizeof(tmp) ? sizeof(tmp) : addon;
        ssize_t n = nk_hconn_read_body(c, tmp, want);
        if (n <= 0) {
            snprintf(err, errlen, "VLESS response addons truncated");
            return -1;
        }
        addon -= (size_t)n;
    }
    return 0;
}
