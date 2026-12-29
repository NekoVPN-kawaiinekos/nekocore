/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <time.h>

/* VLESS XTLS-Vision (xtls-rprx-vision / xtls-rprx-vision-udp443) and XUDP.
 *
 * Wire-compatible with Xray-core's Vision framing:
 *   - VLESS addons protobuf: 0x12 0x0a 0x10 "xtls-rprx-vision"
 *   - First padded block in each direction begins with the 16-byte raw UUID
 *   - Each padded block: [cmd:1][content_len:2 BE][pad_len:2 BE][content][pad]
 *       cmd 0x00 = CommandPaddingContinue
 *       cmd 0x01 = CommandPaddingEnd (continue unpadded over outer TLS)
 *       cmd 0x02 = CommandPaddingDirect (switch to raw TCP, suppress outer close_notify)
 *   - Inner TLS 1.3 detection across first 8 packets enables direct splice
 *     once inner Application Data (0x17 0x03 0x03) is seen and cipher != 0x1305.
 *   - UDP uses Xray's single-target XUDP framing (VLESS RequestCommandMux = 0x03). */

#define VISION_CMD_CONTINUE 0x00u
#define VISION_CMD_END      0x01u
#define VISION_CMD_DIRECT   0x02u

#define VISION_MAX_BLOCK    8192u
#define VISION_HDR_MAX      21u /* 16-byte UUID + 5-byte block header */
#define VISION_MAX_CONTENT  (VISION_MAX_BLOCK - VISION_HDR_MAX)

#define VISION_SEED_THRESH  900u
#define VISION_SEED_LONG    500u
#define VISION_SEED_BASE    900u
#define VISION_SEED_SHORT   256u

#define XUDP_STATUS_NEW       0x01u
#define XUDP_STATUS_KEEP      0x02u
#define XUDP_STATUS_END       0x03u
#define XUDP_STATUS_KEEPALIVE 0x04u
#define XUDP_OPT_DATA         0x01u
#define XUDP_NET_UDP          0x02u

int nk_vision_is_flow(const char *flow)
{
    if (!flow || !*flow)
        return 0;
    if (!strcmp(flow, "xtls-rprx-vision"))
        return 1;
    if (!strcmp(flow, "xtls-rprx-vision-udp443"))
        return 2;
    return 0;
}

void nk_vision_init(nk_vision_state *st, const uint8_t uuid[16], int is_server)
{
    memset(st, 0, sizeof(*st));
    memcpy(st->uuid, uuid, 16);
    st->is_server = is_server ? 1 : 0;
    st->filter_left = 8;
    st->rem_server_hello = -1;
    st->write_filter_tls = 1;
    st->read_filter_tls = 1;
    pthread_mutex_init(&st->lock, NULL);
    st->lock_init = 1;
}

void nk_vision_destroy(nk_vision_state *st)
{
    if (!st)
        return;
    if (st->lock_init) {
        pthread_mutex_destroy(&st->lock);
        st->lock_init = 0;
    }
}

static int find_tls13_ext(const uint8_t *buf, size_t len, uint8_t tail[5], size_t *tail_len)
{
    static const uint8_t needle[6] = { 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04 };
    if (!len)
        return 0;

    /* Check matches spanning previous tail + start of new buf. */
    if (*tail_len > 0) {
        uint8_t comb[10];
        size_t take = len < 5 ? len : 5;
        memcpy(comb, tail, *tail_len);
        memcpy(comb + *tail_len, buf, take);
        size_t clen = *tail_len + take;
        if (clen >= 6) {
            for (size_t i = 0; i + 6 <= clen; i++) {
                if (memcmp(comb + i, needle, 6) == 0)
                    return 1;
            }
        }
    }
    for (size_t i = 0; i + 6 <= len; i++) {
        if (memcmp(buf + i, needle, 6) == 0)
            return 1;
    }

    /* Update rolling 5-byte tail for cross-chunk scanning. */
    if (len >= 5) {
        memcpy(tail, buf + len - 5, 5);
        *tail_len = 5;
    } else {
        size_t keep = *tail_len + len > 5 ? 5 - len : *tail_len;
        if (keep && *tail_len > keep)
            memmove(tail, tail + (*tail_len - keep), keep);
        memcpy(tail + keep, buf, len);
        *tail_len = keep + len;
    }
    return 0;
}

void nk_vision_filter_tls(nk_vision_state *st, const uint8_t *buf, size_t len)
{
    if (!st || !buf || !len)
        return;
    pthread_mutex_lock(&st->lock);
    if (st->filter_left <= 0) {
        pthread_mutex_unlock(&st->lock);
        return;
    }
    st->filter_left--;

    /* Continue scanning a split ServerHello across chunks. */
    if (st->rem_server_hello > 0) {
        size_t scan = len < (size_t)st->rem_server_hello ? len : (size_t)st->rem_server_hello;
        if (find_tls13_ext(buf, scan, st->sh_tail, &st->sh_tail_len)) {
            if (st->cipher != 0x1305u)
                st->enable_xtls = 1;
        }
        st->rem_server_hello -= (int32_t)scan;
        pthread_mutex_unlock(&st->lock);
        return;
    }

    if (len >= 6 && buf[0] == 0x16 && buf[1] == 0x03) {
        if (buf[5] == 0x01) {
            /* ClientHello */
            st->is_tls = 1;
        } else if (buf[2] == 0x03 && buf[5] == 0x02) {
            /* ServerHello (TLS 1.2+ record version 0x0303) */
            st->is_tls = 1;
            st->is_tls12_or_above = 1;
            int32_t rec_total = 5 + (((int32_t)buf[3] << 8) | buf[4]);
            st->sh_tail_len = 0;
            size_t ext_start = 0;
            if (len >= 44) {
                size_t sid_len = buf[43];
                if (44 + sid_len + 2 <= len) {
                    st->cipher = (uint16_t)(((uint16_t)buf[44 + sid_len] << 8) |
                                            buf[45 + sid_len]);
                    ext_start = 44 + sid_len + 2;
                }
            }
            size_t scan_end = len < (size_t)rec_total ? len : (size_t)rec_total;
            if (ext_start < scan_end) {
                if (find_tls13_ext(buf + ext_start, scan_end - ext_start, st->sh_tail,
                                   &st->sh_tail_len)) {
                    if (st->cipher != 0x1305u)
                        st->enable_xtls = 1;
                }
            }
            st->rem_server_hello = rec_total - (int32_t)scan_end;
        }
    }
    pthread_mutex_unlock(&st->lock);
}

static size_t pick_padding_len(size_t content_len, int long_pad, size_t overhead)
{
    size_t pad = 0;
    if (content_len < VISION_SEED_THRESH && long_pad) {
        pad = (size_t)(nk_rand32() % VISION_SEED_LONG) + VISION_SEED_BASE - content_len;
    } else {
        pad = (size_t)(nk_rand32() % VISION_SEED_SHORT);
    }
    size_t max_pad = VISION_MAX_BLOCK > overhead + content_len
                         ? VISION_MAX_BLOCK - overhead - content_len
                         : 0;
    if (pad > max_pad)
        pad = max_pad;
    if (pad > 65535u)
        pad = 65535u;
    return pad;
}

static int tls_write_all_cb(const nk_vision_io *io, const uint8_t *buf, size_t len)
{
    while (len) {
        ssize_t n = io->tls_write(io->ctx, buf, len);
        if (n <= 0)
            return -1;
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

static int emit_padded_block(nk_vision_state *st, const nk_vision_io *io,
                             const uint8_t *prefix, size_t prefix_len,
                             const uint8_t *content, size_t clen,
                             uint8_t cmd, int long_pad)
{
    int send_uuid = !st->write_uuid_sent;
    size_t oh = (send_uuid ? 16u : 0u) + 5u;
    size_t plen = pick_padding_len(clen, long_pad, oh);
    size_t total = prefix_len + oh + clen + plen;
    uint8_t stack_buf[VISION_MAX_BLOCK + 384];
    uint8_t *wire = total <= sizeof(stack_buf) ? stack_buf : (uint8_t *)malloc(total);
    if (!wire)
        return -1;

    size_t o = 0;
    if (prefix && prefix_len) {
        memcpy(wire + o, prefix, prefix_len);
        o += prefix_len;
    }
    if (send_uuid) {
        memcpy(wire + o, st->uuid, 16);
        o += 16;
        st->write_uuid_sent = 1;
    }
    wire[o++] = cmd;
    wire[o++] = (uint8_t)(clen >> 8);
    wire[o++] = (uint8_t)(clen & 0xffu);
    wire[o++] = (uint8_t)(plen >> 8);
    wire[o++] = (uint8_t)(plen & 0xffu);
    if (clen) {
        memcpy(wire + o, content, clen);
        o += clen;
    }
    if (plen) {
        if (nk_rand_bytes(wire + o, plen) != 0)
            memset(wire + o, 0, plen);
        o += plen;
    }

    int rc = tls_write_all_cb(io, wire, o);
    if (wire != stack_buf)
        free(wire);
    return rc;
}

/* Find the offset of the first inner TLS Application Data record (0x17 0x03 0x03)
 * following a leading ChangeCipherSpec / Handshake record in the same buffer. */
static size_t find_appdata_boundary(const uint8_t *buf, size_t len)
{
    if (len >= 3 && buf[0] == 0x17 && buf[1] == 0x03 && buf[2] == 0x03)
        return 0;
    /* Step across complete leading TLS records (e.g. ServerHello + CCS + AppData). */
    size_t pos = 0;
    while (pos + 5 <= len) {
        uint8_t rtype = buf[pos];
        if ((rtype != 0x14 && rtype != 0x16 && rtype != 0x17) || buf[pos + 1] != 0x03)
            break;
        if (rtype == 0x17 && buf[pos + 2] == 0x03)
            return pos;
        size_t rlen = ((size_t)buf[pos + 3] << 8) | buf[pos + 4];
        if (pos + 5 + rlen > len)
            break;
        pos += 5 + rlen;
    }
    return len;
}

static int vision_raw_write_all(int fd, const uint8_t *p, size_t len)
{
    while (len) {
        ssize_t w = send(fd, p, len, NK_MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pf = { fd, POLLOUT, 0 };
                int pr = poll(&pf, 1, -1);
                if (pr < 0 && errno != EINTR)
                    return -1;
                continue;
            }
            return -1;
        }
        if (w == 0)
            return -1;
        p += w;
        len -= (size_t)w;
    }
    return 0;
}

static ssize_t vision_raw_read_some(int fd, uint8_t *buf, size_t len)
{
    for (;;) {
        ssize_t n = recv(fd, buf, len, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pf = { fd, POLLIN, 0 };
                int pr = poll(&pf, 1, -1);
                if (pr < 0 && errno != EINTR)
                    return -1;
                continue;
            }
            return -1;
        }
        return n;
    }
}

int nk_vision_write(nk_vision_state *st, const nk_vision_io *io,
                    const uint8_t *prefix, size_t prefix_len,
                    const uint8_t *data, size_t len, char *err, size_t errlen)
{
    if (!st || !io) {
        snprintf(err, errlen, "vision: invalid state");
        return -1;
    }
    if (st->writer_direct) {
        if (len && vision_raw_write_all(io->raw_fd, data, len) != 0) {
            snprintf(err, errlen, "vision: direct write failed");
            return -1;
        }
        return 0;
    }
    if (st->writer_plain) {
        if (len && tls_write_all_cb(io, data, len) != 0) {
            snprintf(err, errlen, "vision: tls write failed");
            return -1;
        }
        return 0;
    }

    /* Empty flush (e.g. server-first protocol timer): emit 0-byte continue block. */
    if (len == 0) {
        if (emit_padded_block(st, io, prefix, prefix_len, NULL, 0, VISION_CMD_CONTINUE, 1) != 0) {
            snprintf(err, errlen, "vision: padding flush failed");
            return -1;
        }
        return 0;
    }

    if (st->write_filter_tls) {
        nk_vision_filter_tls(st, data, len);
        pthread_mutex_lock(&st->lock);
        if (st->filter_left <= 0)
            st->write_filter_tls = 0;
        pthread_mutex_unlock(&st->lock);
    }

    size_t off = 0;
    while (off < len) {
        if (st->writer_direct) {
            if (vision_raw_write_all(io->raw_fd, data + off, len - off) != 0) {
                snprintf(err, errlen, "vision: direct write failed");
                return -1;
            }
            return 0;
        }
        if (st->writer_plain) {
            if (tls_write_all_cb(io, data + off, len - off) != 0) {
                snprintf(err, errlen, "vision: tls write failed");
                return -1;
            }
            return 0;
        }

        const uint8_t *cur = data + off;
        size_t rem = len - off;
        size_t chunk = rem;

        pthread_mutex_lock(&st->lock);
        int is_tls = st->is_tls;
        int enable_xtls = st->enable_xtls;
        int filter_done = (st->filter_left <= 0);
        pthread_mutex_unlock(&st->lock);

        int is_app = 0;
        if (st->wr_app_rem > 0) {
            is_app = 1;
            if (rem > st->wr_app_rem)
                chunk = st->wr_app_rem;
        } else if (is_tls) {
            size_t app_at = find_appdata_boundary(cur, rem);
            if (app_at > 0 && app_at < rem) {
                /* Send pre-AppData records (e.g. ServerHello/CCS) first so the
                 * AppData record starts cleanly on its own Vision block. */
                chunk = app_at;
            } else if (app_at == 0) {
                is_app = 1;
                if (rem >= 5) {
                    size_t rec_total = 5u + (((size_t)cur[3] << 8) | cur[4]);
                    if (rec_total < rem)
                        chunk = rec_total;
                    else if (rec_total > rem)
                        st->wr_app_rem = rec_total;
                }
            }
        }

        /* Reshape chunks > VISION_MAX_CONTENT (8171B). */
        int is_final_app_piece = is_app;
        if (chunk > VISION_MAX_CONTENT) {
            if (is_app && st->wr_app_rem == 0)
                st->wr_app_rem = chunk;
            chunk = VISION_MAX_CONTENT;
            is_final_app_piece = 0;
        } else if (is_app && st->wr_app_rem > 0) {
            if (chunk < st->wr_app_rem)
                is_final_app_piece = 0;
        }

        uint8_t cmd = VISION_CMD_CONTINUE;
        int long_pad = 1;
        if (is_tls) {
            if (is_final_app_piece) {
                cmd = enable_xtls ? VISION_CMD_DIRECT : VISION_CMD_END;
                long_pad = 0;
            }
        } else if (filter_done) {
            cmd = VISION_CMD_END;
            long_pad = 0;
        }

        const uint8_t *pfx = (off == 0) ? prefix : NULL;
        size_t pfx_len = (off == 0) ? prefix_len : 0;
        if (emit_padded_block(st, io, pfx, pfx_len, cur, chunk, cmd, long_pad) != 0) {
            snprintf(err, errlen, "vision: write block failed");
            return -1;
        }
        if (st->wr_app_rem > 0)
            st->wr_app_rem = st->wr_app_rem > chunk ? st->wr_app_rem - chunk : 0;
        off += chunk;

        if (cmd == VISION_CMD_DIRECT) {
            if (io->suppress_close_notify)
                io->suppress_close_notify(io->ctx);
            st->writer_direct = 1;
        } else if (cmd == VISION_CMD_END) {
            st->writer_plain = 1;
        }
    }
    return 0;
}

static ssize_t read_dec_some(nk_vision_state *st, const nk_vision_io *io)
{
    if (st->dec_pos < st->dec_len)
        return (ssize_t)(st->dec_len - st->dec_pos);
    ssize_t n = io->tls_read(io->ctx, st->dec_buf, sizeof(st->dec_buf));
    if (n <= 0)
        return n;
    st->dec_pos = 0;
    st->dec_len = (size_t)n;
    return n;
}

static int read_dec_exact(nk_vision_state *st, const nk_vision_io *io, uint8_t *out, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t avail = read_dec_some(st, io);
        if (avail <= 0)
            return -1;
        size_t take = (size_t)avail < (n - got) ? (size_t)avail : (n - got);
        if (out)
            memcpy(out + got, st->dec_buf + st->dec_pos, take);
        st->dec_pos += take;
        got += take;
    }
    return 0;
}

static int finish_unpad_block(nk_vision_state *st, const nk_vision_io *io)
{
    /* Skip trailing padding bytes of the current block. */
    if (st->unpad_pad_rem > 0) {
        if (read_dec_exact(st, io, NULL, st->unpad_pad_rem) != 0)
            return -1;
        st->unpad_pad_rem = 0;
    }
    st->unpad_mode = 0;
    if (st->unpad_cmd == VISION_CMD_DIRECT) {
        if (io->suppress_close_notify)
            io->suppress_close_notify(io->ctx);
        /* Carry over any decrypted trailing bytes (should be 0) and any
         * raw wire bytes already buffered by REALITY's socket reader. */
        st->raw_pos = 0;
        st->raw_len = 0;
        if (io->drain_raw)
            st->raw_len = io->drain_raw(io->ctx, st->raw_buf, sizeof(st->raw_buf));
        st->reader_direct = 1;
    } else if (st->unpad_cmd == VISION_CMD_END) {
        st->reader_plain = 1;
    }
    return 0;
}

ssize_t nk_vision_read(nk_vision_state *st, const nk_vision_io *io, uint8_t *buf, size_t len)
{
    if (!st || !io || !buf || !len)
        return -1;

    for (;;) {
        if (st->reader_direct) {
            if (st->raw_pos < st->raw_len) {
                size_t avail = st->raw_len - st->raw_pos;
                size_t take = avail < len ? avail : len;
                memcpy(buf, st->raw_buf + st->raw_pos, take);
                st->raw_pos += take;
                return (ssize_t)take;
            }
            return vision_raw_read_some(io->raw_fd, buf, len);
        }

        if (st->reader_plain) {
            if (st->dec_pos < st->dec_len) {
                size_t avail = st->dec_len - st->dec_pos;
                size_t take = avail < len ? avail : len;
                memcpy(buf, st->dec_buf + st->dec_pos, take);
                st->dec_pos += take;
                return (ssize_t)take;
            }
            return io->tls_read(io->ctx, buf, len);
        }

        /* Unpadding state machine */
        if (st->unpad_mode == 0) {
            if (!st->read_uuid_seen) {
                uint8_t got_uuid[16];
                if (read_dec_exact(st, io, got_uuid, 16) != 0)
                    return -1;
                if (nk_ct_memcmp(got_uuid, st->uuid, 16) != 0)
                    return -1;
                st->read_uuid_seen = 1;
            }
            uint8_t bhdr[5];
            if (read_dec_exact(st, io, bhdr, 5) != 0)
                return 0; /* clean EOF on block boundary */
            st->unpad_cmd = bhdr[0];
            if (st->unpad_cmd > VISION_CMD_DIRECT)
                return -1;
            st->unpad_content_rem = ((size_t)bhdr[1] << 8) | bhdr[2];
            st->unpad_pad_rem = ((size_t)bhdr[3] << 8) | bhdr[4];
            st->unpad_mode = 1;
            if (st->unpad_content_rem == 0) {
                if (finish_unpad_block(st, io) != 0)
                    return -1;
                continue;
            }
        }

        /* Read available content bytes of current Vision block. */
        ssize_t avail = read_dec_some(st, io);
        if (avail <= 0)
            return -1;
        size_t take = (size_t)avail;
        if (take > st->unpad_content_rem)
            take = st->unpad_content_rem;
        if (take > len)
            take = len;
        memcpy(buf, st->dec_buf + st->dec_pos, take);
        st->dec_pos += take;
        st->unpad_content_rem -= take;

        if (st->read_filter_tls) {
            nk_vision_filter_tls(st, buf, take);
            pthread_mutex_lock(&st->lock);
            if (st->filter_left <= 0)
                st->read_filter_tls = 0;
            pthread_mutex_unlock(&st->lock);
        }

        if (st->unpad_content_rem == 0) {
            if (finish_unpad_block(st, io) != 0)
                return -1;
        }
        return (ssize_t)take;
    }
}

/* ================================================================== */
/* XUDP single-target framing (for UDP over xtls-rprx-vision)         */
/* ================================================================== */

size_t nk_xudp_encode_packet(uint8_t *out, size_t cap, int is_first,
                             const uint8_t global_id[8], const char *host, int port,
                             const uint8_t *payload, size_t plen)
{
    if (!out || !payload || plen > 65535u || cap < 12)
        return 0;
    size_t o = 2; /* reserve 2-byte metadata length */
    out[o++] = 0;
    out[o++] = 0; /* SessionID = 0 */
    if (is_first) {
        if (!host || !*host || port < 1 || port > 65535)
            return 0;
        out[o++] = XUDP_STATUS_NEW;
        out[o++] = XUDP_OPT_DATA;
        out[o++] = XUDP_NET_UDP;
        out[o++] = (uint8_t)((port >> 8) & 0xffu);
        out[o++] = (uint8_t)(port & 0xffu);
        struct in_addr v4;
        struct in6_addr v6;
        if (inet_pton(AF_INET, host, &v4) == 1) {
            if (o + 1 + 4 + 8 + 2 + plen > cap)
                return 0;
            out[o++] = 1;
            memcpy(out + o, &v4, 4);
            o += 4;
        } else if (inet_pton(AF_INET6, host, &v6) == 1) {
            if (o + 1 + 16 + 8 + 2 + plen > cap)
                return 0;
            out[o++] = 3;
            memcpy(out + o, &v6, 16);
            o += 16;
        } else {
            size_t hlen = strlen(host);
            if (!hlen || hlen > 255 || o + 2 + hlen + 8 + 2 + plen > cap)
                return 0;
            out[o++] = 2;
            out[o++] = (uint8_t)hlen;
            memcpy(out + o, host, hlen);
            o += hlen;
        }
        if (global_id) {
            memcpy(out + o, global_id, 8);
            o += 8;
        }
    } else {
        if (o + 2 + 2 + plen > cap)
            return 0;
        out[o++] = XUDP_STATUS_KEEP;
        out[o++] = XUDP_OPT_DATA;
    }
    size_t mlen = o - 2;
    out[0] = (uint8_t)(mlen >> 8);
    out[1] = (uint8_t)(mlen & 0xffu);
    out[o++] = (uint8_t)(plen >> 8);
    out[o++] = (uint8_t)(plen & 0xffu);
    if (plen) {
        memcpy(out + o, payload, plen);
        o += plen;
    }
    return o;
}

/* ================================================================== */
/* High-level client link wrapper for src/link.c                      */
/* ================================================================== */

struct nk_vision_link {
    nk_hconn stream;
    nk_tls_cfg tls;
    nk_vision_state st;
    nk_vision_io io;
    int vision_kind; /* 1=vision, 2=vision-udp443 */
    int udp;
    char udp_host[256];
    int udp_port;
    uint8_t global_id[8];
    int udp_first;

    uint8_t vless_hdr[320];
    size_t vless_hdr_len;
    pthread_mutex_t write_lock;
    pthread_cond_t hdr_cond;
    int hdr_sent;
    int aborted;

    /* XUDP downlink scratch buffer for delivering [2B len][payload] to nk_link_read */
    uint8_t xudp_out[65535 + 2];
    size_t xudp_pos, xudp_len;
};

static ssize_t link_tls_read(void *ctx, void *buf, size_t len)
{
    nk_hconn *c = (nk_hconn *)ctx;
    return nk_tls_read(c->tls, buf, len);
}

static ssize_t link_tls_write(void *ctx, const void *buf, size_t len)
{
    nk_hconn *c = (nk_hconn *)ctx;
    return nk_tls_write(c->tls, buf, len);
}

static void link_suppress_cn(void *ctx)
{
    nk_hconn *c = (nk_hconn *)ctx;
    nk_tls_suppress_close_notify(c->tls);
}

static size_t link_drain_raw(void *ctx, void *buf, size_t len)
{
    nk_hconn *c = (nk_hconn *)ctx;
    return nk_tls_drain_raw(c->tls, buf, len);
}

nk_vision_link *nk_vision_link_new(const nk_outbound *ob, const nk_tls_cfg *tls)
{
    int kind = nk_vision_is_flow(ob ? ob->flow : NULL);
    if (!kind)
        return NULL;
    nk_vision_link *v = (nk_vision_link *)calloc(1, sizeof(*v));
    if (!v)
        return NULL;
    v->stream.fd = -1;
    v->tls = *tls;
    v->tls.exact_records = 1;
    v->vision_kind = kind;
    v->udp_first = 1;
    pthread_mutex_init(&v->write_lock, NULL);
    pthread_cond_init(&v->hdr_cond, NULL);
    return v;
}

int nk_vision_link_open(nk_vision_link *v, const nk_outbound *ob, const uint8_t uuid[16],
                        const char *host, int port, int udp, char *err, size_t errlen)
{
    if (udp && port == 443 && v->vision_kind != 2) {
        snprintf(err, errlen, "xtls-rprx-vision blocks UDP:443");
        return -1;
    }
    if (ob->security == NK_SEC_NONE) {
        snprintf(err, errlen, "xtls-rprx-vision requires TLS 1.3 or REALITY");
        return -1;
    }
    if (nk_hconn_open_raw(&v->stream, ob->addr, ob->port, &v->tls, err, errlen) < 0)
        return -1;
    if (!nk_tls_is_tls13(v->stream.tls)) {
        snprintf(err, errlen, "xtls-rprx-vision requires outer TLS 1.3");
        nk_hconn_close(&v->stream);
        return -1;
    }
    nk_vision_init(&v->st, uuid, 0);
    v->io.raw_fd = v->stream.fd;
    v->io.tls_read = link_tls_read;
    v->io.tls_write = link_tls_write;
    v->io.suppress_close_notify = link_suppress_cn;
    v->io.drain_raw = link_drain_raw;
    v->io.ctx = &v->stream;

    v->udp = udp ? 1 : 0;
    if (udp) {
        snprintf(v->udp_host, sizeof(v->udp_host), "%s", host);
        v->udp_port = port;
        if (nk_rand_bytes(v->global_id, sizeof(v->global_id)) != 0)
            memset(v->global_id, 0, sizeof(v->global_id));
        v->vless_hdr_len = nk_vless_build_request_flow(v->vless_hdr, sizeof(v->vless_hdr), uuid,
                                                       3 /* MUX/XUDP */, host, port, ob->flow);
    } else {
        v->vless_hdr_len = nk_vless_build_request_flow(v->vless_hdr, sizeof(v->vless_hdr), uuid,
                                                       1 /* TCP */, host, port, ob->flow);
    }
    if (!v->vless_hdr_len) {
        snprintf(err, errlen, "vision: cannot build VLESS request header");
        nk_hconn_close(&v->stream);
        return -1;
    }
    return 0;
}

int nk_vision_link_fd(const nk_vision_link *v)
{
    return v ? v->stream.fd : -1;
}

void nk_vision_link_abort(nk_vision_link *v)
{
    if (!v)
        return;
    pthread_mutex_lock(&v->write_lock);
    v->aborted = 1;
    pthread_cond_broadcast(&v->hdr_cond);
    pthread_mutex_unlock(&v->write_lock);
    if (v->stream.fd >= 0)
        shutdown(v->stream.fd, SHUT_RDWR);
}

void nk_vision_link_free(nk_vision_link *v)
{
    if (!v)
        return;
    nk_hconn_close(&v->stream);
    nk_vision_destroy(&v->st);
    pthread_cond_destroy(&v->hdr_cond);
    pthread_mutex_destroy(&v->write_lock);
    free(v);
}

int nk_vision_link_write(nk_vision_link *v, const void *data, size_t len, char *err, size_t errlen)
{
    pthread_mutex_lock(&v->write_lock);
    if (v->aborted) {
        pthread_mutex_unlock(&v->write_lock);
        snprintf(err, errlen, "vision: aborted");
        return -1;
    }
    const uint8_t *pfx = !v->hdr_sent ? v->vless_hdr : NULL;
    size_t pfx_len = !v->hdr_sent ? v->vless_hdr_len : 0;
    int rc = nk_vision_write(&v->st, &v->io, pfx, pfx_len, (const uint8_t *)data, len, err, errlen);
    if (rc == 0 && !v->hdr_sent) {
        v->hdr_sent = 1;
        pthread_cond_broadcast(&v->hdr_cond);
    }
    pthread_mutex_unlock(&v->write_lock);
    return rc;
}

int nk_vision_link_post_udp(nk_vision_link *v, const uint8_t *data, size_t len, char *err,
                            size_t errlen)
{
    uint8_t stack_pkt[4096];
    size_t cap = len + 320;
    uint8_t *pkt = cap <= sizeof(stack_pkt) ? stack_pkt : (uint8_t *)malloc(cap);
    if (!pkt) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    size_t plen = nk_xudp_encode_packet(pkt, cap, v->udp_first, v->global_id, v->udp_host,
                                        v->udp_port, data, len);
    if (!plen) {
        if (pkt != stack_pkt)
            free(pkt);
        snprintf(err, errlen, "vision: invalid XUDP packet");
        return -1;
    }
    v->udp_first = 0;
    int rc = nk_vision_link_write(v, pkt, plen, err, errlen);
    if (pkt != stack_pkt)
        free(pkt);
    return rc;
}

int nk_vision_link_begin_down(nk_vision_link *v, char *err, size_t errlen)
{
    /* Wait briefly for the first client write to coalesce with the VLESS header.
     * For server-first protocols (e.g. SSH), flush an empty padded block after 300 ms. */
    if (!v->udp) {
        pthread_mutex_lock(&v->write_lock);
        if (!v->hdr_sent && !v->aborted) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_nsec += 300L * 1000000L;
            if (ts.tv_nsec >= 1000000000L) {
                ts.tv_sec++;
                ts.tv_nsec -= 1000000000L;
            }
            pthread_cond_timedwait(&v->hdr_cond, &v->write_lock, &ts);
        }
        int need_flush = (!v->hdr_sent && !v->aborted);
        if (need_flush) {
            if (nk_vision_write(&v->st, &v->io, v->vless_hdr, v->vless_hdr_len, NULL, 0, err,
                                errlen) != 0) {
                pthread_mutex_unlock(&v->write_lock);
                return -1;
            }
            v->hdr_sent = 1;
        }
        pthread_mutex_unlock(&v->write_lock);
    }
    return nk_vless_read_response(&v->stream, err, errlen);
}

static int vision_read_exact(nk_vision_link *v, uint8_t *out, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = nk_vision_read(&v->st, &v->io, out ? out + got : v->xudp_out,
                                   out ? (n - got) : ((n - got) > 512 ? 512 : (n - got)));
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

ssize_t nk_vision_link_read(nk_vision_link *v, void *buf, size_t len)
{
    if (!v->udp)
        return nk_vision_read(&v->st, &v->io, (uint8_t *)buf, len);

    /* XUDP downlink: decode XUDP frame metadata and yield [2B len][payload]. */
    for (;;) {
        if (v->xudp_pos < v->xudp_len) {
            size_t avail = v->xudp_len - v->xudp_pos;
            size_t take = avail < len ? avail : len;
            memcpy(buf, v->xudp_out + v->xudp_pos, take);
            v->xudp_pos += take;
            return (ssize_t)take;
        }
        uint8_t mlb[2];
        if (vision_read_exact(v, mlb, 2) != 0)
            return 0;
        size_t mlen = ((size_t)mlb[0] << 8) | mlb[1];
        if (mlen < 4 || mlen > 512)
            return -1;
        uint8_t meta[512];
        if (vision_read_exact(v, meta, mlen) != 0)
            return -1;
        uint8_t status = meta[2];
        uint8_t opt = meta[3];
        if (status == XUDP_STATUS_END)
            return 0;
        if (!(opt & XUDP_OPT_DATA))
            continue;
        uint8_t plb[2];
        if (vision_read_exact(v, plb, 2) != 0)
            return -1;
        size_t plen = ((size_t)plb[0] << 8) | plb[1];
        if (plen == 0)
            continue;
        v->xudp_out[0] = plb[0];
        v->xudp_out[1] = plb[1];
        if (vision_read_exact(v, v->xudp_out + 2, plen) != 0)
            return -1;
        v->xudp_pos = 0;
        v->xudp_len = 2 + plen;
    }
}
