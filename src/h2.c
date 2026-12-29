/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>

/* HTTP/2 framing, flow control, HPACK request encoding and indexed status. */

#define H2_FRAME_DATA 0x0
#define H2_FRAME_HEADERS 0x1
#define H2_FRAME_PRIORITY 0x2
#define H2_FRAME_RST 0x3
#define H2_FRAME_SETTINGS 0x4
#define H2_FRAME_PUSH 0x5
#define H2_FRAME_PING 0x6
#define H2_FRAME_GOAWAY 0x7
#define H2_FRAME_WINDOW 0x8
#define H2_FRAME_CONT 0x9

#define H2_LOCAL_STREAM_WINDOW (2 * 1024 * 1024)
#define H2_LOCAL_CONN_WINDOW   (4 * 1024 * 1024)
#define H2_WINDOW_UPDATE_THRESH (512 * 1024)

#define H2_FLAG_END_STREAM 0x1
#define H2_FLAG_ACK 0x1
#define H2_FLAG_END_HEADERS 0x4
#define H2_FLAG_PADDED 0x8
#define H2_FLAG_PRIORITY 0x20

/* stream-one has one reader and one uploader. Only the reader consumes
 * frames. Serialize its ACKs and window updates with complete DATA frames,
 * never holding this lock over a socket read. */
struct nk_h2_duplex {
    pthread_mutex_t lock;
    pthread_cond_t credit;
    int mono_clock;
    int closed;
};

int nk_h2_enable_duplex(nk_hconn *c)
{
    struct nk_h2_duplex *d = calloc(1, sizeof(*d));
    if (!d)
        return -1;
    if (pthread_mutex_init(&d->lock, NULL)) {
        free(d);
        return -1;
    }
    pthread_condattr_t attr;
    int has_attr = (pthread_condattr_init(&attr) == 0);
    if (has_attr) {
#if defined(CLOCK_MONOTONIC) && (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
        if (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0)
            d->mono_clock = 1;
#endif
    }
    int rc = pthread_cond_init(&d->credit, has_attr ? &attr : NULL);
    if (has_attr)
        pthread_condattr_destroy(&attr);
    if (rc) {
        pthread_mutex_destroy(&d->lock);
        free(d);
        return -1;
    }
    c->duplex = d;
    return 0;
}

void nk_h2_free_duplex(nk_hconn *c)
{
    if (c->duplex) {
        pthread_cond_destroy(&c->duplex->credit);
        pthread_mutex_destroy(&c->duplex->lock);
        free(c->duplex);
        c->duplex = NULL;
    }
}

static int raw_write(nk_hconn *c, const void *buf, size_t len)
{
    const unsigned char *p = (const unsigned char *)buf;
    while (len) {
        ssize_t n = c->tls ? nk_tls_write(c->tls, p, len) : send(c->fd, p, len, NK_MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int raw_read(nk_hconn *c, void *buf, size_t len)
{
    unsigned char *p = (unsigned char *)buf;
    while (len) {
        ssize_t n = c->tls ? nk_tls_read(c->tls, p, len) : recv(c->fd, p, len, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static void put_frame_hdr(unsigned char hdr[9], uint8_t type, uint8_t flags, uint32_t sid,
                          uint32_t len)
{
    hdr[0] = (unsigned char)(len >> 16);
    hdr[1] = (unsigned char)(len >> 8);
    hdr[2] = (unsigned char)len;
    hdr[3] = type;
    hdr[4] = flags;
    hdr[5] = (unsigned char)((sid >> 24) & 0x7F);
    hdr[6] = (unsigned char)(sid >> 16);
    hdr[7] = (unsigned char)(sid >> 8);
    hdr[8] = (unsigned char)sid;
}

static int send_frame(nk_hconn *c, uint8_t type, uint8_t flags, uint32_t sid,
                      const void *payload, uint32_t len)
{
    if (!len) {
        unsigned char hdr[9];
        put_frame_hdr(hdr, type, flags, sid, 0);
        return raw_write(c, hdr, sizeof(hdr));
    }
    if (len <= 512) {
        unsigned char buf[9 + 512];
        put_frame_hdr(buf, type, flags, sid, len);
        memcpy(buf + 9, payload, len);
        return raw_write(c, buf, 9 + len);
    }
    size_t need = (size_t)len + 9;
    if (need > c->h2_wbuf_cap) {
        unsigned char *nb = (unsigned char *)realloc(c->h2_wbuf, need);
        if (!nb)
            return -1;
        c->h2_wbuf = nb;
        c->h2_wbuf_cap = need;
    }
    put_frame_hdr(c->h2_wbuf, type, flags, sid, len);
    memcpy(c->h2_wbuf + 9, payload, len);
    return raw_write(c, c->h2_wbuf, need);
}

static uint32_t be32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

int nk_h2_init(nk_hconn *c, char *err, size_t errlen)
{
    static const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    c->h2 = 1;
    c->h2_next_stream = 1;
    c->h2_peer_window = 65535;
    c->h2_peer_stream_window = 65535;
    c->h2_init_window = 65535;
    c->h2_max_frame = 16384;
    c->h2_frame_cap = 16384;
    c->h2_recv_conn_unacked = 0;
    c->h2_recv_stream_unacked = 0;
    c->h2_frame = (unsigned char *)malloc(c->h2_frame_cap);
    if (!c->h2_frame) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    /* Coalesce client preface + SETTINGS (INITIAL_WINDOW_SIZE = 2 MiB) +
     * connection WINDOW_UPDATE (to 4 MiB) into a single write/TLS record. */
    unsigned char init[24 + 9 + 6 + 9 + 4];
    size_t o = 0;
    memcpy(init + o, preface, 24);
    o += 24;
    put_frame_hdr(init + o, H2_FRAME_SETTINGS, 0, 0, 6);
    o += 9;
    init[o++] = 0;
    init[o++] = 4; /* SETTINGS_INITIAL_WINDOW_SIZE */
    init[o++] = (unsigned char)(H2_LOCAL_STREAM_WINDOW >> 24);
    init[o++] = (unsigned char)(H2_LOCAL_STREAM_WINDOW >> 16);
    init[o++] = (unsigned char)(H2_LOCAL_STREAM_WINDOW >> 8);
    init[o++] = (unsigned char)H2_LOCAL_STREAM_WINDOW;
    uint32_t conn_inc = H2_LOCAL_CONN_WINDOW - 65535;
    put_frame_hdr(init + o, H2_FRAME_WINDOW, 0, 0, 4);
    o += 9;
    init[o++] = (unsigned char)(conn_inc >> 24);
    init[o++] = (unsigned char)(conn_inc >> 16);
    init[o++] = (unsigned char)(conn_inc >> 8);
    init[o++] = (unsigned char)conn_inc;
    if (raw_write(c, init, o) < 0) {
        snprintf(err, errlen, "h2: cannot send preface");
        return -1;
    }
    return 0;
}

static int read_frame(nk_hconn *c)
{
    unsigned char hdr[9];
    if (raw_read(c, hdr, sizeof(hdr)) < 0)
        return -1;
    uint32_t len = ((uint32_t)hdr[0] << 16) | ((uint32_t)hdr[1] << 8) | hdr[2];
    c->h2_frame_type = hdr[3];
    c->h2_frame_flags = hdr[4];
    c->h2_frame_sid = (((uint32_t)hdr[5] & 0x7F) << 24) | ((uint32_t)hdr[6] << 16) |
                      ((uint32_t)hdr[7] << 8) | hdr[8];
    c->h2_frame_len = len;
    c->h2_frame_off = 0;
    c->h2_frame_flow = len;
    if (len > c->h2_frame_cap)
        return -1;
    if (len && raw_read(c, c->h2_frame, len) < 0)
        return -1;
    return 0;
}

/* Send connection and/or stream WINDOW_UPDATE frames once unacked bytes cross
 * the threshold. Caller must hold c->duplex->lock if c->duplex is non-NULL. */
static int maybe_send_window_updates_locked(nk_hconn *c)
{
    int send_conn = c->h2_recv_conn_unacked >= H2_WINDOW_UPDATE_THRESH;
    int send_stream = !c->h2_stream_done && c->h2_stream != 0 &&
                      c->h2_recv_stream_unacked >= H2_WINDOW_UPDATE_THRESH;
    if (!send_conn && !send_stream)
        return 0;
    unsigned char wbuf[26];
    size_t wlen = 0;
    if (send_conn) {
        uint32_t inc = c->h2_recv_conn_unacked;
        if (inc > 0x7FFFFFFFu)
            inc = 0x7FFFFFFFu;
        c->h2_recv_conn_unacked -= inc;
        put_frame_hdr(wbuf + wlen, H2_FRAME_WINDOW, 0, 0, 4);
        wlen += 9;
        wbuf[wlen++] = (unsigned char)(inc >> 24);
        wbuf[wlen++] = (unsigned char)(inc >> 16);
        wbuf[wlen++] = (unsigned char)(inc >> 8);
        wbuf[wlen++] = (unsigned char)inc;
    }
    if (send_stream) {
        uint32_t inc = c->h2_recv_stream_unacked;
        if (inc > 0x7FFFFFFFu)
            inc = 0x7FFFFFFFu;
        c->h2_recv_stream_unacked -= inc;
        put_frame_hdr(wbuf + wlen, H2_FRAME_WINDOW, 0, c->h2_stream, 4);
        wlen += 9;
        wbuf[wlen++] = (unsigned char)(inc >> 24);
        wbuf[wlen++] = (unsigned char)(inc >> 16);
        wbuf[wlen++] = (unsigned char)(inc >> 8);
        wbuf[wlen++] = (unsigned char)inc;
    }
    if (raw_write(c, wbuf, wlen) != 0) {
        c->h2_stream_done = 1;
        if (c->duplex) {
            c->duplex->closed = 1;
            pthread_cond_signal(&c->duplex->credit);
        }
        return -1;
    }
    return 0;
}

/* Three decimal digits occupy 15..18 bits in the HPACK Huffman alphabet.
 * Decode just those symbols and the trailing one bits (RFC 7541 Appendix B). */
static int huffman_status(const uint8_t *p, size_t n)
{
    if (n != 2 && n != 3)
        return 0;
    uint32_t bits = 0;
    for (size_t i = 0; i < n; i++)
        bits = bits << 8 | p[i];
    unsigned left = (unsigned)n * 8;
    int status = 0;
    for (int i = 0; i < 3; i++) {
        if (left < 5)
            return 0;
        unsigned digit = (bits >> (left - 5)) & 31;
        if (digit <= 2) {
            left -= 5;
        } else {
            if (left < 6)
                return 0;
            unsigned code = (bits >> (left - 6)) & 63;
            if (code < 25 || code > 31)
                return 0;
            digit = code - 22;
            left -= 6;
        }
        status = status * 10 + (int)digit;
    }
    unsigned pad = (1u << left) - 1;
    return left <= 7 && (bits & pad) == pad && status >= 100 ? status : 0;
}

/* Recognize :status as a static entry or a literal with an indexed name.
 * Preserve pass-through for dynamic entries and prefixes split across frames. */
int nk_h2_indexed_status(const uint8_t *frame, size_t len, uint8_t flags)
{
    static const int statuses[] = { 200, 204, 206, 304, 400, 404, 500 };
    size_t off = 0;
    if (flags & H2_FLAG_PADDED) {
        if (!len || frame[0] >= len)
            return 0;
        len -= frame[0];
        off++;
    }
    if (flags & H2_FLAG_PRIORITY)
        off += 5;
    /* A table size update has a 5-bit prefix integer (RFC 7541 §6.3). */
    while (off < len && (frame[off] & 0xe0) == 0x20) {
        if ((frame[off++] & 0x1f) == 0x1f) {
            while (off < len && (frame[off++] & 0x80))
                ;
        }
    }
    if (off >= len)
        return 0;
    unsigned field = frame[off++];
    if (field & 0x80)
        return field >= 0x88 && field <= 0x8e ? statuses[field - 0x88] : 0;
    unsigned name = field & (field & 0x40 ? 0x3f : 0x0f);
    if (name < 8 || name > 14 || off >= len)
        return 0;
    unsigned size = frame[off++];
    if ((size & 0x7f) > len - off)
        return 0;
    if (size & 0x80)
        return huffman_status(frame + off, size & 0x7f);
    if (size != 3)
        return 0;
    int status = 0;
    for (unsigned i = 0; i < 3; i++) {
        unsigned ch = frame[off + i];
        if (ch < '0' || ch > '9')
            return 0;
        status = status * 10 + (int)(ch - '0');
    }
    return status >= 100 ? status : 0;
}

/* Handles one frame. Returns -1 on a fatal connection/stream error. */
static int process_frame(nk_hconn *c, int *have_data)
{
    *have_data = 0;
    switch (c->h2_frame_type) {
    case H2_FRAME_SETTINGS:
        if (c->h2_frame_sid != 0)
            return -1;
        if (c->h2_frame_flags & H2_FLAG_ACK) {
            if (c->h2_frame_len != 0)
                return -1;
        } else {
            if (c->h2_frame_len % 6 != 0)
                return -1;
            for (uint32_t i = 0; i + 6 <= c->h2_frame_len; i += 6) {
                uint16_t id = (uint16_t)((c->h2_frame[i] << 8) | c->h2_frame[i + 1]);
                uint32_t val = be32(c->h2_frame + i + 2);
                if (id == 4) { /* INITIAL_WINDOW_SIZE */
                    if (val > INT32_MAX)
                        return -1;
                    int32_t delta = (int32_t)val - c->h2_init_window;
                    if (delta > 0 && c->h2_peer_stream_window > INT32_MAX - delta)
                        return -1;
                    c->h2_init_window = (int32_t)val;
                    c->h2_peer_stream_window += delta;
                } else if (id == 5) { /* MAX_FRAME_SIZE */
                    if (val < 16384 || val > 16777215)
                        return -1;
                    c->h2_max_frame = val;
                }
            }
            if (send_frame(c, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, NULL, 0))
                return -1;
            NK_LOGD("h2: settings acked (peer window %d, max frame %u)",
                    c->h2_peer_stream_window, c->h2_max_frame);
        }
        break;
    case H2_FRAME_PING:
        if (c->h2_frame_sid != 0 || c->h2_frame_len != 8)
            return -1;
        if (!(c->h2_frame_flags & H2_FLAG_ACK) &&
            send_frame(c, H2_FRAME_PING, H2_FLAG_ACK, 0, c->h2_frame, 8))
            return -1;
        break;
    case H2_FRAME_WINDOW: {
        if (c->h2_frame_len != 4)
            return -1;
        int32_t inc = (int32_t)(be32(c->h2_frame) & 0x7FFFFFFF);
        if (!inc)
            return -1;
        if (c->h2_frame_sid == 0 || c->h2_frame_sid == c->h2_stream) {
            int32_t *window = c->h2_frame_sid ? &c->h2_peer_stream_window : &c->h2_peer_window;
            if (*window > INT32_MAX - inc)
                return -1;
            *window += inc;
        }
        break;
    }
    case H2_FRAME_GOAWAY: {
        c->conn_close = 1;
        if (c->h2_frame_sid || c->h2_frame_len < 8)
            return -1;
        uint32_t last = be32(c->h2_frame) & 0x7fffffff;
        uint32_t code = be32(c->h2_frame + 4);
        /* A graceful shutdown can precede the final response or DATA.
         * Drain the accepted stream, then retire this connection. */
        if (code || !c->h2_stream || c->h2_stream > last) {
            NK_LOGW("h2: GOAWAY last_stream=%u error=0x%x", last, code);
            return -1;
        }
        break;
    }
    case H2_FRAME_RST:
        if (c->h2_frame_sid == c->h2_stream) {
            NK_LOGW("h2: RST_STREAM error=0x%x",
                    c->h2_frame_len >= 4 ? be32(c->h2_frame) : 0);
            return -1;
        }
        break;
    case H2_FRAME_HEADERS:
        if (c->h2_frame_sid == c->h2_stream) {
            if (!c->h2_headers_done) {
                c->status = nk_h2_indexed_status(c->h2_frame, c->h2_frame_len, c->h2_frame_flags);
                if (c->status && c->status < 200) {
                    if (c->status == 101 || (c->h2_frame_flags & H2_FLAG_END_STREAM) ||
                        ++c->h2_interim > 8)
                        return -1;
                    break;
                }
            }
            if (c->h2_frame_flags & H2_FLAG_END_HEADERS)
                c->h2_headers_done = 1;
            if (c->h2_frame_flags & H2_FLAG_END_STREAM)
                c->h2_stream_done = 1;
        }
        break;
    case H2_FRAME_CONT:
        if (c->h2_frame_sid == c->h2_stream) {
            if ((c->h2_frame_flags & H2_FLAG_END_HEADERS) && (!c->status || c->status >= 200))
                c->h2_headers_done = 1;
        }
        break;
    case H2_FRAME_DATA:
        if (c->h2_frame_sid == 0)
            return -1;
        if (c->h2_frame_sid == c->h2_stream) {
            if (c->h2_frame_flags & H2_FLAG_END_STREAM)
                c->h2_stream_done = 1;
            if (c->h2_frame_flags & H2_FLAG_PADDED) {
                if (c->h2_frame_len < 1)
                    return -1;
                uint32_t pad = c->h2_frame[0];
                if (pad + 1 > c->h2_frame_len)
                    return -1;
                c->h2_frame_off = 1;
                c->h2_frame_len -= pad;
            }
            *have_data = c->h2_frame_len > c->h2_frame_off;
            if (*have_data)
                return 0;
            /* Padding-only or empty DATA frame still consumes flow control. */
            if (c->h2_frame_flow) {
                c->h2_recv_conn_unacked += c->h2_frame_flow;
                c->h2_recv_stream_unacked += c->h2_frame_flow;
                c->h2_frame_flow = 0;
                if (maybe_send_window_updates_locked(c) < 0)
                    return -1;
            }
        } else if (c->h2_frame_flow) {
            /* Foreign-stream DATA still consumes connection flow control. */
            c->h2_recv_conn_unacked += c->h2_frame_flow;
            c->h2_frame_flow = 0;
            if (maybe_send_window_updates_locked(c) < 0)
                return -1;
        }
        break;
    default:
        break;
    }
    return 0;
}

static int pump(nk_hconn *c)
{
    for (;;) {
        int rc = read_frame(c);
        int have_data = 0;
        struct nk_h2_duplex *d = c->duplex;
        if (d)
            pthread_mutex_lock(&d->lock);
        if (!rc)
            rc = process_frame(c, &have_data);
        if (d) {
            if (rc < 0 || c->h2_stream_done)
                d->closed = 1;
            if (d->closed || c->h2_frame_type == H2_FRAME_WINDOW || c->h2_frame_type == H2_FRAME_SETTINGS)
                pthread_cond_signal(&d->credit);
            pthread_mutex_unlock(&d->lock);
        }
        if (rc < 0)
            return -1;
        if (have_data || c->h2_headers_done || c->h2_stream_done)
            return 0;
    }
}

/* ------------------------------------------------------------------ */
/* HPACK encoding (literal header field without indexing, no Huffman)  */
/* ------------------------------------------------------------------ */

static size_t int_len(size_t v, int prefix)
{
    size_t max = ((size_t)1 << prefix) - 1;
    size_t n = 1;
    if (v >= max) {
        v -= max;
        while (v >= 128) {
            v >>= 7;
            n++;
        }
        n++;
    }
    return n;
}

static size_t put_int(unsigned char *out, size_t v, int prefix, unsigned char pattern)
{
    size_t max = ((size_t)1 << prefix) - 1;
    size_t o = 0;
    if (v < max) {
        out[o++] = (unsigned char)(pattern | v);
    } else {
        out[o++] = (unsigned char)(pattern | max);
        v -= max;
        while (v >= 128) {
            out[o++] = (unsigned char)((v & 0x7F) | 0x80);
            v >>= 7;
        }
        out[o++] = (unsigned char)v;
    }
    return o;
}

static size_t lit_size(const char *name, size_t nl, const char *val, size_t vl)
{
    (void)name;
    return 1 + int_len(nl, 7) + nl + int_len(vl, 7) + vl;
}

static size_t put_lit(unsigned char *out, const char *name, size_t nl, const char *val,
                      size_t vl)
{
    size_t o = 0;
    out[o++] = 0; /* literal without indexing, new name */
    o += put_int(out + o, nl, 7, 0);
    for (size_t i = 0; i < nl; i++) {
        char ch = name[i];
        if (ch >= 'A' && ch <= 'Z')
            ch = (char)(ch - 'A' + 'a');
        out[o++] = (unsigned char)ch;
    }
    o += put_int(out + o, vl, 7, 0);
    memcpy(out + o, val, vl);
    o += vl;
    return o;
}

typedef struct {
    const char *method;
    size_t method_len;
    const char *path;
    size_t path_len;
    const char *authority;
    size_t authority_len;
    const char *headers; /* first header line */
    size_t headers_len;
} head_parts;

static int parse_head(const char *head, size_t len, head_parts *hp)
{
    memset(hp, 0, sizeof(*hp));
    const char *end = head + len;
    const char *eol = head;
    while (eol < end && !(eol + 1 < end && eol[0] == '\r' && eol[1] == '\n'))
        eol++;
    const char *line_end = eol;
    const char *sp1 = memchr(head, ' ', (size_t)(line_end - head));
    if (!sp1)
        return -1;
    hp->method = head;
    hp->method_len = (size_t)(sp1 - head);
    const char *p2 = sp1 + 1;
    const char *sp2 = memchr(p2, ' ', (size_t)(line_end - p2));
    if (!sp2)
        return -1;
    hp->path = p2;
    hp->path_len = (size_t)(sp2 - p2);
    if (!hp->method_len || !hp->path_len)
        return -1;

    hp->headers = line_end + 2 <= end ? line_end + 2 : end;
    hp->headers_len = (size_t)(end - hp->headers);

    const char *l = hp->headers;
    while (l < end) {
        const char *le = l;
        while (le + 1 < end && !(le[0] == '\r' && le[1] == '\n'))
            le++;
        if (le == l)
            break;
        const char *colon = memchr(l, ':', (size_t)(le - l));
        if (!colon)
            return -1;
        size_t nl = (size_t)(colon - l);
        if (nl == 0)
            return -1;
        if (!hp->authority && nl == 4 && !strncasecmp(l, "host", 4)) {
            const char *v = colon + 1;
            while (v < le && *v == ' ')
                v++;
            hp->authority = v;
            hp->authority_len = (size_t)(le - v);
        }
        l = le + 2 <= end ? le + 2 : end;
    }
    return 0;
}

static int skip_header(const char *name, size_t nl)
{
    static const char *bad[] = { "connection", "keep-alive", "proxy-connection",
                                 "transfer-encoding", "upgrade", "host" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        if (strlen(bad[i]) == nl && !strncasecmp(name, bad[i], nl))
            return 1;
    return 0;
}

static int encode_head(const head_parts *hp, int is_tls, unsigned char **out, size_t *cap,
                       char *err, size_t errlen)
{
    const char *scheme = is_tls ? "https" : "http";
    size_t need = lit_size(":method", 7, hp->method, hp->method_len) +
                  lit_size(":scheme", 7, scheme, strlen(scheme)) +
                  lit_size(":path", 5, hp->path, hp->path_len);
    if (hp->authority)
        need += lit_size(":authority", 10, hp->authority, hp->authority_len);

    const char *end = hp->headers + hp->headers_len;
    for (const char *l = hp->headers; l < end;) {
        const char *le = l;
        while (le + 1 < end && !(le[0] == '\r' && le[1] == '\n'))
            le++;
        if (le == l)
            break;
        const char *colon = memchr(l, ':', (size_t)(le - l));
        if (colon) {
            size_t nl = (size_t)(colon - l);
            const char *v = colon + 1;
            while (v < le && *v == ' ')
                v++;
            if (!skip_header(l, nl))
                need += lit_size(l, nl, v, (size_t)(le - v));
        }
        l = le + 2 <= end ? le + 2 : end;
    }

    if (need > (size_t)INT_MAX - 64) {
        snprintf(err, errlen, "h2: header block too large");
        return -1;
    }
    if (need + 64 > *cap) {
        size_t ncap = need + 64;
        unsigned char *nb = (unsigned char *)realloc(*out, ncap);
        if (!nb) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        *out = nb;
        *cap = ncap;
    }

    unsigned char *dst = *out;
    size_t o = 0;
    o += put_lit(dst + o, ":method", 7, hp->method, hp->method_len);
    o += put_lit(dst + o, ":scheme", 7, scheme, strlen(scheme));
    if (hp->authority)
        o += put_lit(dst + o, ":authority", 10, hp->authority, hp->authority_len);
    o += put_lit(dst + o, ":path", 5, hp->path, hp->path_len);

    for (const char *l = hp->headers; l < end;) {
        const char *le = l;
        while (le + 1 < end && !(le[0] == '\r' && le[1] == '\n'))
            le++;
        if (le == l)
            break;
        const char *colon = memchr(l, ':', (size_t)(le - l));
        if (colon) {
            size_t nl = (size_t)(colon - l);
            const char *v = colon + 1;
            while (v < le && *v == ' ')
                v++;
            if (!skip_header(l, nl))
                o += put_lit(dst + o, l, nl, v, (size_t)(le - v));
        }
        l = le + 2 <= end ? le + 2 : end;
    }
    return (int)o;
}

int nk_h2_encode_head(const char *head, size_t len, int is_tls, unsigned char **out, size_t *cap,
                      char *err, size_t errlen)
{
    head_parts hp;
    if (parse_head(head, len, &hp) != 0) {
        snprintf(err, errlen, "h2: malformed request head");
        return -1;
    }
    return encode_head(&hp, is_tls, out, cap, err, errlen);
}

int nk_h2_send_head(nk_hconn *c, const char *head, size_t len, int has_body, char *err,
                    size_t errlen)
{
    if (c->conn_close) {
        snprintf(err, errlen, "h2: connection draining");
        return -1;
    }
    int blen = nk_h2_encode_head(head, len, c->tls != NULL, &c->h2_hpack, &c->h2_hpack_cap, err,
                                 errlen);
    if (blen < 0)
        return -1;

    if (c->h2_next_stream == 0 || c->h2_next_stream > 0x7FFFFFFEu) {
        snprintf(err, errlen, "h2: stream id exhausted");
        return -1;
    }
    c->h2_stream = c->h2_next_stream;
    c->h2_next_stream += 2;
    c->h2_peer_stream_window = c->h2_init_window;
    c->status = 0;
    c->h2_interim = 0;
    c->h2_headers_done = 0;
    c->h2_stream_done = 0;
    c->h2_frame_len = 0;
    c->h2_frame_off = 0;
    c->h2_frame_type = 0xFF;
    c->h2_recv_stream_unacked = 0;

    size_t off = 0;
    int first = 1;
    while (off < (size_t)blen || first) {
        size_t n = (size_t)blen - off;
        if (n > c->h2_max_frame)
            n = c->h2_max_frame;
        int last = off + n >= (size_t)blen;
        uint8_t flags = last ? H2_FLAG_END_HEADERS : 0;
        if (first && !has_body)
            flags |= H2_FLAG_END_STREAM;
        if (send_frame(c, first ? H2_FRAME_HEADERS : H2_FRAME_CONT, flags, c->h2_stream,
                       c->h2_hpack + off, (uint32_t)n) < 0) {
            snprintf(err, errlen, "h2: send headers failed");
            return -1;
        }
        off += n;
        first = 0;
    }
    return 0;
}

static int send_data(nk_hconn *c, const void *data, size_t len, char *err, size_t errlen)
{
    const unsigned char *p = (const unsigned char *)data;
    while (len) {
        if (c->duplex) {
            struct nk_h2_duplex *d = c->duplex;
            struct timespec deadline;
#if defined(CLOCK_MONOTONIC)
            clock_gettime(d->mono_clock ? CLOCK_MONOTONIC : CLOCK_REALTIME, &deadline);
#else
            clock_gettime(CLOCK_REALTIME, &deadline);
#endif
            deadline.tv_sec += 5;
            while (!d->closed && (c->h2_peer_window <= 0 || c->h2_peer_stream_window <= 0)) {
                if (pthread_cond_timedwait(&d->credit, &d->lock, &deadline)) {
                    snprintf(err, errlen, "h2: flow control timeout");
                    return -1;
                }
            }
            if (d->closed) {
                snprintf(err, errlen, "h2: stream closed");
                return -1;
            }
        }
        int32_t window = c->h2_peer_window < c->h2_peer_stream_window ? c->h2_peer_window
                                                                       : c->h2_peer_stream_window;
        if (window <= 0) {
            /* Non-duplex upload: pump control frames (SETTINGS / WINDOW_UPDATE)
             * until credit opens, without waiting for response HEADERS/DATA. */
            while (c->h2_peer_window <= 0 || c->h2_peer_stream_window <= 0) {
                int have_data = 0;
                if (read_frame(c) < 0 || process_frame(c, &have_data) < 0) {
                    snprintf(err, errlen, "h2: stream reset while sending");
                    return -1;
                }
                if (have_data) {
                    snprintf(err, errlen, "h2: unexpected response data while uploading");
                    return -1;
                }
                if (c->h2_stream_done) {
                    snprintf(err, errlen, "h2: stream closed while sending");
                    return -1;
                }
            }
            continue;
        }
        size_t n = len;
        uint32_t max_data = c->h2_max_frame;
        /* Keep 9-byte H2 frame header + DATA payload inside one 16 KiB TLS record. */
        if (c->tls && max_data >= 16384 && max_data <= 16384)
            max_data = 16384 - 9;
        if (n > max_data)
            n = max_data;
        if (n > (size_t)window)
            n = (size_t)window;
        if (send_frame(c, H2_FRAME_DATA, 0, c->h2_stream, p, (uint32_t)n) < 0) {
            snprintf(err, errlen, "h2: send data failed");
            return -1;
        }
        c->h2_peer_window -= (int32_t)n;
        c->h2_peer_stream_window -= (int32_t)n;
        p += n;
        len -= n;
    }
    return 0;
}

int nk_h2_send_data(nk_hconn *c, const void *data, size_t len, char *err, size_t errlen)
{
    if (c->duplex)
        pthread_mutex_lock(&c->duplex->lock);
    int rc = send_data(c, data, len, err, errlen);
    if (c->duplex)
        pthread_mutex_unlock(&c->duplex->lock);
    return rc;
}

int nk_h2_end_stream(nk_hconn *c, char *err, size_t errlen)
{
    if (c->duplex)
        pthread_mutex_lock(&c->duplex->lock);
    int rc = send_frame(c, H2_FRAME_DATA, H2_FLAG_END_STREAM, c->h2_stream, NULL, 0);
    if (c->duplex)
        pthread_mutex_unlock(&c->duplex->lock);
    if (rc < 0) {
        snprintf(err, errlen, "h2: send end stream failed");
        return -1;
    }
    return 0;
}

int nk_h2_read_response(nk_hconn *c, char *err, size_t errlen)
{
    while (!c->h2_headers_done && !c->h2_stream_done) {
        if (pump(c) < 0) {
            snprintf(err, errlen, "h2: stream reset before response");
            return -1;
        }
    }
    return c->status ? c->status : 200;
}

ssize_t nk_h2_read_body(nk_hconn *c, void *buf, size_t len)
{
    if (!len)
        return 0;
    for (;;) {
        if (c->h2_frame_type == H2_FRAME_DATA && c->h2_frame_sid == c->h2_stream &&
            c->h2_frame_off < c->h2_frame_len) {
            size_t n = c->h2_frame_len - c->h2_frame_off;
            if (n > len)
                n = len;
            memcpy(buf, c->h2_frame + c->h2_frame_off, n);
            c->h2_frame_off += (uint32_t)n;
            if (c->h2_frame_off == c->h2_frame_len) {
                uint32_t v = c->h2_frame_flow;
                c->h2_frame_flow = 0;
                if (c->duplex)
                    pthread_mutex_lock(&c->duplex->lock);
                c->h2_recv_conn_unacked += v;
                c->h2_recv_stream_unacked += v;
                (void)maybe_send_window_updates_locked(c);
                if (c->duplex)
                    pthread_mutex_unlock(&c->duplex->lock);
            }
            return (ssize_t)n;
        }
        if (c->h2_stream_done)
            return 0;
        if (pump(c) < 0)
            return -1;
    }
}

int nk_h2_drain(nk_hconn *c)
{
    unsigned char tmp[1024];
    size_t total = 0;
    for (;;) {
        ssize_t n = nk_h2_read_body(c, tmp, sizeof(tmp));
        if (n < 0)
            return -1;
        if (n == 0)
            return 0;
        total += (size_t)n;
        if (total > 1024u * 1024u)
            return -1;
    }
}
