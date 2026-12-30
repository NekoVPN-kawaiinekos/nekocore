/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* Reusable xtaci/smux v2 stream multiplexer + sing-mux (sp.mux.sing-box.arpa:444)
 * session framing, 16-operation padding layer, priority/fair-queue TX shaper,
 * session-wide RX memory token bucket, and client session pool.
 *
 * Compiled into both nekocore (client) and nekoserver (server). */

#define SMUX_VER_1 1
#define SMUX_VER_2 2

#define SMUX_CMD_SYN 0
#define SMUX_CMD_FIN 1
#define SMUX_CMD_PSH 2
#define SMUX_CMD_NOP 3
#define SMUX_CMD_UPD 4

#define SMUX_HDR_LEN 8u
#define SMUX_MAX_FRAME 32768u
#define SMUX_BUCKETS 64u
#define SMUX_INTERACTIVE_MAX 1024u
#define SMUX_TX_TIMEOUT_SEC 15
#define SMUX_STACK_SIZE (96 * 1024)
#define SMUX_DEFAULT_KEEPALIVE_MS 10000u
#define SMUX_DEFAULT_TIMEOUT_MS 30000u
#define SMUX_POOL_MAX 8
#define SMUX_POOL_IDLE_MS 45000u

#define SINGMUX_PAD_OPS 16
#define SINGMUX_PAD_MIN 256
#define SINGMUX_PAD_MAX 767

enum {
    SMUX_TX_PRIO_CTRL = 0,
    SMUX_TX_PRIO_INTERACTIVE = 1,
    SMUX_TX_PRIO_BULK = 2
};

typedef struct smux_tx_waiter {
    int prio;
    uint32_t sid;
    uint64_t seq;
    int granted;
    struct smux_tx_waiter *next;
} smux_tx_waiter;

struct nk_smux_stream {
    nk_smux_session *sess;
    uint32_t sid;
    struct nk_smux_stream *next;        /* bucket chain */
    struct nk_smux_stream *accept_next; /* server accept queue */
    pthread_cond_t rx_cond;

    uint8_t *rx_buf;
    size_t rx_cap;
    size_t rx_head;
    size_t rx_len;

    uint32_t num_read;
    uint32_t incr;
    uint32_t num_written;
    uint32_t peer_consumed;
    uint32_t peer_window;

    int local_eof;
    int remote_eof;
    int aborted;
    int unlinked;
    int from_reused;
    int status_read;
};

struct nk_smux_session {
    nk_smux_io io;
    int is_server;
    int version;
    uint32_t max_frame;
    uint32_t max_stream_buf;
    uint32_t max_recv_buf;
    uint32_t keepalive_ms;
    uint32_t timeout_ms;
    uint32_t max_streams;

    /* Priority + fair-queue TX gate (write_lock protects only arbiter state) */
    pthread_mutex_t write_lock;
    pthread_cond_t tx_arb_cond;
    int tx_busy;
    uint64_t tx_seq;
    uint32_t tx_last_bulk_sid;
    smux_tx_waiter *tx_waiters;
    uint8_t *wbuf;
    size_t wbuf_cap;

    /* Session & stream state */
    pthread_mutex_t state_lock;
    pthread_cond_t tx_cond;
    pthread_cond_t accept_cond;
    pthread_t reader;

    nk_smux_stream *buckets[SMUX_BUCKETS];
    nk_smux_stream *accept_head;
    nk_smux_stream *accept_tail;

    uint32_t next_sid;
    uint32_t active_streams;
    uint32_t streams_opened;
    size_t rx_total_bytes;
    int refcnt;
    int dead;

    uint64_t created_ms;
    uint64_t last_active_ms;
    uint64_t last_rx_ms;
    uint64_t last_tx_ms;
    uint64_t last_nop_ms;
};

static uint64_t smux_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static int io_read_exact(const nk_smux_io *io, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = io->read(io->ctx, buf + got, n - got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static void init_mono_cond(pthread_cond_t *cond)
{
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
#if defined(_POSIX_CLOCK_SELECTION) && !defined(__APPLE__) && \
    (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
#endif
    pthread_cond_init(cond, &ca);
    pthread_condattr_destroy(&ca);
}

static void fill_deadline(struct timespec *ts, int add_ms)
{
#if defined(_POSIX_CLOCK_SELECTION) && !defined(__APPLE__) && \
    (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
    clock_gettime(CLOCK_MONOTONIC, ts);
#else
    clock_gettime(CLOCK_REALTIME, ts);
#endif
    ts->tv_sec += add_ms / 1000;
    ts->tv_nsec += (long)(add_ms % 1000) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec++;
        ts->tv_nsec -= 1000000000L;
    }
}

/* ================================================================== */
/* sing-mux 16-operation padding layer                                */
/* ================================================================== */

static ssize_t pad_read(void *ctx, void *buf, size_t len)
{
    nk_singmux_pad *p = (nk_singmux_pad *)ctx;
    if (!len)
        return 0;
    for (;;) {
        if (p->rd_ops >= SINGMUX_PAD_OPS && p->rd_rem == 0 && p->rd_pad == 0)
            return p->inner.read(p->inner.ctx, buf, len);
        if (p->rd_rem == 0 && p->rd_pad > 0) {
            uint8_t skip[1024];
            while (p->rd_pad > 0) {
                size_t want = p->rd_pad > sizeof(skip) ? sizeof(skip) : p->rd_pad;
                ssize_t n = p->inner.read(p->inner.ctx, skip, want);
                if (n <= 0)
                    return -1;
                p->rd_pad -= (size_t)n;
            }
            continue;
        }
        if (p->rd_rem == 0) {
            uint8_t hdr[4];
            if (io_read_exact(&p->inner, hdr, 4) != 0)
                return -1;
            p->rd_rem = ((size_t)hdr[0] << 8) | hdr[1];
            p->rd_pad = ((size_t)hdr[2] << 8) | hdr[3];
            p->rd_ops++;
            if (p->rd_rem == 0)
                continue;
        }
        size_t want = len < p->rd_rem ? len : p->rd_rem;
        ssize_t n = p->inner.read(p->inner.ctx, buf, want);
        if (n <= 0)
            return n;
        p->rd_rem -= (size_t)n;
        if (p->rd_rem == 0 && p->rd_pad > 0) {
            uint8_t skip[1024];
            while (p->rd_pad > 0) {
                size_t sw = p->rd_pad > sizeof(skip) ? sizeof(skip) : p->rd_pad;
                ssize_t sn = p->inner.read(p->inner.ctx, skip, sw);
                if (sn <= 0)
                    return -1;
                p->rd_pad -= (size_t)sn;
            }
        }
        return n;
    }
}

static int pad_write_all(void *ctx, const void *buf, size_t len)
{
    nk_singmux_pad *p = (nk_singmux_pad *)ctx;
    const uint8_t *src = (const uint8_t *)buf;
    while (len > 0) {
        if (p->wr_ops >= SINGMUX_PAD_OPS)
            return p->inner.write_all(p->inner.ctx, src, len);
        size_t chunk = len > 65535u ? 65535u : len;
        size_t pad_len = (size_t)nk_range_rand(SINGMUX_PAD_MIN, SINGMUX_PAD_MAX);
        size_t total = 4u + chunk + pad_len;
        if (total > p->wcap) {
            uint8_t *nb = (uint8_t *)realloc(p->wbuf, total);
            if (!nb)
                return -1;
            p->wbuf = nb;
            p->wcap = total;
        }
        p->wbuf[0] = (uint8_t)(chunk >> 8);
        p->wbuf[1] = (uint8_t)(chunk & 0xffu);
        p->wbuf[2] = (uint8_t)(pad_len >> 8);
        p->wbuf[3] = (uint8_t)(pad_len & 0xffu);
        memcpy(p->wbuf + 4, src, chunk);
        memset(p->wbuf + 4 + chunk, 0, pad_len);
        if (p->inner.write_all(p->inner.ctx, p->wbuf, total) != 0)
            return -1;
        p->wr_ops++;
        if (p->wr_ops >= SINGMUX_PAD_OPS) {
            free(p->wbuf);
            p->wbuf = NULL;
            p->wcap = 0;
        }
        src += chunk;
        len -= chunk;
    }
    return 0;
}

static void pad_shutdown(void *ctx)
{
    nk_singmux_pad *p = (nk_singmux_pad *)ctx;
    if (p->inner.shutdown)
        p->inner.shutdown(p->inner.ctx);
}

static void pad_close(void *ctx)
{
    nk_singmux_pad *p = (nk_singmux_pad *)ctx;
    free(p->wbuf);
    p->wbuf = NULL;
    p->wcap = 0;
    if (p->inner.close)
        p->inner.close(p->inner.ctx);
    if (p->owned)
        free(p);
}

static int pad_poll_read(void *ctx, int timeout_ms)
{
    nk_singmux_pad *p = (nk_singmux_pad *)ctx;
    if (p->inner.poll_read)
        return p->inner.poll_read(p->inner.ctx, timeout_ms);
    return 1;
}

void nk_singmux_pad_init(nk_singmux_pad *p, nk_smux_io inner, int owned)
{
    memset(p, 0, sizeof(*p));
    p->inner = inner;
    p->owned = owned;
}

nk_smux_io nk_singmux_pad_io(nk_singmux_pad *p)
{
    nk_smux_io io;
    io.ctx = p;
    io.read = pad_read;
    io.write_all = pad_write_all;
    io.shutdown = pad_shutdown;
    io.close = pad_close;
    io.poll_read = pad_poll_read;
    return io;
}

/* ================================================================== */
/* sing-mux session & stream protocol encoding/decoding               */
/* ================================================================== */

size_t nk_singmux_encode_session_req(uint8_t *buf, size_t cap, int padding)
{
    if (!padding) {
        if (cap < 2)
            return 0;
        buf[0] = 0; /* Version 0 */
        buf[1] = NK_SINGMUX_PROTO_SMUX;
        return 2;
    }
    size_t pad_len = (size_t)nk_range_rand(SINGMUX_PAD_MIN, SINGMUX_PAD_MAX);
    if (cap < 5u + pad_len)
        return 0;
    buf[0] = 1; /* Version 1 */
    buf[1] = NK_SINGMUX_PROTO_SMUX;
    buf[2] = 1; /* Padding enabled */
    buf[3] = (uint8_t)(pad_len >> 8);
    buf[4] = (uint8_t)(pad_len & 0xffu);
    memset(buf + 5, 0, pad_len);
    return 5u + pad_len;
}

int nk_singmux_write_session_req(const nk_smux_io *io, int padding)
{
    uint8_t buf[5 + SINGMUX_PAD_MAX];
    size_t n = nk_singmux_encode_session_req(buf, sizeof(buf), padding);
    if (!n)
        return -1;
    return io->write_all(io->ctx, buf, n);
}

int nk_singmux_read_session_req(const nk_smux_io *io, int *proto_out, int *padding_out)
{
    uint8_t hdr[2];
    if (io_read_exact(io, hdr, 2) != 0)
        return -1;
    uint8_t ver = hdr[0];
    uint8_t proto = hdr[1];
    if (ver > 1)
        return -1;
    int padding = 0;
    if (ver == 1) {
        uint8_t pf = 0;
        if (io_read_exact(io, &pf, 1) != 0)
            return -1;
        padding = pf != 0;
        if (padding) {
            uint8_t plb[2];
            if (io_read_exact(io, plb, 2) != 0)
                return -1;
            size_t plen = ((size_t)plb[0] << 8) | plb[1];
            uint8_t skip[1024];
            while (plen > 0) {
                size_t want = plen > sizeof(skip) ? sizeof(skip) : plen;
                if (io_read_exact(io, skip, want) != 0)
                    return -1;
                plen -= want;
            }
        }
    }
    if (proto_out)
        *proto_out = proto;
    if (padding_out)
        *padding_out = padding;
    return 0;
}

size_t nk_singmux_encode_stream_req(uint8_t *buf, size_t cap, int is_udp, const char *host,
                                    int port)
{
    if (!buf || !host || !*host || port < 1 || port > 65535 || cap < 16)
        return 0;
    uint16_t flags = is_udp ? NK_SINGMUX_FLAG_UDP : 0u;
    size_t o = 0;
    buf[o++] = (uint8_t)(flags >> 8);
    buf[o++] = (uint8_t)(flags & 0xffu);

    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, host, &v4) == 1) {
        if (o + 1 + 4 + 2 > cap)
            return 0;
        buf[o++] = 0x01;
        memcpy(buf + o, &v4, 4);
        o += 4;
    } else if (inet_pton(AF_INET6, host, &v6) == 1) {
        if (o + 1 + 16 + 2 > cap)
            return 0;
        buf[o++] = 0x04;
        memcpy(buf + o, &v6, 16);
        o += 16;
    } else {
        size_t hlen = strlen(host);
        if (hlen == 0 || hlen > 255 || o + 2 + hlen + 2 > cap)
            return 0;
        buf[o++] = 0x03;
        buf[o++] = (uint8_t)hlen;
        memcpy(buf + o, host, hlen);
        o += hlen;
    }
    buf[o++] = (uint8_t)((port >> 8) & 0xff);
    buf[o++] = (uint8_t)(port & 0xff);
    return o;
}

static int smux_stream_read_exact(nk_smux_stream *st, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = nk_smux_stream_read(st, buf + got, n - got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

int nk_singmux_read_stream_req(nk_smux_stream *st, int *is_udp, int *packet_addr, char host[256],
                               int *port)
{
    uint8_t head[3];
    if (smux_stream_read_exact(st, head, 3) != 0)
        return -1;
    uint16_t flags = ((uint16_t)head[0] << 8) | head[1];
    uint8_t atype = head[2];
    if (is_udp)
        *is_udp = (flags & NK_SINGMUX_FLAG_UDP) != 0;
    if (packet_addr)
        *packet_addr = (flags & NK_SINGMUX_FLAG_ADDR) != 0;

    if (atype == 0x01) {
        uint8_t v4[4];
        if (smux_stream_read_exact(st, v4, 4) != 0)
            return -1;
        inet_ntop(AF_INET, v4, host, 256);
    } else if (atype == 0x03) {
        uint8_t dlen = 0;
        if (smux_stream_read_exact(st, &dlen, 1) != 0 || dlen == 0)
            return -1;
        if (smux_stream_read_exact(st, (uint8_t *)host, dlen) != 0)
            return -1;
        host[dlen] = '\0';
    } else if (atype == 0x04) {
        uint8_t v6[16];
        if (smux_stream_read_exact(st, v6, 16) != 0)
            return -1;
        inet_ntop(AF_INET6, v6, host, 256);
    } else {
        return -1;
    }
    uint8_t pb[2];
    if (smux_stream_read_exact(st, pb, 2) != 0)
        return -1;
    *port = ((int)pb[0] << 8) | pb[1];
    return 0;
}

int nk_singmux_read_stream_resp(nk_smux_stream *st, char *err, size_t errlen)
{
    uint8_t status = 0;
    if (smux_stream_read_exact(st, &status, 1) != 0) {
        snprintf(err, errlen, "sing-mux: stream closed before status");
        return -1;
    }
    if (status == NK_SINGMUX_STATUS_OK)
        return 0;
    if (status != NK_SINGMUX_STATUS_ERR) {
        snprintf(err, errlen, "sing-mux: invalid stream status %u", status);
        return -1;
    }
    size_t mlen = 0;
    int shift = 0;
    for (;;) {
        uint8_t b = 0;
        if (smux_stream_read_exact(st, &b, 1) != 0) {
            snprintf(err, errlen, "sing-mux: truncated error response");
            return -1;
        }
        mlen |= (size_t)(b & 0x7fu) << shift;
        if (!(b & 0x80u))
            break;
        shift += 7;
        if (shift >= 28) {
            snprintf(err, errlen, "sing-mux: error varint overflow");
            return -1;
        }
    }
    char msg[200];
    size_t keep = mlen < sizeof(msg) - 1 ? mlen : sizeof(msg) - 1;
    if (keep && smux_stream_read_exact(st, (uint8_t *)msg, keep) != 0) {
        snprintf(err, errlen, "sing-mux: truncated error body");
        return -1;
    }
    msg[keep] = '\0';
    size_t rem = mlen - keep;
    while (rem > 0) {
        uint8_t skip[128];
        size_t w = rem > sizeof(skip) ? sizeof(skip) : rem;
        if (smux_stream_read_exact(st, skip, w) != 0)
            break;
        rem -= w;
    }
    snprintf(err, errlen, "sing-mux: remote error: %s", msg[0] ? msg : "rejected");
    return -1;
}

int nk_singmux_write_stream_resp_err(nk_smux_stream *st, const char *msg)
{
    const char *m = msg ? msg : "rejected";
    size_t mlen = strlen(m);
    if (mlen > 200)
        mlen = 200;
    uint8_t buf[208];
    size_t o = 0;
    buf[o++] = NK_SINGMUX_STATUS_ERR;
    if (mlen < 128) {
        buf[o++] = (uint8_t)mlen;
    } else {
        buf[o++] = (uint8_t)((mlen & 0x7fu) | 0x80u);
        buf[o++] = (uint8_t)(mlen >> 7);
    }
    memcpy(buf + o, m, mlen);
    o += mlen;
    char err[64];
    return nk_smux_stream_write(st, buf, o, err, sizeof(err));
}

/* ================================================================== */
/* xtaci/smux v2 session & priority/fair-queue TX shaper              */
/* ================================================================== */

static void smux_tx_acquire(nk_smux_session *s, int prio, uint32_t sid)
{
    pthread_mutex_lock(&s->write_lock);
    if (!s->tx_busy) {
        s->tx_busy = 1;
        if (prio == SMUX_TX_PRIO_BULK && sid)
            s->tx_last_bulk_sid = sid;
        pthread_mutex_unlock(&s->write_lock);
        return;
    }
    smux_tx_waiter w;
    w.prio = prio;
    w.sid = sid;
    w.seq = ++s->tx_seq;
    w.granted = 0;
    w.next = s->tx_waiters;
    s->tx_waiters = &w;
    while (!w.granted)
        pthread_cond_wait(&s->tx_arb_cond, &s->write_lock);
    pthread_mutex_unlock(&s->write_lock);
}

static void smux_tx_release(nk_smux_session *s)
{
    pthread_mutex_lock(&s->write_lock);
    smux_tx_waiter **best_slot = NULL;
    smux_tx_waiter *best = NULL;
    for (smux_tx_waiter **slot = &s->tx_waiters; *slot; slot = &(*slot)->next) {
        smux_tx_waiter *w = *slot;
        if (!best) {
            best = w;
            best_slot = slot;
            continue;
        }
        int better = 0;
        if (w->prio != best->prio) {
            better = w->prio < best->prio;
        } else if (w->prio == SMUX_TX_PRIO_BULK) {
            int w_same = (w->sid != 0 && w->sid == s->tx_last_bulk_sid);
            int b_same = (best->sid != 0 && best->sid == s->tx_last_bulk_sid);
            if (w_same != b_same)
                better = !w_same;
            else
                better = w->seq < best->seq;
        } else {
            better = w->seq < best->seq;
        }
        if (better) {
            best = w;
            best_slot = slot;
        }
    }
    if (best) {
        *best_slot = best->next;
        best->next = NULL;
        best->granted = 1;
        if (best->prio == SMUX_TX_PRIO_BULK && best->sid)
            s->tx_last_bulk_sid = best->sid;
        pthread_cond_broadcast(&s->tx_arb_cond);
    } else {
        s->tx_busy = 0;
    }
    pthread_mutex_unlock(&s->write_lock);
}

static size_t smux_bucket(uint32_t sid)
{
    return sid & (SMUX_BUCKETS - 1u);
}

static nk_smux_stream *smux_find_locked(nk_smux_session *s, uint32_t sid)
{
    for (nk_smux_stream *st = s->buckets[smux_bucket(sid)]; st; st = st->next)
        if (st->sid == sid)
            return st;
    return NULL;
}

static void smux_unlink_locked(nk_smux_session *s, nk_smux_stream *st)
{
    if (st->unlinked)
        return;
    nk_smux_stream **slot = &s->buckets[smux_bucket(st->sid)];
    while (*slot && *slot != st)
        slot = &(*slot)->next;
    if (*slot == st)
        *slot = st->next;
    st->unlinked = 1;
    if (s->active_streams > 0)
        s->active_streams--;
    if (s->active_streams == 0)
        s->last_active_ms = smux_mono_ms();
}

static void smux_session_destroy(nk_smux_session *s)
{
    if (s->io.close)
        s->io.close(s->io.ctx);
    free(s->wbuf);
    pthread_cond_destroy(&s->accept_cond);
    pthread_cond_destroy(&s->tx_cond);
    pthread_mutex_destroy(&s->state_lock);
    pthread_cond_destroy(&s->tx_arb_cond);
    pthread_mutex_destroy(&s->write_lock);
    free(s);
}

static void smux_session_unref(nk_smux_session *s)
{
    if (!s)
        return;
    pthread_mutex_lock(&s->state_lock);
    int left = --s->refcnt;
    pthread_mutex_unlock(&s->state_lock);
    if (left == 0)
        smux_session_destroy(s);
}

static void smux_session_fail(nk_smux_session *s)
{
    pthread_mutex_lock(&s->state_lock);
    int was_dead = s->dead;
    s->dead = 1;
    for (size_t i = 0; i < SMUX_BUCKETS; i++) {
        for (nk_smux_stream *st = s->buckets[i]; st; st = st->next)
            pthread_cond_signal(&st->rx_cond);
    }
    pthread_cond_broadcast(&s->tx_cond);
    pthread_cond_broadcast(&s->accept_cond);
    pthread_mutex_unlock(&s->state_lock);
    if (!was_dead && s->io.shutdown)
        s->io.shutdown(s->io.ctx);
}

/* Caller must hold TX ownership via smux_tx_acquire(). */
static int smux_send_frame_locked(nk_smux_session *s, uint8_t cmd, uint32_t sid,
                                  const void *data, uint16_t len)
{
    uint8_t hdr[SMUX_HDR_LEN];
    hdr[0] = (uint8_t)s->version;
    hdr[1] = cmd;
    put_le16(hdr + 2, len);
    put_le32(hdr + 4, sid);
    int rc;
    if (len == 0) {
        rc = s->io.write_all(s->io.ctx, hdr, SMUX_HDR_LEN);
    } else if (len <= 1024u) {
        uint8_t stack[SMUX_HDR_LEN + 1024u];
        memcpy(stack, hdr, SMUX_HDR_LEN);
        memcpy(stack + SMUX_HDR_LEN, data, len);
        rc = s->io.write_all(s->io.ctx, stack, SMUX_HDR_LEN + len);
    } else {
        size_t need = SMUX_HDR_LEN + len;
        if (need > s->wbuf_cap) {
            uint8_t *nb = (uint8_t *)realloc(s->wbuf, need);
            if (!nb)
                return -1;
            s->wbuf = nb;
            s->wbuf_cap = need;
        }
        memcpy(s->wbuf, hdr, SMUX_HDR_LEN);
        memcpy(s->wbuf + SMUX_HDR_LEN, data, len);
        rc = s->io.write_all(s->io.ctx, s->wbuf, need);
    }
    if (rc == 0)
        __atomic_store_n(&s->last_tx_ms, smux_mono_ms(), __ATOMIC_RELEASE);
    return rc;
}

static int smux_send_ctrl(nk_smux_session *s, uint8_t cmd, uint32_t sid, const void *data,
                          uint16_t len)
{
    smux_tx_acquire(s, SMUX_TX_PRIO_CTRL, 0);
    int rc = smux_send_frame_locked(s, cmd, sid, data, len);
    smux_tx_release(s);
    return rc;
}

static int smux_stream_rx_push_locked(nk_smux_session *s, nk_smux_stream *st, const uint8_t *data,
                                      size_t len)
{
    if (!len)
        return 0;
    size_t need = st->rx_len + len;
    if (need > (size_t)s->max_stream_buf + 65536u)
        return -1;
    if (s->rx_total_bytes > s->max_recv_buf || len > s->max_recv_buf - s->rx_total_bytes)
        return -1;
    if (need > st->rx_cap) {
        size_t ncap = st->rx_cap ? st->rx_cap : 16384u;
        size_t limit = (size_t)s->max_stream_buf + 65536u;
        while (ncap < need) {
            if (ncap >= limit / 2) {
                ncap = limit;
                break;
            }
            ncap <<= 1;
        }
        if (ncap > limit)
            ncap = limit;
        uint8_t *nb = (uint8_t *)malloc(ncap);
        if (!nb)
            return -1;
        if (st->rx_len) {
            size_t first = st->rx_cap - st->rx_head;
            if (first > st->rx_len)
                first = st->rx_len;
            memcpy(nb, st->rx_buf + st->rx_head, first);
            if (st->rx_len > first)
                memcpy(nb + first, st->rx_buf, st->rx_len - first);
        }
        free(st->rx_buf);
        st->rx_buf = nb;
        st->rx_cap = ncap;
        st->rx_head = 0;
    }
    size_t tail = (st->rx_head + st->rx_len) % st->rx_cap;
    size_t first = st->rx_cap - tail;
    if (first > len)
        first = len;
    memcpy(st->rx_buf + tail, data, first);
    if (len > first)
        memcpy(st->rx_buf, data + first, len - first);
    st->rx_len += len;
    s->rx_total_bytes += len;
    return 0;
}

static void *smux_reader_main(void *arg)
{
    nk_smux_session *s = (nk_smux_session *)arg;
    uint8_t *frame = (uint8_t *)malloc(SMUX_MAX_FRAME);
    if (!frame)
        goto out;

    for (;;) {
        if (s->io.poll_read) {
            int poll_ms = 2000;
            if (s->keepalive_ms) {
                uint32_t half = s->keepalive_ms / 2u;
                if (half < 20u)
                    half = 20u;
                if (half < (uint32_t)poll_ms)
                    poll_ms = (int)half;
            }
            int r = s->io.poll_read(s->io.ctx, poll_ms);
            if (r < 0)
                break;
            if (r == 0) {
                uint64_t now = smux_mono_ms();
                uint64_t ltx = __atomic_load_n(&s->last_tx_ms, __ATOMIC_ACQUIRE);
                int dead = 0, send_nop = 0;
                pthread_mutex_lock(&s->state_lock);
                if (s->dead) {
                    dead = 1;
                } else if (s->timeout_ms && now >= s->last_rx_ms &&
                           now - s->last_rx_ms >= s->timeout_ms) {
                    dead = 1;
                } else if (s->keepalive_ms &&
                           ((now >= ltx && now - ltx >= s->keepalive_ms) ||
                            (now >= s->last_rx_ms && now - s->last_rx_ms >= s->keepalive_ms)) &&
                           now >= s->last_nop_ms && now - s->last_nop_ms >= s->keepalive_ms) {
                    s->last_nop_ms = now;
                    send_nop = 1;
                }
                pthread_mutex_unlock(&s->state_lock);
                if (dead)
                    break;
                if (send_nop && smux_send_ctrl(s, SMUX_CMD_NOP, 0, NULL, 0) != 0)
                    break;
                continue;
            }
        }

        uint8_t hdr[SMUX_HDR_LEN];
        if (io_read_exact(&s->io, hdr, SMUX_HDR_LEN) != 0)
            break;
        uint8_t ver = hdr[0];
        uint8_t cmd = hdr[1];
        uint16_t flen = le16(hdr + 2);
        uint32_t sid = le32(hdr + 4);
        if (ver != SMUX_VER_1 && ver != SMUX_VER_2)
            break;
        if (flen > SMUX_MAX_FRAME)
            break;
        if (flen && io_read_exact(&s->io, frame, flen) != 0)
            break;

        uint64_t now = smux_mono_ms();
        int send_fin_sid = 0;
        int send_nop_reply = 0;
        pthread_mutex_lock(&s->state_lock);
        s->last_rx_ms = now;
        if (cmd == SMUX_CMD_SYN) {
            if (!smux_find_locked(s, sid) && s->is_server &&
                (!s->max_streams || s->active_streams < s->max_streams)) {
                nk_smux_stream *st = (nk_smux_stream *)calloc(1, sizeof(*st));
                if (st && pthread_cond_init(&st->rx_cond, NULL) == 0) {
                    st->sess = s;
                    st->sid = sid;
                    st->peer_window = s->max_stream_buf;
                    size_t b = smux_bucket(sid);
                    st->next = s->buckets[b];
                    s->buckets[b] = st;
                    s->active_streams++;
                    s->streams_opened++;
                    s->refcnt++;
                    if (s->accept_tail)
                        s->accept_tail->accept_next = st;
                    else
                        s->accept_head = st;
                    s->accept_tail = st;
                    pthread_cond_signal(&s->accept_cond);
                } else {
                    free(st);
                    send_fin_sid = 1;
                }
            } else if (!s->is_server) {
                /* Client does not accept server-initiated streams. */
                send_fin_sid = 1;
            }
        } else if (cmd == SMUX_CMD_FIN) {
            nk_smux_stream *st = smux_find_locked(s, sid);
            if (st) {
                st->remote_eof = 1;
                pthread_cond_signal(&st->rx_cond);
                pthread_cond_broadcast(&s->tx_cond);
            }
        } else if (cmd == SMUX_CMD_PSH) {
            nk_smux_stream *st = smux_find_locked(s, sid);
            if (st && !st->aborted) {
                if (smux_stream_rx_push_locked(s, st, frame, flen) != 0) {
                    st->aborted = 1;
                    send_fin_sid = 1;
                }
                pthread_cond_signal(&st->rx_cond);
            }
        } else if (cmd == SMUX_CMD_UPD) {
            nk_smux_stream *st = smux_find_locked(s, sid);
            if (st && flen >= 8) {
                st->peer_consumed = le32(frame);
                uint32_t pwin = le32(frame + 4);
                if (pwin > 4u * 1024u * 1024u)
                    pwin = 4u * 1024u * 1024u;
                st->peer_window = pwin;
                pthread_cond_broadcast(&s->tx_cond);
            }
        } else if (cmd == SMUX_CMD_NOP) {
            /* Keepalive received; reply if silent for >= keepalive_ms/2 (prevents ping-pong). */
            uint64_t ltx = __atomic_load_n(&s->last_tx_ms, __ATOMIC_ACQUIRE);
            if (s->keepalive_ms && now >= ltx && now - ltx >= s->keepalive_ms / 2u &&
                now >= s->last_nop_ms && now - s->last_nop_ms >= s->keepalive_ms / 2u) {
                s->last_nop_ms = now;
                send_nop_reply = 1;
            }
        } else {
            pthread_mutex_unlock(&s->state_lock);
            break;
        }
        if (!send_nop_reply && s->keepalive_ms) {
            uint64_t ltx = __atomic_load_n(&s->last_tx_ms, __ATOMIC_ACQUIRE);
            if (now >= ltx && now - ltx >= s->keepalive_ms && now >= s->last_nop_ms &&
                now - s->last_nop_ms >= s->keepalive_ms) {
                s->last_nop_ms = now;
                send_nop_reply = 1;
            }
        }
        pthread_mutex_unlock(&s->state_lock);

        if (send_fin_sid)
            (void)smux_send_ctrl(s, SMUX_CMD_FIN, sid, NULL, 0);
        if (send_nop_reply)
            (void)smux_send_ctrl(s, SMUX_CMD_NOP, 0, NULL, 0);
    }

out:
    free(frame);
    smux_session_fail(s);

    /* Drain any unaccepted server streams so they don't leak */
    for (;;) {
        pthread_mutex_lock(&s->state_lock);
        nk_smux_stream *orphan = s->accept_head;
        if (orphan) {
            s->accept_head = orphan->accept_next;
            if (!s->accept_head)
                s->accept_tail = NULL;
            smux_unlink_locked(s, orphan);
            if (orphan->rx_len) {
                s->rx_total_bytes = s->rx_total_bytes >= orphan->rx_len
                                        ? s->rx_total_bytes - orphan->rx_len
                                        : 0;
                orphan->rx_len = 0;
            }
        }
        pthread_mutex_unlock(&s->state_lock);
        if (!orphan)
            break;
        pthread_cond_destroy(&orphan->rx_cond);
        free(orphan->rx_buf);
        free(orphan);
        smux_session_unref(s);
    }

    smux_session_unref(s);
    return NULL;
}

nk_smux_session *nk_smux_session_new(nk_smux_io io, const nk_smux_cfg *cfg)
{
    nk_smux_session *s = (nk_smux_session *)calloc(1, sizeof(*s));
    if (!s)
        return NULL;
    s->io = io;
    s->is_server = cfg ? cfg->is_server : 0;
    s->version = (cfg && cfg->version == SMUX_VER_1) ? SMUX_VER_1 : SMUX_VER_2;
    s->max_frame = SMUX_MAX_FRAME;
    s->max_stream_buf = (cfg && cfg->max_stream_buf) ? cfg->max_stream_buf : (256u * 1024u);
    s->max_recv_buf = (cfg && cfg->max_recv_buf) ? cfg->max_recv_buf : (2u * 1024u * 1024u);
    if (s->max_recv_buf < s->max_stream_buf)
        s->max_recv_buf = s->max_stream_buf;
    s->keepalive_ms = (cfg && cfg->keepalive_ms) ? cfg->keepalive_ms : SMUX_DEFAULT_KEEPALIVE_MS;
    s->timeout_ms = (cfg && cfg->timeout_ms) ? cfg->timeout_ms : SMUX_DEFAULT_TIMEOUT_MS;
    s->max_streams = cfg ? cfg->max_streams : 0;
    s->next_sid = s->is_server ? 2u : 1u;
    s->created_ms = smux_mono_ms();
    s->last_active_ms = s->created_ms;
    s->last_rx_ms = s->created_ms;
    s->last_tx_ms = s->created_ms;
    s->last_nop_ms = s->created_ms;
    s->refcnt = 2; /* caller + reader thread */

    pthread_mutex_init(&s->write_lock, NULL);
    pthread_cond_init(&s->tx_arb_cond, NULL);
    pthread_mutex_init(&s->state_lock, NULL);
    init_mono_cond(&s->tx_cond);
    init_mono_cond(&s->accept_cond);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, SMUX_STACK_SIZE);
    int rc = pthread_create(&s->reader, &attr, smux_reader_main, s);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        /* The caller owns io until a reader has started successfully. */
        s->io.close = NULL;
        smux_session_destroy(s);
        return NULL;
    }
    return s;
}

int nk_smux_session_dead(nk_smux_session *s)
{
    if (!s)
        return 1;
    pthread_mutex_lock(&s->state_lock);
    int d = s->dead;
    pthread_mutex_unlock(&s->state_lock);
    return d;
}

uint32_t nk_smux_session_active(nk_smux_session *s)
{
    if (!s)
        return 0;
    pthread_mutex_lock(&s->state_lock);
    uint32_t n = s->active_streams;
    pthread_mutex_unlock(&s->state_lock);
    return n;
}

void nk_smux_session_close(nk_smux_session *s)
{
    if (!s)
        return;
    smux_session_fail(s);
    /* Retiring a carrier must not block other openers. The reader retains
     * its own session reference until its final cleanup. */
    pthread_detach(s->reader);
    smux_session_unref(s);
}

void nk_smux_session_wait_close(nk_smux_session *s)
{
    if (!s)
        return;
    smux_session_fail(s);
    pthread_join(s->reader, NULL);
    smux_session_unref(s);
}

/* Caller holds state_lock. A full session can still carry existing streams. */
static int smux_has_capacity(const nk_smux_session *s)
{
    return s->next_sid < 0xFFFFFFF0u &&
           (!s->max_streams || s->active_streams < s->max_streams);
}

static nk_smux_stream *smux_session_open(nk_smux_session *s, char *err, size_t errlen, int *busy)
{
    if (busy)
        *busy = 0;
    if (!s) {
        snprintf(err, errlen, "smux: null session");
        return NULL;
    }
    nk_smux_stream *st = (nk_smux_stream *)calloc(1, sizeof(*st));
    if (!st) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    if (pthread_cond_init(&st->rx_cond, NULL) != 0) {
        free(st);
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    st->sess = s;

    smux_tx_acquire(s, SMUX_TX_PRIO_CTRL, 0);
    pthread_mutex_lock(&s->state_lock);
    if (s->dead || !smux_has_capacity(s)) {
        if (busy)
            *busy = !s->dead;
        pthread_mutex_unlock(&s->state_lock);
        smux_tx_release(s);
        pthread_cond_destroy(&st->rx_cond);
        free(st);
        snprintf(err, errlen, "smux: session unavailable");
        return NULL;
    }
    uint32_t sid = s->next_sid;
    s->next_sid += 2u;
    st->sid = sid;
    st->peer_window = s->max_stream_buf;
    size_t b = smux_bucket(sid);
    st->next = s->buckets[b];
    s->buckets[b] = st;
    s->active_streams++;
    s->streams_opened++;
    s->refcnt++;
    pthread_mutex_unlock(&s->state_lock);

    int rc = smux_send_frame_locked(s, SMUX_CMD_SYN, sid, NULL, 0);
    smux_tx_release(s);
    if (rc != 0) {
        pthread_mutex_lock(&s->state_lock);
        smux_unlink_locked(s, st);
        pthread_mutex_unlock(&s->state_lock);
        smux_session_fail(s);
        pthread_cond_destroy(&st->rx_cond);
        free(st);
        smux_session_unref(s);
        snprintf(err, errlen, "smux: send SYN failed");
        return NULL;
    }
    return st;
}

nk_smux_stream *nk_smux_session_open(nk_smux_session *s, char *err, size_t errlen)
{
    return smux_session_open(s, err, errlen, NULL);
}

nk_smux_stream *nk_smux_session_accept(nk_smux_session *s, int timeout_ms)
{
    if (!s)
        return NULL;
    pthread_mutex_lock(&s->state_lock);
    struct timespec dl;
    int have_dl = 0;
    while (!s->accept_head && !s->dead) {
        if (timeout_ms == 0) {
            pthread_mutex_unlock(&s->state_lock);
            return NULL;
        }
        if (timeout_ms > 0) {
            if (!have_dl) {
                fill_deadline(&dl, timeout_ms);
                have_dl = 1;
            }
            if (pthread_cond_timedwait(&s->accept_cond, &s->state_lock, &dl) == ETIMEDOUT) {
                pthread_mutex_unlock(&s->state_lock);
                return NULL;
            }
        } else {
            pthread_cond_wait(&s->accept_cond, &s->state_lock);
        }
    }
    nk_smux_stream *st = s->accept_head;
    if (st) {
        s->accept_head = st->accept_next;
        if (!s->accept_head)
            s->accept_tail = NULL;
        st->accept_next = NULL;
    }
    pthread_mutex_unlock(&s->state_lock);
    return st;
}

ssize_t nk_smux_stream_read(nk_smux_stream *st, void *buf, size_t len)
{
    if (!st || !len)
        return -1;
    nk_smux_session *s = st->sess;
    int send_upd = 0;
    uint32_t upd_consumed = 0, upd_win = 0;
    ssize_t ret = 0;

    pthread_mutex_lock(&s->state_lock);
    for (;;) {
        if (st->aborted) {
            ret = -1;
            break;
        }
        if (st->rx_len > 0) {
            size_t take = st->rx_len < len ? st->rx_len : len;
            size_t first = st->rx_cap - st->rx_head;
            if (first > take)
                first = take;
            memcpy(buf, st->rx_buf + st->rx_head, first);
            if (take > first)
                memcpy((uint8_t *)buf + first, st->rx_buf, take - first);
            st->rx_head = (st->rx_head + take) % st->rx_cap;
            st->rx_len -= take;
            s->rx_total_bytes = s->rx_total_bytes >= take ? s->rx_total_bytes - take : 0;
            if (st->rx_len == 0 && st->rx_cap > 65536u) {
                free(st->rx_buf);
                st->rx_buf = NULL;
                st->rx_cap = 0;
                st->rx_head = 0;
            }
            st->num_read += (uint32_t)take;
            st->incr += (uint32_t)take;
            uint32_t thresh = s->max_stream_buf / 4u;
            if (thresh < 16384u)
                thresh = 16384u;
            if (s->version >= SMUX_VER_2 && !st->remote_eof && !s->dead && st->incr >= thresh) {
                st->incr = 0;
                upd_consumed = st->num_read;
                upd_win = s->max_stream_buf;
                send_upd = 1;
            }
            ret = (ssize_t)take;
            break;
        }
        if (st->remote_eof) {
            ret = 0;
            break;
        }
        if (s->dead) {
            ret = -1;
            break;
        }
        pthread_cond_wait(&st->rx_cond, &s->state_lock);
    }
    pthread_mutex_unlock(&s->state_lock);

    if (send_upd) {
        uint8_t upd[8];
        put_le32(upd, upd_consumed);
        put_le32(upd + 4, upd_win);
        if (smux_send_ctrl(s, SMUX_CMD_UPD, st->sid, upd, 8) != 0)
            smux_session_fail(s);
    }
    return ret;
}

int nk_smux_stream_write(nk_smux_stream *st, const void *data, size_t len, char *err,
                         size_t errlen)
{
    if (!st) {
        snprintf(err, errlen, "smux: null stream");
        return -1;
    }
    nk_smux_session *s = st->sess;
    const uint8_t *p = (const uint8_t *)data;
    while (len > 0) {
        pthread_mutex_lock(&s->state_lock);
        struct timespec dl;
        int have_dl = 0;
        while (!st->aborted && !st->local_eof && !s->dead) {
            if (s->version < SMUX_VER_2)
                break;
            int64_t inflight = (int64_t)(uint32_t)(st->num_written - st->peer_consumed);
            if ((int64_t)st->peer_window - inflight > 0)
                break;
            if (!have_dl) {
                fill_deadline(&dl, SMUX_TX_TIMEOUT_SEC * 1000);
                have_dl = 1;
            }
            if (pthread_cond_timedwait(&s->tx_cond, &s->state_lock, &dl) == ETIMEDOUT) {
                pthread_mutex_unlock(&s->state_lock);
                snprintf(err, errlen, "smux: flow control timeout");
                return -1;
            }
        }
        if (st->aborted || st->local_eof || s->dead) {
            pthread_mutex_unlock(&s->state_lock);
            snprintf(err, errlen, "smux: stream closed");
            return -1;
        }
        pthread_mutex_unlock(&s->state_lock);

        int prio = len <= SMUX_INTERACTIVE_MAX ? SMUX_TX_PRIO_INTERACTIVE : SMUX_TX_PRIO_BULK;
        smux_tx_acquire(s, prio, st->sid);
        pthread_mutex_lock(&s->state_lock);
        if (st->aborted || st->local_eof || s->dead) {
            pthread_mutex_unlock(&s->state_lock);
            smux_tx_release(s);
            snprintf(err, errlen, "smux: stream closed");
            return -1;
        }
        size_t chunk = len > s->max_frame ? s->max_frame : len;
        if (s->version >= SMUX_VER_2) {
            int64_t inflight = (int64_t)(uint32_t)(st->num_written - st->peer_consumed);
            int64_t win = (int64_t)st->peer_window - inflight;
            if (win <= 0) {
                pthread_mutex_unlock(&s->state_lock);
                smux_tx_release(s);
                continue;
            }
            if ((uint64_t)win < chunk)
                chunk = (size_t)win;
        }
        st->num_written += (uint32_t)chunk;
        pthread_mutex_unlock(&s->state_lock);

        int rc = smux_send_frame_locked(s, SMUX_CMD_PSH, st->sid, p, (uint16_t)chunk);
        smux_tx_release(s);
        if (rc != 0) {
            smux_session_fail(s);
            snprintf(err, errlen, "smux: write failed");
            return -1;
        }
        p += chunk;
        len -= chunk;
    }
    return 0;
}

void nk_smux_stream_abort(nk_smux_stream *st)
{
    if (!st)
        return;
    nk_smux_session *s = st->sess;
    pthread_mutex_lock(&s->state_lock);
    st->aborted = 1;
    pthread_cond_signal(&st->rx_cond);
    pthread_cond_broadcast(&s->tx_cond);
    pthread_mutex_unlock(&s->state_lock);
}

void nk_smux_stream_close(nk_smux_stream *st)
{
    if (!st)
        return;
    nk_smux_session *s = st->sess;
    uint32_t sid = st->sid;
    int send_fin = 0;

    pthread_mutex_lock(&s->state_lock);
    st->aborted = 1;
    smux_unlink_locked(s, st);
    if (st->rx_len) {
        s->rx_total_bytes = s->rx_total_bytes >= st->rx_len ? s->rx_total_bytes - st->rx_len : 0;
        st->rx_len = 0;
    }
    if (!s->dead && !st->local_eof) {
        st->local_eof = 1;
        send_fin = 1;
    }
    pthread_mutex_unlock(&s->state_lock);

    if (send_fin && smux_send_ctrl(s, SMUX_CMD_FIN, sid, NULL, 0) != 0)
        smux_session_fail(s);

    pthread_cond_destroy(&st->rx_cond);
    free(st->rx_buf);
    free(st);
    smux_session_unref(s);
}

uint32_t nk_smux_stream_id(const nk_smux_stream *st)
{
    return st ? st->sid : 0;
}

/* ================================================================== */
/* Client sing-mux connection pool (nk_smux_pool)                     */
/* ================================================================== */

typedef struct {
    int is_ws;
    nk_hconn hconn;
    nk_ws *ws;
    nk_venc_conn *venc;
    int vless_resp_done;
} client_carrier;

static ssize_t carrier_transport_read(void *ctx, void *buf, size_t len)
{
    client_carrier *cc = (client_carrier *)ctx;
    return cc->is_ws ? nk_ws_read(cc->ws, buf, len) : nk_hconn_read_body(&cc->hconn, buf, len);
}

static int carrier_transport_write_all(void *ctx, const void *buf, size_t len)
{
    client_carrier *cc = (client_carrier *)ctx;
    char err[128];
    return cc->is_ws ? nk_ws_write(cc->ws, buf, len, err, sizeof(err))
                     : nk_hconn_write(&cc->hconn, buf, len, err, sizeof(err));
}

static ssize_t carrier_read_raw(client_carrier *cc, void *buf, size_t len)
{
    if (cc->venc)
        return nk_venc_conn_read(cc->venc, buf, len);
    return carrier_transport_read(cc, buf, len);
}

static ssize_t carrier_read(void *ctx, void *buf, size_t len)
{
    client_carrier *cc = (client_carrier *)ctx;
    if (!cc->vless_resp_done) {
        uint8_t hdr[2];
        size_t got = 0;
        while (got < 2) {
            ssize_t n = carrier_read_raw(cc, hdr + got, 2 - got);
            if (n <= 0)
                return -1;
            got += (size_t)n;
        }
        if (hdr[0] != 0)
            return -1;
        size_t addon = hdr[1];
        while (addon > 0) {
            uint8_t skip[64];
            size_t want = addon > sizeof(skip) ? sizeof(skip) : addon;
            ssize_t n = carrier_read_raw(cc, skip, want);
            if (n <= 0)
                return -1;
            addon -= (size_t)n;
        }
        cc->vless_resp_done = 1;
    }
    return carrier_read_raw(cc, buf, len);
}

static int carrier_write_all(void *ctx, const void *buf, size_t len)
{
    client_carrier *cc = (client_carrier *)ctx;
    if (cc->venc) {
        char err[128];
        return nk_venc_conn_write(cc->venc, buf, len, err, sizeof(err));
    }
    return carrier_transport_write_all(cc, buf, len);
}

static void carrier_shutdown(void *ctx)
{
    client_carrier *cc = (client_carrier *)ctx;
    int fd = cc->is_ws ? nk_ws_fd(cc->ws) : cc->hconn.fd;
    if (fd >= 0)
        shutdown(fd, SHUT_RDWR);
}

static void carrier_close(void *ctx)
{
    client_carrier *cc = (client_carrier *)ctx;
    nk_venc_conn_free(cc->venc);
    if (cc->is_ws)
        nk_ws_free(cc->ws);
    else
        nk_hconn_close(&cc->hconn);
    free(cc);
}

static int carrier_poll_read(void *ctx, int timeout_ms)
{
    client_carrier *cc = (client_carrier *)ctx;
    if (nk_venc_conn_pending(cc->venc))
        return 1;
    if (cc->is_ws ? nk_ws_pending(cc->ws) : nk_hconn_pending(&cc->hconn))
        return 1;
    int fd = cc->is_ws ? nk_ws_fd(cc->ws) : cc->hconn.fd;
    if (fd < 0)
        return -1;
    struct pollfd pf;
    pf.fd = fd;
    pf.events = POLLIN;
    pf.revents = 0;
    int r = poll(&pf, 1, timeout_ms);
    if (r < 0)
        return errno == EINTR ? 0 : -1;
    return r;
}

struct nk_smux_pool {
    const nk_outbound *ob;
    nk_tls_cfg tls;
    uint8_t pub[32];
    uint8_t sid[8];
    char sni_buf[256];
    char alpn_buf[64];
    char ca_buf[256];
    int padding;
    int max_conns;
    int pool_size;
    uint32_t max_streams;

    pthread_mutex_t lock;
    pthread_cond_t dial_cond;
    nk_smux_session *pool[SMUX_POOL_MAX];
    unsigned pool_rr;
    int dialing;
    int stopped;
};

nk_smux_pool *nk_smux_pool_new(const nk_outbound *ob, const nk_tls_cfg *tls, int max_conns,
                               int padding)
{
    if (!ob)
        return NULL;
    nk_smux_pool *p = (nk_smux_pool *)calloc(1, sizeof(*p));
    if (!p)
        return NULL;
    p->ob = ob;
    p->padding = padding || ob->smux_padding;
    p->max_conns = max_conns;
    p->pool_size = ob->smux_max_conns > 1 ? ob->smux_max_conns : 1;
    if (p->pool_size > SMUX_POOL_MAX)
        p->pool_size = SMUX_POOL_MAX;
    p->max_streams = ob->smux_max_streams > 0 ? (uint32_t)ob->smux_max_streams : 64u;

    if (tls) {
        p->tls = *tls;
        p->tls.hy2 = NULL;
        p->tls.h2mux = NULL;
        p->tls.dnstt = NULL;
        p->tls.wg = NULL;
        p->tls.smux = NULL;
        if (tls->sni) {
            snprintf(p->sni_buf, sizeof(p->sni_buf), "%s", tls->sni);
            p->tls.sni = p->sni_buf;
        }
        if (tls->alpn) {
            snprintf(p->alpn_buf, sizeof(p->alpn_buf), "%s", tls->alpn);
            p->tls.alpn = p->alpn_buf;
        }
        if (tls->ca_file) {
            snprintf(p->ca_buf, sizeof(p->ca_buf), "%s", tls->ca_file);
            p->tls.ca_file = p->ca_buf;
        }
        if (tls->reality_pubkey) {
            memcpy(p->pub, tls->reality_pubkey, 32);
            p->tls.reality_pubkey = p->pub;
        }
        if (tls->reality_shortid && tls->reality_shortid_len) {
            size_t n = tls->reality_shortid_len > sizeof(p->sid) ? sizeof(p->sid)
                                                                 : tls->reality_shortid_len;
            memcpy(p->sid, tls->reality_shortid, n);
            p->tls.reality_shortid = p->sid;
            p->tls.reality_shortid_len = n;
        }
    }

    pthread_mutex_init(&p->lock, NULL);
    pthread_cond_init(&p->dial_cond, NULL);
    return p;
}

static nk_smux_session *pool_dial_session(nk_smux_pool *p, char *err, size_t errlen)
{
    uint8_t uuid[16];
    if (!p->ob->uuid || nk_uuid_parse(p->ob->uuid, uuid) != 0) {
        snprintf(err, errlen, "smux: invalid VLESS uuid");
        return NULL;
    }

    client_carrier *cc = (client_carrier *)calloc(1, sizeof(*cc));
    if (!cc) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    cc->hconn.fd = -1;

    if (p->ob->network == NK_NET_WS || p->ob->network == NK_NET_HTTPUPGRADE) {
        cc->is_ws = 1;
        cc->ws = nk_ws_new(p->ob, &p->tls);
        if (!cc->ws || nk_ws_open(cc->ws, err, errlen) != 0) {
            carrier_close(cc);
            return NULL;
        }
        int wfd = nk_ws_fd(cc->ws);
        if (wfd >= 0)
            nk_set_tcp_notsent_lowat(wfd, 65536);
    } else {
        const nk_tls_cfg *tcfg = p->ob->security == NK_SEC_NONE ? NULL : &p->tls;
        if (nk_hconn_open_raw(&cc->hconn, p->ob->addr, p->ob->port, tcfg, err, errlen) != 0) {
            carrier_close(cc);
            return NULL;
        }
        nk_set_tcp_notsent_lowat(cc->hconn.fd, 65536);
    }

    if (p->tls.venc) {
        nk_venc_io vio;
        vio.ctx = cc;
        vio.read = carrier_transport_read;
        vio.write_all = carrier_transport_write_all;
        cc->venc = nk_venc_client_handshake(p->tls.venc, vio, err, errlen);
        if (!cc->venc) {
            carrier_close(cc);
            return NULL;
        }
    }

    /* Send VLESS request (sp.mux.sing-box.arpa:444) + sing-mux SessionRequest in one write. */
    uint8_t init[320 + 5 + SINGMUX_PAD_MAX];
    size_t vlen = nk_vless_build_request(init, 320, uuid, 1, NK_SINGMUX_HOST, NK_SINGMUX_PORT);
    size_t slen = nk_singmux_encode_session_req(init + vlen, sizeof(init) - vlen, p->padding);
    if (!vlen || !slen || carrier_write_all(cc, init, vlen + slen) != 0) {
        snprintf(err, errlen, "smux: handshake write failed");
        carrier_close(cc);
        return NULL;
    }

    nk_smux_io io;
    io.ctx = cc;
    io.read = carrier_read;
    io.write_all = carrier_write_all;
    io.shutdown = carrier_shutdown;
    io.close = carrier_close;
    io.poll_read = carrier_poll_read;

    if (p->padding) {
        nk_singmux_pad *pad = (nk_singmux_pad *)calloc(1, sizeof(*pad));
        if (!pad) {
            carrier_close(cc);
            snprintf(err, errlen, "out of memory");
            return NULL;
        }
        nk_singmux_pad_init(pad, io, 1);
        io = nk_singmux_pad_io(pad);
    }

    nk_smux_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.is_server = 0;
    cfg.version = SMUX_VER_2;
    cfg.max_streams = p->max_streams;
    if (p->max_conns > 0 && p->max_conns <= 16) {
        cfg.max_stream_buf = 128u * 1024u;
        cfg.max_recv_buf = 1024u * 1024u;
    } else {
        cfg.max_stream_buf = 512u * 1024u;
        cfg.max_recv_buf = 4u * 1024u * 1024u;
    }
    nk_smux_session *sess = nk_smux_session_new(io, &cfg);
    if (!sess) {
        io.close(io.ctx);
        snprintf(err, errlen, "smux: cannot start session");
        return NULL;
    }
    return sess;
}

static nk_smux_session *pool_acquire(nk_smux_pool *p, int *reused, char *err, size_t errlen)
{
    for (;;) {
        pthread_mutex_lock(&p->lock);
        if (p->stopped) {
            pthread_mutex_unlock(&p->lock);
            snprintf(err, errlen, "smux: stopped");
            return NULL;
        }
        int start = (int)(p->pool_rr++ % (unsigned)p->pool_size);
        int slot = -1;
        for (int i = 0; i < p->pool_size; i++) {
            int idx = (start + i) % p->pool_size;
            nk_smux_session *s = p->pool[idx];
            if (s) {
                pthread_mutex_lock(&s->state_lock);
                int usable = !s->dead && smux_has_capacity(s);
                int retire = s->dead || (!usable && !s->active_streams);
                if (usable)
                    s->refcnt++;
                pthread_mutex_unlock(&s->state_lock);
                if (usable) {
                    pthread_mutex_unlock(&p->lock);
                    *reused = 1;
                    return s;
                }
                if (!retire)
                    continue;
            }
            if (!p->dialing) {
                slot = idx;
                break;
            }
        }
        if (p->dialing) {
            pthread_cond_wait(&p->dial_cond, &p->lock);
            pthread_mutex_unlock(&p->lock);
            continue;
        }
        if (slot < 0) {
            pthread_mutex_unlock(&p->lock);
            snprintf(err, errlen, "smux: stream limit reached");
            return NULL;
        }

        /* Only one dial may be in flight, so this slot stays empty until
         * it finishes. Never replace a live session at its stream limit. */
        nk_smux_session *retired = p->pool[slot];
        p->pool[slot] = NULL;
        p->dialing = 1;
        pthread_mutex_unlock(&p->lock);
        if (retired)
            nk_smux_session_close(retired);

        nk_smux_session *fresh = pool_dial_session(p, err, errlen);
        pthread_mutex_lock(&p->lock);
        p->dialing = 0;
        if (fresh && !p->stopped) {
            pthread_mutex_lock(&fresh->state_lock);
            fresh->refcnt++;
            pthread_mutex_unlock(&fresh->state_lock);
            p->pool[slot] = fresh;
        }
        int stopped = p->stopped;
        pthread_cond_broadcast(&p->dial_cond);
        pthread_mutex_unlock(&p->lock);

        if (!fresh)
            return NULL;
        if (stopped) {
            nk_smux_session_close(fresh);
            snprintf(err, errlen, "smux: stopped");
            return NULL;
        }
        *reused = 0;
        return fresh;
    }
}

static void pool_detach(nk_smux_pool *p, nk_smux_session *s)
{
    nk_smux_session *drop = NULL;
    pthread_mutex_lock(&p->lock);
    for (int i = 0; i < p->pool_size; i++) {
        if (p->pool[i] == s) {
            drop = p->pool[i];
            p->pool[i] = NULL;
            break;
        }
    }
    pthread_mutex_unlock(&p->lock);
    if (drop)
        nk_smux_session_close(drop);
}

nk_smux_stream *nk_smux_pool_open(nk_smux_pool *p, const char *host, int port, int is_udp,
                                  char *err, size_t errlen)
{
    if (!p) {
        snprintf(err, errlen, "smux: pool not initialized");
        return NULL;
    }
    uint8_t sreq[320];
    size_t sreq_len = nk_singmux_encode_stream_req(sreq, sizeof(sreq), is_udp, host, port);
    if (!sreq_len) {
        snprintf(err, errlen, "smux: invalid destination %s:%d", host ? host : "", port);
        return NULL;
    }

    int retried = 0;
    for (;;) {
        int reused = 0;
        nk_smux_session *s = pool_acquire(p, &reused, err, errlen);
        if (!s)
            return NULL;
        int busy;
        nk_smux_stream *st = smux_session_open(s, err, errlen, &busy);
        if (busy) {
            /* Another opener took the last slot after pool_acquire. */
            smux_session_unref(s);
            continue;
        }
        if (st) {
            st->from_reused = reused;
            if (nk_smux_stream_write(st, sreq, sreq_len, err, errlen) == 0) {
                smux_session_unref(s);
                return st;
            }
            nk_smux_stream_close(st);
        }
        /* Stream-local failures (including allocation failure) must not
         * shut down sibling streams sharing the carrier. */
        int dead = nk_smux_session_dead(s);
        if (dead)
            pool_detach(p, s);
        smux_session_unref(s);
        if (!dead || !reused || retried)
            return NULL;
        retried = 1;
    }
}

int nk_smux_stream_begin_down(nk_smux_stream *st, char *err, size_t errlen)
{
    if (!st) {
        snprintf(err, errlen, "smux: null stream");
        return -1;
    }
    if (st->status_read)
        return 0;
    if (nk_singmux_read_stream_resp(st, err, errlen) != 0)
        return -1;
    st->status_read = 1;
    return 0;
}

void nk_smux_pool_stop(nk_smux_pool *p)
{
    if (!p)
        return;
    nk_smux_session *drops[SMUX_POOL_MAX] = { 0 };
    pthread_mutex_lock(&p->lock);
    p->stopped = 1;
    for (int i = 0; i < p->pool_size; i++) {
        drops[i] = p->pool[i];
        p->pool[i] = NULL;
    }
    pthread_cond_broadcast(&p->dial_cond);
    pthread_mutex_unlock(&p->lock);
    for (int i = 0; i < SMUX_POOL_MAX; i++) {
        if (drops[i])
            nk_smux_session_wait_close(drops[i]);
    }
}

void nk_smux_pool_free(nk_smux_pool *p)
{
    if (!p)
        return;
    nk_smux_pool_stop(p);
    pthread_mutex_lock(&p->lock);
    while (p->dialing)
        pthread_cond_wait(&p->dial_cond, &p->lock);
    pthread_mutex_unlock(&p->lock);
    pthread_cond_destroy(&p->dial_cond);
    pthread_mutex_destroy(&p->lock);
    free(p);
}
