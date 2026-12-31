/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"
#include "h3mux.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* Multiplexed HTTP/2 transport for REALITY stream-one.
 *
 * Concurrent streams share a single persistent TCP + REALITY TLS 1.3 + HTTP/2
 * connection (Xray xmux style). Lock hierarchy is strictly:
 *   mux->lock -> conn->write_lock -> conn->state_lock
 * Neither write_lock nor state_lock is ever held across a socket read, and
 * state_lock is never held across a socket write. */

#define H2_FRAME_DATA 0x0
#define H2_FRAME_HEADERS 0x1
#define H2_FRAME_RST 0x3
#define H2_FRAME_SETTINGS 0x4
#define H2_FRAME_PING 0x6
#define H2_FRAME_GOAWAY 0x7
#define H2_FRAME_WINDOW 0x8
#define H2_FRAME_CONT 0x9

#define H2_FLAG_END_STREAM 0x1
#define H2_FLAG_ACK 0x1
#define H2_FLAG_END_HEADERS 0x4
#define H2_FLAG_PADDED 0x8
#define H2_FLAG_PRIORITY 0x20

#define H2_ERR_REFUSED_STREAM 0x7
#define H2_ERR_CANCEL 0x8

#define H2MUX_BUCKETS 64
#define H2MUX_MAX_POOL 8
#define H2MUX_IDLE_MS 45000u
#define H2MUX_POLL_MS 5000
#define H2MUX_DEFAULT_KEEPALIVE_MS 25000u
#define H2MUX_PING_TIMEOUT_MS 10000u
#define H2MUX_TX_TIMEOUT_SEC 15
#define H2MUX_STACK_SIZE (96 * 1024)
#define H2MUX_MAX_RX_FRAME 16384u
#define H2MUX_INTERACTIVE_MAX 1024u

enum {
    H2_TX_PRIO_CTRL = 0,
    H2_TX_PRIO_INTERACTIVE = 1,
    H2_TX_PRIO_BULK = 2
};

typedef struct h2_tx_waiter {
    int prio;
    uint32_t sid;
    uint64_t seq;
    int granted;
    struct h2_tx_waiter *next;
} h2_tx_waiter;

typedef struct h2mux_conn h2mux_conn;

struct nk_h2mux_stream {
#ifdef NK_HY2
    nk_h3mux_stream *h3s;
#endif
    h2mux_conn *conn;
    uint32_t sid;
    struct nk_h2mux_stream *next; /* bucket chain */
    pthread_cond_t rx_cond;

    uint8_t *rx_buf;
    size_t rx_cap;
    size_t rx_head;
    size_t rx_len;

    int32_t peer_stream_window;
    uint32_t recv_stream_unacked;
    int headers_started, headers_done, pending_end;
    unsigned interim;
    int status;
    int local_eof;
    int remote_eof;
    int discard_body;
    int from_reused;
    enum { RESET_NONE, RESET_PEER, RESET_GOAWAY, RESET_RX } reset;
    uint32_t reset_code;
    int aborted;
    int unlinked;

    /* Only the optional socket pump touches these after publication. */
    struct nk_h2mux_stream *pump_next;
    int local;
    unsigned reply_seen, reply_size;
    uint8_t *pending;
    size_t off, left;
    uint64_t blocked_at;
};

struct h2mux_conn {
    nk_h2mux *mux;
    h2mux_conn *next; /* mux->conns list */
    int fd;
    nk_tls *tls;

    pthread_mutex_t write_lock;
    pthread_cond_t tx_arb_cond;
    int tx_busy;
    uint64_t tx_seq;
    uint32_t tx_last_bulk_sid;
    h2_tx_waiter *tx_waiters;
    unsigned char *wbuf;
    size_t wbuf_cap;
    uint32_t next_stream_id;

    /* A header block cannot interleave with other frames. Only the reader
     * touches this prefix, shared by every stream on the connection. */
    uint32_t continuation_sid;
    uint8_t status_prefix[24];
    size_t status_len;

    pthread_mutex_t state_lock;
    pthread_cond_t tx_cond;
    nk_h2mux_stream *buckets[H2MUX_BUCKETS];
    size_t rx_total_bytes;
    size_t rx_max_total;
    int refcnt;
    uint32_t active_streams;
    uint32_t streams_opened;
    uint32_t max_requests;
    uint64_t created_ms;
    uint64_t last_active_ms;
    uint64_t last_rx_ms;
    uint64_t last_ping_ms;
    uint64_t ping_sent_ms;
    uint64_t max_reusable_ms;

    int32_t peer_conn_window;
    int32_t peer_init_window;
    uint32_t peer_max_frame;
    uint32_t peer_max_streams;
    uint32_t recv_conn_unacked;
    int goaway_recv;
    int dead;
};

struct nk_h2mux {
#ifdef NK_HY2
    nk_h3mux *h3;
#endif
    const nk_outbound *ob;
    nk_xhttp_opts o;
    char host[256];
    nk_tls_cfg tls;
    uint8_t pub[32];
    uint8_t sid[8];
    char sni_buf[256];
    char alpn_buf[64];
    char ca_buf[256];
    nk_h2mux_dial_fn dial_fn;
    void *dial_ctx;

    uint32_t local_stream_win;
    uint32_t local_conn_win;
    size_t rx_init_cap;
    uint32_t stream_wu_thresh;
    uint32_t conn_wu_thresh;
    int post_size;

    pthread_mutex_t lock;
    pthread_cond_t dial_cond;
    pthread_cond_t done_cond;
    h2mux_conn *pool[H2MUX_MAX_POOL];
    int pool_size;
    unsigned pool_rr;
    h2mux_conn *conns;
    int dialing;
    int dial_fd;
    int stopped;
    int live_conns;
    int live_readers;
    int have_last_reader;
    pthread_t last_reader;
    int notify[2], notified;
    pthread_t pump;
    struct pollfd *pollset;
    unsigned pump_cap, pump_count;
    nk_h2mux_stream *incoming;
};

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint32_t be32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void put_be32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)v;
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

static int raw_write(h2mux_conn *c, const void *buf, size_t len)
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

static int raw_read(h2mux_conn *c, void *buf, size_t len)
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

/* Priority + fair-queue TX gate (smux shaper-style).
 * Control frames (SETTINGS/PING/WINDOW_UPDATE/RST/HEADERS) jump ahead of
 * interactive small DATA, which jumps ahead of bulk DATA. Bulk writers from
 * different streams alternate round-robin to prevent single-stream starvation. */
static void tx_acquire(h2mux_conn *c, int prio, uint32_t sid)
{
    pthread_mutex_lock(&c->write_lock);
    if (!c->tx_busy) {
        c->tx_busy = 1;
        if (prio == H2_TX_PRIO_BULK && sid)
            c->tx_last_bulk_sid = sid;
        pthread_mutex_unlock(&c->write_lock);
        return;
    }
    h2_tx_waiter w;
    w.prio = prio;
    w.sid = sid;
    w.seq = ++c->tx_seq;
    w.granted = 0;
    w.next = c->tx_waiters;
    c->tx_waiters = &w;
    while (!w.granted)
        pthread_cond_wait(&c->tx_arb_cond, &c->write_lock);
    pthread_mutex_unlock(&c->write_lock);
}

static void tx_release(h2mux_conn *c)
{
    pthread_mutex_lock(&c->write_lock);
    h2_tx_waiter **best_slot = NULL;
    h2_tx_waiter *best = NULL;
    for (h2_tx_waiter **slot = &c->tx_waiters; *slot; slot = &(*slot)->next) {
        h2_tx_waiter *w = *slot;
        if (!best) {
            best = w;
            best_slot = slot;
            continue;
        }
        int better = 0;
        if (w->prio != best->prio) {
            better = w->prio < best->prio;
        } else if (w->prio == H2_TX_PRIO_BULK) {
            int w_same = (w->sid != 0 && w->sid == c->tx_last_bulk_sid);
            int b_same = (best->sid != 0 && best->sid == c->tx_last_bulk_sid);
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
        if (best->prio == H2_TX_PRIO_BULK && best->sid)
            c->tx_last_bulk_sid = best->sid;
        pthread_cond_broadcast(&c->tx_arb_cond);
    } else {
        c->tx_busy = 0;
    }
    pthread_mutex_unlock(&c->write_lock);
}

/* Caller must hold TX ownership via tx_acquire(). */
static int send_frame_locked(h2mux_conn *c, uint8_t type, uint8_t flags, uint32_t sid,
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
    if (need > c->wbuf_cap) {
        unsigned char *nb = (unsigned char *)realloc(c->wbuf, need);
        if (!nb)
            return -1;
        c->wbuf = nb;
        c->wbuf_cap = need;
    }
    put_frame_hdr(c->wbuf, type, flags, sid, len);
    memcpy(c->wbuf + 9, payload, len);
    return raw_write(c, c->wbuf, need);
}

static int send_window_updates(h2mux_conn *c, uint32_t conn_inc, uint32_t sid, uint32_t stream_inc)
{
    if (!conn_inc && !stream_inc)
        return 0;
    unsigned char buf[26];
    size_t n = 0;
    if (conn_inc) {
        put_frame_hdr(buf + n, H2_FRAME_WINDOW, 0, 0, 4);
        n += 9;
        put_be32(buf + n, conn_inc);
        n += 4;
    }
    if (stream_inc) {
        put_frame_hdr(buf + n, H2_FRAME_WINDOW, 0, sid, 4);
        n += 9;
        put_be32(buf + n, stream_inc);
        n += 4;
    }
    tx_acquire(c, H2_TX_PRIO_CTRL, 0);
    int rc = raw_write(c, buf, n);
    tx_release(c);
    return rc;
}

static size_t bucket_for(uint32_t sid)
{
    return (sid >> 1) & (H2MUX_BUCKETS - 1);
}

/* Caller must hold c->state_lock. */
static nk_h2mux_stream *find_stream_locked(h2mux_conn *c, uint32_t sid)
{
    for (nk_h2mux_stream *s = c->buckets[bucket_for(sid)]; s; s = s->next)
        if (s->sid == sid)
            return s;
    return NULL;
}

/* Caller must hold c->state_lock. Returns 1 when a GOAWAY connection has drained. */
static int unlink_stream_locked(h2mux_conn *c, nk_h2mux_stream *s)
{
    if (s->unlinked)
        return 0;
    size_t b = bucket_for(s->sid);
    nk_h2mux_stream **slot = &c->buckets[b];
    while (*slot && *slot != s)
        slot = &(*slot)->next;
    if (*slot == s)
        *slot = s->next;
    s->unlinked = 1;
    if (c->active_streams > 0)
        c->active_streams--;
    if (c->active_streams == 0) {
        c->last_active_ms = monotonic_ms();
        if (c->goaway_recv)
            return 1;
    }
    return 0;
}

static void conn_destroy(h2mux_conn *c)
{
    nk_h2mux *m = c->mux;
    if (c->tls)
        nk_tls_close(c->tls);
    if (c->fd >= 0)
        close(c->fd);
    free(c->wbuf);
    pthread_cond_destroy(&c->tx_cond);
    pthread_cond_destroy(&c->tx_arb_cond);
    pthread_mutex_destroy(&c->state_lock);
    pthread_mutex_destroy(&c->write_lock);
    free(c);

    pthread_mutex_lock(&m->lock);
    m->live_conns--;
    if (!m->live_conns && !m->live_readers)
        pthread_cond_broadcast(&m->done_cond);
    pthread_mutex_unlock(&m->lock);
}

static void conn_unref(h2mux_conn *c)
{
    if (!c)
        return;
    pthread_mutex_lock(&c->state_lock);
    int left = --c->refcnt;
    pthread_mutex_unlock(&c->state_lock);
    if (left == 0)
        conn_destroy(c);
}

static void signal_pump(nk_h2mux *m)
{
    if (m->pollset && !__atomic_exchange_n(&m->notified, 1, __ATOMIC_ACQ_REL)) {
        ssize_t rc;
        do {
            rc = write(m->notify[1], "x", 1);
        } while (rc < 0 && errno == EINTR);
    }
}

static void conn_fail(h2mux_conn *c)
{
    pthread_mutex_lock(&c->state_lock);
    int was_dead = c->dead;
    c->dead = 1;
    for (size_t i = 0; i < H2MUX_BUCKETS; i++) {
        for (nk_h2mux_stream *s = c->buckets[i]; s; s = s->next)
            pthread_cond_signal(&s->rx_cond);
    }
    pthread_cond_broadcast(&c->tx_cond);
    int fd = c->fd;
    pthread_mutex_unlock(&c->state_lock);
    signal_pump(c->mux);
    if (!was_dead && fd >= 0)
        shutdown(fd, SHUT_RDWR);
}

static void detach_current(nk_h2mux *m, h2mux_conn *c)
{
    h2mux_conn *drop = NULL;
    pthread_mutex_lock(&m->lock);
    for (int i = 0; i < m->pool_size; i++) {
        if (m->pool[i] == c) {
            drop = m->pool[i];
            m->pool[i] = NULL;
            break;
        }
    }
    pthread_mutex_unlock(&m->lock);
    conn_unref(drop);
}

/* Append data into stream RX ring buffer. Caller holds c->state_lock.
 * Returns 0 on success, -1 if peer violated flow control or OOM. */
static int stream_rx_append_locked(h2mux_conn *c, nk_h2mux_stream *s, const uint8_t *data,
                                   size_t len)
{
    if (!len)
        return 0;
    size_t need = s->rx_len + len;
    size_t max_cap = (size_t)c->mux->local_stream_win + 65536u;
    if (need > max_cap)
        return -1;
    if (c->rx_total_bytes > c->rx_max_total || len > c->rx_max_total - c->rx_total_bytes)
        return -1;
    if (need > s->rx_cap) {
        size_t ncap = s->rx_cap ? s->rx_cap : c->mux->rx_init_cap;
        while (ncap < need) {
            if (ncap >= max_cap / 2) {
                ncap = max_cap;
                break;
            }
            ncap *= 2;
        }
        if (ncap > max_cap)
            ncap = max_cap;
        uint8_t *nb = (uint8_t *)malloc(ncap);
        if (!nb)
            return -1;
        if (s->rx_len) {
            size_t first = s->rx_cap - s->rx_head;
            if (first > s->rx_len)
                first = s->rx_len;
            memcpy(nb, s->rx_buf + s->rx_head, first);
            if (s->rx_len > first)
                memcpy(nb + first, s->rx_buf, s->rx_len - first);
        }
        free(s->rx_buf);
        s->rx_buf = nb;
        s->rx_cap = ncap;
        s->rx_head = 0;
    }
    size_t tail = (s->rx_head + s->rx_len) % s->rx_cap;
    size_t first = s->rx_cap - tail;
    if (first > len)
        first = len;
    memcpy(s->rx_buf + tail, data, first);
    if (len > first)
        memcpy(s->rx_buf, data + first, len - first);
    s->rx_len += len;
    c->rx_total_bytes += len;
    return 0;
}

/* Return the leading HPACK :status, 0 if unknown or pending, -1 for
 * malformed framing. Only keep a short prefix across CONTINUATION frames. */
static int response_status(h2mux_conn *c, uint8_t type, uint8_t flags, uint32_t sid,
                           const unsigned char *frame, uint32_t len)
{
    if (!sid || (type == H2_FRAME_CONT && !c->continuation_sid))
        return -1;
    if (type == H2_FRAME_HEADERS) {
        if (flags & H2_FLAG_END_HEADERS)
            return nk_h2_indexed_status(frame, len, flags);
        if (flags & H2_FLAG_PADDED) {
            if (!len || frame[0] >= len)
                return -1;
            len -= 1u + frame[0];
            frame++;
        }
        if (flags & H2_FLAG_PRIORITY) {
            if (len < 5)
                return -1;
            frame += 5;
            len -= 5;
        }
        c->continuation_sid = sid;
        c->status_len = 0;
    }
    size_t room = sizeof(c->status_prefix) - c->status_len;
    size_t take = len < room ? len : room;
    memcpy(c->status_prefix + c->status_len, frame, take);
    c->status_len += take;
    if (!(flags & H2_FLAG_END_HEADERS))
        return 0;
    c->continuation_sid = 0;
    return nk_h2_indexed_status(c->status_prefix, c->status_len, 0);
}

static int process_frame(h2mux_conn *c, uint8_t type, uint8_t flags, uint32_t sid,
                         const unsigned char *frame, uint32_t len)
{
    nk_h2mux *m = c->mux;
    if (c->continuation_sid && (type != H2_FRAME_CONT || sid != c->continuation_sid))
        return -1;
    switch (type) {
    case H2_FRAME_SETTINGS:
        if (!(flags & H2_FLAG_ACK)) {
            int err = 0;
            int wake_tx = 0;
            pthread_mutex_lock(&c->state_lock);
            for (uint32_t i = 0; i + 6 <= len; i += 6) {
                uint16_t id = (uint16_t)((frame[i] << 8) | frame[i + 1]);
                uint32_t val = be32(frame + i + 2);
                if (id == 3) { /* MAX_CONCURRENT_STREAMS */
                    c->peer_max_streams = val;
                } else if (id == 4) { /* INITIAL_WINDOW_SIZE */
                    if (val > INT32_MAX) {
                        err = 1;
                        break;
                    }
                    int32_t delta = (int32_t)val - c->peer_init_window;
                    for (size_t b = 0; b < H2MUX_BUCKETS && !err; b++) {
                        for (nk_h2mux_stream *s = c->buckets[b]; s; s = s->next) {
                            if (delta > 0 && s->peer_stream_window > INT32_MAX - delta) {
                                err = 1;
                                break;
                            }
                            s->peer_stream_window += delta;
                        }
                    }
                    if (!err) {
                        c->peer_init_window = (int32_t)val;
                        if (delta > 0)
                            wake_tx = 1;
                    }
                } else if (id == 5) { /* MAX_FRAME_SIZE */
                    if (val < 16384 || val > 16777215) {
                        err = 1;
                        break;
                    }
                    c->peer_max_frame = val;
                }
            }
            if (wake_tx)
                pthread_cond_broadcast(&c->tx_cond);
            pthread_mutex_unlock(&c->state_lock);
            if (err)
                return -1;
            tx_acquire(c, H2_TX_PRIO_CTRL, 0);
            int rc = send_frame_locked(c, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, NULL, 0);
            tx_release(c);
            if (rc < 0)
                return -1;
        }
        break;

    case H2_FRAME_PING:
        if (!(flags & H2_FLAG_ACK) && len >= 8) {
            tx_acquire(c, H2_TX_PRIO_CTRL, 0);
            int rc = send_frame_locked(c, H2_FRAME_PING, H2_FLAG_ACK, 0, frame, 8);
            tx_release(c);
            if (rc < 0)
                return -1;
        }
        break;

    case H2_FRAME_WINDOW: {
        if (len < 4)
            break;
        int32_t inc = (int32_t)(be32(frame) & 0x7FFFFFFF);
        if (!inc)
            return -1;
        int err = 0;
        pthread_mutex_lock(&c->state_lock);
        if (sid == 0) {
            if (c->peer_conn_window > INT32_MAX - inc)
                err = 1;
            else {
                c->peer_conn_window += inc;
                pthread_cond_broadcast(&c->tx_cond);
            }
        } else {
            nk_h2mux_stream *s = find_stream_locked(c, sid);
            if (s) {
                if (s->peer_stream_window > INT32_MAX - inc)
                    err = 1;
                else {
                    s->peer_stream_window += inc;
                    pthread_cond_broadcast(&c->tx_cond);
                }
            }
        }
        pthread_mutex_unlock(&c->state_lock);
        if (err)
            return -1;
        break;
    }

    case H2_FRAME_GOAWAY: {
        if (sid || len < 8)
            return -1;
        uint32_t last_sid = be32(frame) & 0x7FFFFFFF;
        uint32_t errcode = be32(frame + 4);
        NK_LOGD("h2mux: GOAWAY last_stream=%u error=0x%x (%.*s)", last_sid, errcode,
                len > 8 ? (int)(len - 8 > 120 ? 120 : len - 8) : 0,
                len > 8 ? (const char *)(frame + 8) : "");
        int empty = 0;
        pthread_mutex_lock(&c->state_lock);
        c->goaway_recv = 1;
        for (size_t b = 0; b < H2MUX_BUCKETS; b++) {
            for (nk_h2mux_stream *s = c->buckets[b]; s; s = s->next) {
                if (s->sid > last_sid && !s->reset) {
                    s->reset = RESET_GOAWAY;
                    s->reset_code = errcode;
                    pthread_cond_signal(&s->rx_cond);
                }
            }
        }
        pthread_cond_broadcast(&c->tx_cond);
        empty = (c->active_streams == 0);
        pthread_mutex_unlock(&c->state_lock);
        detach_current(m, c);
        if (empty)
            return -1;
        break;
    }

    case H2_FRAME_RST:
        if (!sid || len != 4)
            return -1;
        pthread_mutex_lock(&c->state_lock);
        {
            nk_h2mux_stream *s = find_stream_locked(c, sid);
            if (s && !s->reset) {
                s->reset = RESET_PEER;
                s->reset_code = be32(frame);
                pthread_cond_signal(&s->rx_cond);
                pthread_cond_broadcast(&c->tx_cond);
            }
        }
        pthread_mutex_unlock(&c->state_lock);
        break;

    case H2_FRAME_HEADERS:
    case H2_FRAME_CONT: {
        int status = response_status(c, type, flags, sid, frame, len);
        if (status < 0)
            return -1;
        int drained = 0;
        pthread_mutex_lock(&c->state_lock);
        {
            nk_h2mux_stream *s = find_stream_locked(c, sid);
            if (s) {
                if (type == H2_FRAME_HEADERS) {
                    s->headers_started = 1;
                    s->pending_end = !!(flags & H2_FLAG_END_STREAM);
                }
                if ((flags & H2_FLAG_END_HEADERS) && !s->headers_done) {
                    s->status = status;
                    if (s->status >= 300 || s->status == 101 ||
                        (s->status && s->status < 200 &&
                         (s->pending_end || ++s->interim > 8))) {
                        s->aborted = 1;
                        pthread_cond_broadcast(&c->tx_cond);
                    }
                }
                /* END_STREAM belongs to HEADERS, even when the response
                 * finishes in a later CONTINUATION. Publish both together. */
                if (flags & H2_FLAG_END_HEADERS) {
                    if (!s->status || s->status >= 200)
                        s->headers_done = 1;
                    if (s->pending_end)
                        s->remote_eof = 1;
                    s->pending_end = 0;
                }
                if (s->discard_body && s->local_eof && s->remote_eof && s->headers_done)
                    drained = unlink_stream_locked(c, s);
                if (s->headers_done || s->remote_eof || s->aborted)
                    pthread_cond_signal(&s->rx_cond);
            }
        }
        pthread_mutex_unlock(&c->state_lock);
        if (drained)
            return -1;
        break;
    }

    case H2_FRAME_DATA: {
        uint32_t off = 0;
        uint32_t dlen = len;
        if (flags & H2_FLAG_PADDED) {
            if (len < 1)
                return -1;
            uint32_t pad = frame[0];
            if (pad + 1 > len)
                return -1;
            off = 1;
            dlen = len - 1 - pad;
        }
        uint32_t pad_flow = len - dlen;
        uint32_t conn_inc = 0;
        uint32_t stream_inc = 0;
        int reset_stream = 0;
        int drained = 0;

        pthread_mutex_lock(&c->state_lock);
        nk_h2mux_stream *s = find_stream_locked(c, sid);
        if (!s || s->aborted || s->reset) {
            /* Stream already closed/aborted: immediately credit stream-0 window. */
            c->recv_conn_unacked += len;
        } else if (s->discard_body) {
            if (flags & H2_FLAG_END_STREAM)
                s->remote_eof = 1;
            c->recv_conn_unacked += len;
            s->recv_stream_unacked += len;
            if (!s->remote_eof && s->recv_stream_unacked >= m->stream_wu_thresh) {
                stream_inc = s->recv_stream_unacked;
                s->recv_stream_unacked = 0;
            }
            if (s->local_eof && s->remote_eof) {
                drained = unlink_stream_locked(c, s);
                pthread_cond_signal(&s->rx_cond);
            }
        } else {
            if (flags & H2_FLAG_END_STREAM)
                s->remote_eof = 1;
            if (dlen) {
                if (stream_rx_append_locked(c, s, frame + off, dlen) != 0) {
                    s->reset = RESET_RX;
                    reset_stream = 1;
                    c->recv_conn_unacked += len;
                } else {
                    c->recv_conn_unacked += pad_flow;
                    s->recv_stream_unacked += pad_flow;
                }
            } else {
                c->recv_conn_unacked += len;
                s->recv_stream_unacked += len;
            }
            if (!s->remote_eof && !s->reset && s->recv_stream_unacked >= m->stream_wu_thresh) {
                stream_inc = s->recv_stream_unacked;
                s->recv_stream_unacked = 0;
            }
            pthread_cond_signal(&s->rx_cond);
        }
        if (c->recv_conn_unacked >= m->conn_wu_thresh) {
            conn_inc = c->recv_conn_unacked;
            c->recv_conn_unacked = 0;
        }
        pthread_mutex_unlock(&c->state_lock);

        if (reset_stream) {
            unsigned char rst[4];
            put_be32(rst, H2_ERR_CANCEL);
            tx_acquire(c, H2_TX_PRIO_CTRL, 0);
            int rc = send_frame_locked(c, H2_FRAME_RST, 0, sid, rst, sizeof(rst));
            tx_release(c);
            if (rc < 0)
                return -1;
        }
        if ((conn_inc || stream_inc) && send_window_updates(c, conn_inc, sid, stream_inc) < 0)
            return -1;
        if (drained)
            return -1;
        break;
    }

    default:
        break;
    }
    return 0;
}

static void *reader_main(void *arg)
{
    h2mux_conn *c = (h2mux_conn *)arg;
    nk_h2mux *m = c->mux;
    unsigned char *frame = (unsigned char *)malloc(H2MUX_MAX_RX_FRAME);
    if (!frame)
        goto out;

    uint64_t keepalive_ms = 0u;
    if (m->ob && m->ob->xmux_keepalive_sec > 0)
        keepalive_ms = (uint64_t)m->ob->xmux_keepalive_sec * 1000u;
    else if (!m->dial_fn && (!m->ob || m->ob->xmux_keepalive_sec >= 0))
        keepalive_ms = H2MUX_DEFAULT_KEEPALIVE_MS;
    for (;;) {
        if (!(c->tls && nk_tls_pending(c->tls))) {
            int poll_ms = H2MUX_POLL_MS;
            if (c->ping_sent_ms)
                poll_ms = 2000;
            else if (keepalive_ms && keepalive_ms < (uint64_t)poll_ms)
                poll_ms = keepalive_ms >= 1000u ? (int)keepalive_ms : 1000;
            struct pollfd pf;
            pf.fd = c->fd;
            pf.events = POLLIN;
            pf.revents = 0;
            int r = poll(&pf, 1, poll_ms);
            if (r < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            if (r == 0) {
                /* Check idle reap, PING timeout, completed GOAWAY drain, or keepalive PING. */
                h2mux_conn *drop_cur = NULL;
                int should_exit = 0;
                int send_ping = 0;
                uint64_t now = monotonic_ms();
                pthread_mutex_lock(&m->lock);
                pthread_mutex_lock(&c->state_lock);
                if (m->stopped || c->dead) {
                    should_exit = 1;
                } else if (c->ping_sent_ms && now - c->ping_sent_ms >= H2MUX_PING_TIMEOUT_MS) {
                    NK_LOGD("h2mux: keepalive PING timed out");
                    c->dead = 1;
                    should_exit = 1;
                } else if (c->active_streams == 0 &&
                           (c->goaway_recv || now - c->last_active_ms >= H2MUX_IDLE_MS)) {
                    c->dead = 1;
                    should_exit = 1;
                } else if (keepalive_ms && !c->goaway_recv && !c->ping_sent_ms &&
                           now - c->last_rx_ms >= keepalive_ms &&
                           now - c->last_ping_ms >= keepalive_ms) {
                    c->last_ping_ms = now;
                    c->ping_sent_ms = now;
                    send_ping = 1;
                }
                if (should_exit) {
                    for (int pi = 0; pi < m->pool_size; pi++) {
                        if (m->pool[pi] == c) {
                            drop_cur = m->pool[pi];
                            m->pool[pi] = NULL;
                            break;
                        }
                    }
                }
                pthread_mutex_unlock(&c->state_lock);
                pthread_mutex_unlock(&m->lock);
                conn_unref(drop_cur);
                if (should_exit)
                    break;
                if (send_ping) {
                    unsigned char opaque[8];
                    nk_rand_bytes(opaque, sizeof(opaque));
                    tx_acquire(c, H2_TX_PRIO_CTRL, 0);
                    int prc = send_frame_locked(c, H2_FRAME_PING, 0, 0, opaque, sizeof(opaque));
                    tx_release(c);
                    if (prc < 0)
                        break;
                }
                continue;
            }
        }

        unsigned char hdr[9];
        if (raw_read(c, hdr, sizeof(hdr)) < 0)
            break;
        uint32_t len = ((uint32_t)hdr[0] << 16) | ((uint32_t)hdr[1] << 8) | hdr[2];
        uint8_t type = hdr[3];
        uint8_t flags = hdr[4];
        uint32_t sid = (((uint32_t)hdr[5] & 0x7F) << 24) | ((uint32_t)hdr[6] << 16) |
                       ((uint32_t)hdr[7] << 8) | hdr[8];
        if (len > H2MUX_MAX_RX_FRAME)
            break;
        if (len && raw_read(c, frame, len) < 0)
            break;
        {
            uint64_t now = monotonic_ms();
            pthread_mutex_lock(&c->state_lock);
            c->last_rx_ms = now;
            if (c->ping_sent_ms) {
                c->ping_sent_ms = 0;
                c->last_ping_ms = now;
            }
            pthread_mutex_unlock(&c->state_lock);
        }
        if (process_frame(c, type, flags, sid, frame, len) < 0)
            break;
        signal_pump(m);
    }

out:
    free(frame);
    conn_fail(c);

    h2mux_conn *drop_cur = NULL;
    pthread_mutex_lock(&m->lock);
    for (int pi = 0; pi < m->pool_size; pi++) {
        if (m->pool[pi] == c) {
            drop_cur = m->pool[pi];
            m->pool[pi] = NULL;
            break;
        }
    }
    h2mux_conn **slot = &m->conns;
    while (*slot && *slot != c)
        slot = &(*slot)->next;
    if (*slot == c)
        *slot = c->next;
    pthread_mutex_unlock(&m->lock);

    conn_unref(drop_cur);
    conn_unref(c);

    /* Retire normally without keeping idle stacks. During shutdown each
     * reader joins its predecessor, so free() only needs one handle even
     * when draining connections outnumber the pool slots. */
    pthread_mutex_lock(&m->lock);
    int join_previous = m->have_last_reader;
    pthread_t previous = m->last_reader;
    if (m->stopped) {
        m->last_reader = pthread_self();
        m->have_last_reader = 1;
    } else {
        pthread_detach(pthread_self());
    }
    m->live_readers--;
    if (!m->live_conns && !m->live_readers)
        pthread_cond_broadcast(&m->done_cond);
    pthread_mutex_unlock(&m->lock);
    if (join_previous)
        pthread_join(previous, NULL);
    return NULL;
}

static int send_h2_preface(h2mux_conn *c, char *err, size_t errlen)
{
    static const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    nk_h2mux *m = c->mux;
    unsigned char init[24 + 9 + 6 + 9 + 4];
    size_t o = 0;
    memcpy(init + o, preface, 24);
    o += 24;
    put_frame_hdr(init + o, H2_FRAME_SETTINGS, 0, 0, 6);
    o += 9;
    init[o++] = 0;
    init[o++] = 4; /* SETTINGS_INITIAL_WINDOW_SIZE */
    put_be32(init + o, m->local_stream_win);
    o += 4;
    uint32_t conn_inc = m->local_conn_win > 65535 ? m->local_conn_win - 65535 : 0;
    if (conn_inc) {
        put_frame_hdr(init + o, H2_FRAME_WINDOW, 0, 0, 4);
        o += 9;
        put_be32(init + o, conn_inc);
        o += 4;
    }
    if (raw_write(c, init, o) < 0) {
        snprintf(err, errlen, "h2mux: cannot send preface");
        return -1;
    }
    return 0;
}

/* Dials a fresh h2mux_conn and starts its reader thread.
 * Returns a conn with 1 ref owned by the caller (plus 1 ref owned by reader). */
static h2mux_conn *dial_conn(nk_h2mux *m, char *err, size_t errlen)
{
    int fd = -1;
    nk_tls *tls = NULL;
    if (m->dial_fn) {
        if (m->dial_fn(m->dial_ctx, &fd, &tls, err, errlen) != 0)
            return NULL;
    } else {
        for (int attempt = 0; attempt < 2; attempt++) {
            fd = nk_tcp_connect_http(m->ob->addr, m->ob->port, 10000, err, errlen);
            if (fd < 0)
                return NULL;
            nk_set_tcp_notsent_lowat(fd, 65536);
            if (m->tls.tcp_window_clamp > 0)
                nk_set_tcp_window_clamp(fd, m->tls.tcp_window_clamp);
            struct timeval hs_tv = { 10, 0 };
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &hs_tv, sizeof(hs_tv));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &hs_tv, sizeof(hs_tv));
            pthread_mutex_lock(&m->lock);
            if (m->stopped) {
                pthread_mutex_unlock(&m->lock);
                close(fd);
                snprintf(err, errlen, "h2mux: stopped");
                return NULL;
            }
            m->dial_fd = fd;
            pthread_mutex_unlock(&m->lock);
            int ech_retry = 0;
            tls = nk_tls_connect_ex(fd, &m->tls, &ech_retry, err, errlen);
            if (!tls) {
                pthread_mutex_lock(&m->lock);
                m->dial_fd = -1;
                pthread_mutex_unlock(&m->lock);
                close(fd);
                if (ech_retry && attempt == 0)
                    continue;
                return NULL;
            }
            break;
        }
    }

    h2mux_conn *c = (h2mux_conn *)calloc(1, sizeof(*c));
    if (!c) {
        snprintf(err, errlen, "out of memory");
        if (tls)
            nk_tls_close(tls);
        close(fd);
        return NULL;
    }
    c->mux = m;
    c->fd = fd;
    c->tls = tls;
    c->next_stream_id = 1;
    c->peer_conn_window = 65535;
    c->peer_init_window = 65535;
    c->peer_max_frame = 16384;
    c->peer_max_streams = 100;
    c->created_ms = monotonic_ms();
    c->last_active_ms = c->created_ms;
    c->last_rx_ms = c->created_ms;
    c->last_ping_ms = c->created_ms;
    if (m->ob && m->ob->xmux_max_req_to > 0) {
        int lim = nk_range_rand(m->ob->xmux_max_req_from, m->ob->xmux_max_req_to);
        if (lim > 0)
            c->max_requests = (uint32_t)lim;
    }
    if (m->ob && m->ob->xmux_max_sec_to > 0) {
        int secs = nk_range_rand(m->ob->xmux_max_sec_from, m->ob->xmux_max_sec_to);
        if (secs > 0)
            c->max_reusable_ms = (uint64_t)secs * 1000u;
    }
    c->refcnt = 2; /* 1 for caller, 1 for reader_main */
    c->rx_max_total = (size_t)m->local_conn_win + 128u * 1024u;
    pthread_mutex_init(&c->write_lock, NULL);
    pthread_cond_init(&c->tx_arb_cond, NULL);
    pthread_mutex_init(&c->state_lock, NULL);
    {
        pthread_condattr_t ca;
        pthread_condattr_init(&ca);
#if defined(_POSIX_CLOCK_SELECTION) && !defined(__APPLE__) && (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
        pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
#endif
        pthread_cond_init(&c->tx_cond, &ca);
        pthread_condattr_destroy(&ca);
    }

    int pref_rc = send_h2_preface(c, err, errlen);
    if (!m->dial_fn) {
        struct timeval no_tv = { 0, 0 };
        setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &no_tv, sizeof(no_tv));
        setsockopt(c->fd, SOL_SOCKET, SO_SNDTIMEO, &no_tv, sizeof(no_tv));
    }
    pthread_mutex_lock(&m->lock);
    m->dial_fd = -1;
    if (pref_rc < 0 || m->stopped) {
        int was_stopped = m->stopped;
        pthread_mutex_unlock(&m->lock);
        if (c->tls)
            nk_tls_close(c->tls);
        close(c->fd);
        pthread_cond_destroy(&c->tx_cond);
        pthread_cond_destroy(&c->tx_arb_cond);
        pthread_mutex_destroy(&c->state_lock);
        pthread_mutex_destroy(&c->write_lock);
        free(c);
        if (pref_rc >= 0 && was_stopped)
            snprintf(err, errlen, "h2mux: stopped");
        return NULL;
    }
    c->next = m->conns;
    m->conns = c;
    m->live_conns++;
    m->live_readers++;
    pthread_mutex_unlock(&m->lock);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, H2MUX_STACK_SIZE);
    pthread_t th;
    int rc = pthread_create(&th, &attr, reader_main, c);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        snprintf(err, errlen, "h2mux: cannot start reader");
        pthread_mutex_lock(&m->lock);
        h2mux_conn **slot = &m->conns;
        while (*slot && *slot != c)
            slot = &(*slot)->next;
        if (*slot == c)
            *slot = c->next;
        m->live_readers--;
        pthread_mutex_unlock(&m->lock);
        c->refcnt = 1;
        conn_unref(c);
        return NULL;
    }
    return c;
}

/* Obtains a usable connection from the pool, coalescing concurrent dials.
 * Returns a conn with +1 ref owned by caller. */
static h2mux_conn *acquire_conn(nk_h2mux *m, int *reused, char *err, size_t errlen)
{
    for (;;) {
        pthread_mutex_lock(&m->lock);
        if (m->stopped) {
            pthread_mutex_unlock(&m->lock);
            snprintf(err, errlen, "h2mux: stopped");
            return NULL;
        }
        int slot_idx = (int)(m->pool_rr++ % (unsigned)m->pool_size);
        h2mux_conn *c = m->pool[slot_idx];
        if (c) {
            uint64_t now = monotonic_ms();
            pthread_mutex_lock(&c->state_lock);
            int rotated = (c->max_requests && c->streams_opened >= c->max_requests) ||
                          (c->max_reusable_ms && now - c->created_ms >= c->max_reusable_ms);
            int usable = !c->dead && !c->goaway_recv && !rotated &&
                         c->active_streams < c->peer_max_streams &&
                         c->next_stream_id < 0x7FFFFFF0u;
#ifdef POLLRDHUP
            if (usable && c->fd >= 0) {
                struct pollfd pfd = { c->fd, POLLRDHUP, 0 };
                int pr;
                do {
                    pr = poll(&pfd, 1, 0);
                } while (pr < 0 && errno == EINTR);
                if (pr != 0)
                    usable = 0;
            }
#endif
            if (usable)
                c->refcnt++;
            pthread_mutex_unlock(&c->state_lock);
            if (usable) {
                pthread_mutex_unlock(&m->lock);
                *reused = 1;
                return c;
            }
            /* Detach unusable pooled conn and fall through to dial. */
            m->pool[slot_idx] = NULL;
            pthread_mutex_unlock(&m->lock);
            conn_unref(c);
            continue;
        }
        if (m->dialing) {
            for (int i = 0; i < m->pool_size; i++) {
                h2mux_conn *alt = m->pool[i];
                if (!alt)
                    continue;
                pthread_mutex_lock(&alt->state_lock);
                int ok = !alt->dead && !alt->goaway_recv &&
                         alt->active_streams < alt->peer_max_streams &&
                         alt->next_stream_id < 0x7FFFFFF0u;
                if (ok)
                    alt->refcnt++;
                pthread_mutex_unlock(&alt->state_lock);
                if (ok) {
                    pthread_mutex_unlock(&m->lock);
                    *reused = 1;
                    return alt;
                }
            }
            pthread_cond_wait(&m->dial_cond, &m->lock);
            pthread_mutex_unlock(&m->lock);
            continue;
        }
        m->dialing = 1;
        pthread_mutex_unlock(&m->lock);

        h2mux_conn *fresh = dial_conn(m, err, errlen);
        pthread_mutex_lock(&m->lock);
        m->dialing = 0;
        m->dial_fd = -1;
        h2mux_conn *evict = NULL;
        if (fresh && !m->stopped) {
            int put = slot_idx;
            if (m->pool[put]) {
                for (int i = 0; i < m->pool_size; i++) {
                    if (!m->pool[i]) {
                        put = i;
                        break;
                    }
                }
            }
            evict = m->pool[put];
            pthread_mutex_lock(&fresh->state_lock);
            fresh->refcnt++;
            pthread_mutex_unlock(&fresh->state_lock);
            m->pool[put] = fresh;
        }
        pthread_cond_broadcast(&m->dial_cond);
        if (m->live_conns == 0 && m->live_readers == 0)
            pthread_cond_broadcast(&m->done_cond);
        int stopped = m->stopped;
        pthread_mutex_unlock(&m->lock);
        conn_unref(evict);

        if (!fresh)
            return NULL;
        if (stopped) {
            conn_unref(fresh);
            snprintf(err, errlen, "h2mux: stopped");
            return NULL;
        }
        *reused = 0;
        return fresh;
    }
}

/* Return values: 0 = ok, 1 = conn unusable (retry with fresh conn), -1 = fatal */
static int open_stream_on_conn(h2mux_conn *c, const unsigned char *hpack, size_t hlen,
                               int has_body, int discard_body, nk_h2mux_stream **out, char *err,
                               size_t errlen)
{
    nk_h2mux_stream *s = (nk_h2mux_stream *)calloc(1, sizeof(*s));
    if (!s) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    if (pthread_cond_init(&s->rx_cond, NULL) != 0) {
        free(s);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    s->conn = c;
    s->local_eof = !has_body;
    s->discard_body = discard_body;

    tx_acquire(c, H2_TX_PRIO_CTRL, 0);
    pthread_mutex_lock(&c->state_lock);
    if (c->dead || c->goaway_recv || c->active_streams >= c->peer_max_streams ||
        c->next_stream_id >= 0x7FFFFFF0u) {
        pthread_mutex_unlock(&c->state_lock);
        tx_release(c);
        pthread_cond_destroy(&s->rx_cond);
        free(s);
        return 1;
    }
    uint32_t sid = c->next_stream_id;
    c->next_stream_id += 2;
    c->streams_opened++;
    s->sid = sid;
    s->peer_stream_window = c->peer_init_window;
    size_t b = bucket_for(sid);
    s->next = c->buckets[b];
    c->buckets[b] = s;
    c->active_streams++;
    c->refcnt++; /* stream owns a ref on c */
    uint32_t max_frame = c->peer_max_frame;
    pthread_mutex_unlock(&c->state_lock);

    int send_ok = 1;
    size_t off = 0;
    int first = 1;
    while (off < hlen || first) {
        size_t n = hlen - off;
        if (n > max_frame)
            n = max_frame;
        int last = off + n >= hlen;
        uint8_t flags = last ? H2_FLAG_END_HEADERS : 0;
        if (first && !has_body)
            flags |= H2_FLAG_END_STREAM;
        if (send_frame_locked(c, first ? H2_FRAME_HEADERS : H2_FRAME_CONT, flags, sid, hpack + off,
                              (uint32_t)n) < 0) {
            send_ok = 0;
            break;
        }
        off += n;
        first = 0;
    }
    tx_release(c);

    if (!send_ok) {
        pthread_mutex_lock(&c->state_lock);
        nk_h2mux_stream **slot = &c->buckets[b];
        while (*slot && *slot != s)
            slot = &(*slot)->next;
        if (*slot == s)
            *slot = s->next;
        c->active_streams--;
        if (c->active_streams == 0)
            c->last_active_ms = monotonic_ms();
        pthread_mutex_unlock(&c->state_lock);
        conn_fail(c);
        pthread_cond_destroy(&s->rx_cond);
        free(s->rx_buf);
        free(s);
        conn_unref(c);
        snprintf(err, errlen, "h2mux: send headers failed");
        return 1;
    }
    *out = s;
    return 0;
}

/* ------------------------------------------------------------------ */
/* public API                                                          */
/* ------------------------------------------------------------------ */

static void *pump_main(void *arg);

nk_h2mux *nk_h2mux_new_custom(const nk_outbound *ob, const nk_tls_cfg *tls, int max_conns,
                              nk_h2mux_dial_fn dial, void *dial_ctx)
{
    nk_h2mux *m = (nk_h2mux *)calloc(1, sizeof(*m));
    if (!m)
        return NULL;
    m->ob = ob;
    m->dial_fn = dial;
    m->dial_ctx = dial_ctx;
    nk_xhttp_resolve(ob, &m->o);

    struct in6_addr literal;
    const char *host = m->o.host ? m->o.host : "";
    if (inet_pton(AF_INET6, host, &literal) == 1)
        snprintf(m->host, sizeof(m->host), "[%s]", host);
    else
        snprintf(m->host, sizeof(m->host), "%s", host);

    if (tls) {
        m->tls = *tls;
        m->tls.hy2 = NULL;
        m->tls.h2mux = NULL;
        if (tls->sni) {
            snprintf(m->sni_buf, sizeof(m->sni_buf), "%s", tls->sni);
            m->tls.sni = m->sni_buf;
        }
        if (tls->alpn) {
            snprintf(m->alpn_buf, sizeof(m->alpn_buf), "%s", tls->alpn);
            m->tls.alpn = m->alpn_buf;
        }
        if (tls->ca_file) {
            snprintf(m->ca_buf, sizeof(m->ca_buf), "%s", tls->ca_file);
            m->tls.ca_file = m->ca_buf;
        }
        if (tls->reality_pubkey) {
            memcpy(m->pub, tls->reality_pubkey, 32);
            m->tls.reality_pubkey = m->pub;
        }
        if (tls->reality_shortid && tls->reality_shortid_len) {
            size_t n = tls->reality_shortid_len > sizeof(m->sid) ? sizeof(m->sid)
                                                                 : tls->reality_shortid_len;
            memcpy(m->sid, tls->reality_shortid, n);
            m->tls.reality_shortid = m->sid;
            m->tls.reality_shortid_len = n;
        }
    }

    if (max_conns > 0 && max_conns <= 16) {
        m->local_stream_win = 64u * 1024u;
        m->local_conn_win = 512u * 1024u;
        m->rx_init_cap = 16u * 1024u;
        m->stream_wu_thresh = 32u * 1024u;
        m->conn_wu_thresh = 128u * 1024u;
    } else {
        m->local_stream_win = 1024u * 1024u;
        m->local_conn_win = 8u * 1024u * 1024u;
        m->rx_init_cap = 32u * 1024u;
        m->stream_wu_thresh = 256u * 1024u;
        m->conn_wu_thresh = 1024u * 1024u;
    }
    /* Fit 9-byte H2 frame header + DATA payload inside a single 16 KiB TLS record. */
    m->post_size = m->o.post_size < (16384 - 9) ? m->o.post_size : (16384 - 9);
    if (m->post_size < 512)
        m->post_size = 512;

    m->pool_size = (ob && ob->xmux_max_conns > 1) ? ob->xmux_max_conns : 1;
    if (m->pool_size > H2MUX_MAX_POOL)
        m->pool_size = H2MUX_MAX_POOL;
    m->dial_fd = -1;
    pthread_mutex_init(&m->lock, NULL);
    pthread_cond_init(&m->dial_cond, NULL);
    pthread_cond_init(&m->done_cond, NULL);
    if (!dial && tls && nk_alpn_is_h3(tls->alpn)) {
#ifdef NK_HY2
        m->h3 = nk_h3mux_new(ob, &m->tls, max_conns);
        if (!m->h3) {
            pthread_cond_destroy(&m->done_cond);
            pthread_cond_destroy(&m->dial_cond);
            pthread_mutex_destroy(&m->lock);
            free(m);
            return NULL;
        }
        return m;
#else
        pthread_cond_destroy(&m->done_cond);
        pthread_cond_destroy(&m->dial_cond);
        pthread_mutex_destroy(&m->lock);
        free(m);
        return NULL;
#endif
    }
    const char *opt = getenv("NEKOCORE_H2_LOOP");
    /* The socket pump handles raw VLESS frames. Encrypted streams must use nk_link
     * for both listener and TUN connections. */
    if (!dial && !m->tls.venc && m->o.mode == NK_MODE_STREAM_ONE && opt && !strcmp(opt, "1") &&
        max_conns > 0 && max_conns <= 65536 && pipe(m->notify) == 0) {
        m->pump_cap = (unsigned)max_conns + 64; /* listener and TUN streams */
        m->pollset = calloc(m->pump_cap + 1, sizeof(*m->pollset));
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, H2MUX_STACK_SIZE);
        if (!m->pollset || nk_set_nonblock(m->notify[0], 1) || nk_set_nonblock(m->notify[1], 1) ||
            pthread_create(&m->pump, &attr, pump_main, m)) {
            close(m->notify[0]);
            close(m->notify[1]);
            free(m->pollset);
            m->pollset = NULL;
        }
        pthread_attr_destroy(&attr);
    }
    return m;
}

nk_h2mux *nk_h2mux_new(const nk_outbound *ob, const nk_tls_cfg *tls, int max_conns)
{
    return nk_h2mux_new_custom(ob, tls, max_conns, NULL, NULL);
}

int nk_h2mux_is_stream_one(const nk_h2mux *m)
{
    return m && m->o.mode == NK_MODE_STREAM_ONE;
}

int nk_h2mux_packet_size(const nk_h2mux *m)
{
    return m ? m->post_size : 16375;
}

void nk_h2mux_stop(nk_h2mux *m)
{
    if (!m)
        return;
#ifdef NK_HY2
    if (m->h3) {
        nk_h3mux_stop(m->h3);
        return;
    }
#endif
    h2mux_conn *drops[H2MUX_MAX_POOL] = { 0 };
    pthread_mutex_lock(&m->lock);
    m->stopped = 1;
    for (int i = 0; i < m->pool_size; i++) {
        drops[i] = m->pool[i];
        m->pool[i] = NULL;
    }
    if (m->dial_fd >= 0)
        shutdown(m->dial_fd, SHUT_RDWR);
    pthread_cond_broadcast(&m->dial_cond);
    for (h2mux_conn *c = m->conns; c; c = c->next)
        conn_fail(c);
    pthread_mutex_unlock(&m->lock);
    signal_pump(m);
    for (int i = 0; i < H2MUX_MAX_POOL; i++)
        conn_unref(drops[i]);
}

void nk_h2mux_free(nk_h2mux *m)
{
    if (!m)
        return;
#ifdef NK_HY2
    if (m->h3) {
        nk_h3mux_free(m->h3);
        m->h3 = NULL;
        pthread_cond_destroy(&m->done_cond);
        pthread_cond_destroy(&m->dial_cond);
        pthread_mutex_destroy(&m->lock);
        free(m);
        return;
    }
#endif
    nk_h2mux_stop(m);
    if (m->pollset)
        pthread_join(m->pump, NULL);
    pthread_mutex_lock(&m->lock);
    while (m->live_conns > 0 || m->live_readers > 0 || m->dialing)
        pthread_cond_wait(&m->done_cond, &m->lock);
    pthread_mutex_unlock(&m->lock);
    if (m->have_last_reader)
        pthread_join(m->last_reader, NULL);
    if (m->pollset) {
        close(m->notify[0]);
        close(m->notify[1]);
        free(m->pollset);
    }
    pthread_cond_destroy(&m->done_cond);
    pthread_cond_destroy(&m->dial_cond);
    pthread_mutex_destroy(&m->lock);
    free(m);
}

nk_h2mux_stream *nk_h2mux_open_head(nk_h2mux *m, const char *head, size_t head_len, int has_body,
                                    int discard_body, char *err, size_t errlen)
{
    if (!m) {
        snprintf(err, errlen, "h2mux: not initialized");
        return NULL;
    }
#ifdef NK_HY2
    if (m->h3) {
        nk_h3mux_stream *hs = nk_h3mux_open_head(m->h3, head, head_len, has_body, discard_body,
                                                 err, errlen);
        if (!hs)
            return NULL;
        nk_h2mux_stream *wrap = (nk_h2mux_stream *)calloc(1, sizeof(*wrap));
        if (!wrap) {
            nk_h3mux_close(hs);
            snprintf(err, errlen, "out of memory");
            return NULL;
        }
        wrap->h3s = hs;
        return wrap;
    }
#endif
    unsigned char *hpack = NULL;
    size_t hpack_cap = 0;
    int is_tls = m->dial_fn ? 0 : 1;
    int blen = nk_h2_encode_head(head, head_len, is_tls, &hpack, &hpack_cap, err, errlen);
    if (blen < 0) {
        free(hpack);
        return NULL;
    }

    nk_h2mux_stream *stream = NULL;
    for (int attempt = 0; attempt < 2; attempt++) {
        int reused = 0;
        h2mux_conn *c = acquire_conn(m, &reused, err, errlen);
        if (!c)
            break;
        int rc = open_stream_on_conn(c, hpack, (size_t)blen, has_body, discard_body, &stream, err,
                                     errlen);
        if (rc == 0) {
            stream->from_reused = reused;
            conn_unref(c);
            break;
        }
        detach_current(m, c);
        conn_unref(c);
        if (rc < 0 || !reused)
            break;
    }
    free(hpack);
    return stream;
}

nk_h2mux_stream *nk_h2mux_open(nk_h2mux *m, char *err, size_t errlen)
{
    if (!m) {
        snprintf(err, errlen, "h2mux: not initialized");
        return NULL;
    }
    char *head = (char *)malloc(8192);
    if (!head) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    size_t head_len = 0;
    if (nk_xhttp_build_stream_one_head(m->ob, &m->o, m->host, head, 8192, &head_len, err,
                                       errlen) != 0) {
        free(head);
        return NULL;
    }
    nk_h2mux_stream *stream = nk_h2mux_open_head(m, head, head_len, 1, 0, err, errlen);
    free(head);
    return stream;
}

/* The same read failure can mean a clean, empty response, a reset of just
 * this stream, or the loss of the whole connection. Caller holds state_lock. */
static void stream_error_locked(const nk_h2mux_stream *s, const char *phase, char *err, size_t errlen)
{
    if (s->reset == RESET_PEER || s->reset == RESET_GOAWAY) {
        snprintf(err, errlen, "%s: h2mux %s code=%u", phase,
                 s->reset == RESET_PEER ? "RST_STREAM" : "GOAWAY", s->reset_code);
        return;
    }
    const char *reason = s->reset == RESET_RX ? "receive buffer exhausted" :
                         s->aborted ? "locally cancelled" :
                         s->pending_end ? "incomplete header block" :
                         s->remote_eof ? "END_STREAM" : "connection lost";
    snprintf(err, errlen, "%s: h2mux %s", phase, reason);
}

int nk_h2mux_poll_done(nk_h2mux_stream *s, int wait, char *err, size_t errlen)
{
    if (!s)
        return -1;
#ifdef NK_HY2
    if (s->h3s)
        return nk_h3mux_poll_done(s->h3s, wait, err, errlen);
#endif
    h2mux_conn *c = s->conn;
    pthread_mutex_lock(&c->state_lock);
    if (wait) {
        while (!s->remote_eof && !s->reset && !s->aborted && !c->dead &&
               !(s->headers_done && s->status >= 300))
            pthread_cond_wait(&s->rx_cond, &c->state_lock);
    }
    int result = 0;
    if (s->status >= 300 || (s->status && s->status < 200 && s->aborted)) {
        snprintf(err, errlen, "upload request: HTTP %d", s->status);
        result = -1;
    } else if (s->reset || s->aborted || (s->remote_eof && !s->headers_done) ||
               (c->dead && !s->remote_eof)) {
        stream_error_locked(s, "upload request", err, errlen);
        result = -1;
    } else if (s->remote_eof) {
        result = 1;
    }
    pthread_mutex_unlock(&c->state_lock);
    return result;
}

/* Only packet-up's separate download uses this retry. A peer can refuse a
 * request even on a fresh connection. Do not retry cancellation, local
 * resource limits, or a request that already saw response headers. */
int nk_h2mux_stream_retryable(const nk_h2mux_stream *s)
{
    if (!s)
        return 0;
#ifdef NK_HY2
    if (s->h3s)
        return nk_h3mux_stream_retryable(s->h3s);
#endif
    h2mux_conn *c = s->conn;
    pthread_mutex_lock(&c->state_lock);
    int retry = !s->headers_started && !s->aborted &&
                (s->reset == RESET_GOAWAY ||
                 (s->reset == RESET_PEER && s->reset_code == H2_ERR_REFUSED_STREAM) ||
                 (!s->reset && s->from_reused && c->dead));
    pthread_mutex_unlock(&c->state_lock);
    return retry;
}

int nk_h2mux_wait_headers(nk_h2mux_stream *s, char *err, size_t errlen)
{
    if (!s)
        return -1;
#ifdef NK_HY2
    if (s->h3s)
        return nk_h3mux_wait_headers(s->h3s, err, errlen);
#endif
    h2mux_conn *c = s->conn;
    pthread_mutex_lock(&c->state_lock);
    while (!s->headers_done && !s->remote_eof && !s->reset && !s->aborted && !c->dead)
        pthread_cond_wait(&s->rx_cond, &c->state_lock);
    int ok = s->headers_done && !s->aborted;
    if (s->status >= 300)
        snprintf(err, errlen, "h2mux: HTTP %d", s->status);
    else if (!ok)
        stream_error_locked(s, "response headers", err, errlen);
    pthread_mutex_unlock(&c->state_lock);
    return ok ? 0 : -1;
}

int nk_h2mux_begin_down(nk_h2mux_stream *s, char *err, size_t errlen)
{
#ifdef NK_HY2
    if (s && s->h3s)
        return nk_h3mux_begin_down(s->h3s, err, errlen);
#endif
    if (nk_h2mux_wait_headers(s, err, errlen) < 0)
        return -1;
    unsigned char head[2];
    size_t got = 0;
    while (got < 2) {
        ssize_t n = nk_h2mux_read(s, head + got, 2 - got);
        if (n <= 0) {
            pthread_mutex_lock(&s->conn->state_lock);
            stream_error_locked(s, got ? "VLESS response header (1/2)" : "VLESS response header (0/2)",
                                err, errlen);
            pthread_mutex_unlock(&s->conn->state_lock);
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
        ssize_t n = nk_h2mux_read(s, tmp, want);
        if (n <= 0) {
            snprintf(err, errlen, "VLESS response addons truncated");
            return -1;
        }
        addon -= (size_t)n;
    }
    return 0;
}

ssize_t nk_h2mux_read(nk_h2mux_stream *s, void *buf, size_t len)
{
    if (!s || !len)
        return -1;
#ifdef NK_HY2
    if (s->h3s)
        return nk_h3mux_read(s->h3s, buf, len);
#endif
    h2mux_conn *c = s->conn;
    nk_h2mux *m = c->mux;
    uint32_t conn_inc = 0, stream_inc = 0;
    ssize_t ret = 0;

    pthread_mutex_lock(&c->state_lock);
    for (;;) {
        if (s->aborted) {
            ret = -1;
            break;
        }
        if (s->rx_len > 0) {
            size_t take = s->rx_len < len ? s->rx_len : len;
            size_t first = s->rx_cap - s->rx_head;
            if (first > take)
                first = take;
            memcpy(buf, s->rx_buf + s->rx_head, first);
            if (take > first)
                memcpy((uint8_t *)buf + first, s->rx_buf, take - first);
            s->rx_head = (s->rx_head + take) % s->rx_cap;
            s->rx_len -= take;
            c->rx_total_bytes = c->rx_total_bytes >= take ? c->rx_total_bytes - take : 0;
            if (s->rx_len == 0 && s->rx_cap > 4u * m->rx_init_cap) {
                free(s->rx_buf);
                s->rx_buf = NULL;
                s->rx_cap = 0;
                s->rx_head = 0;
            }
            c->recv_conn_unacked += (uint32_t)take;
            s->recv_stream_unacked += (uint32_t)take;
            if (c->recv_conn_unacked >= m->conn_wu_thresh) {
                conn_inc = c->recv_conn_unacked;
                c->recv_conn_unacked = 0;
            }
            if (!s->remote_eof && !s->reset && s->recv_stream_unacked >= m->stream_wu_thresh) {
                stream_inc = s->recv_stream_unacked;
                s->recv_stream_unacked = 0;
            }
            ret = (ssize_t)take;
            break;
        }
        if (s->remote_eof) {
            ret = 0;
            break;
        }
        if (s->reset || c->dead) {
            ret = -1;
            break;
        }
        pthread_cond_wait(&s->rx_cond, &c->state_lock);
    }
    pthread_mutex_unlock(&c->state_lock);

    if ((conn_inc || stream_inc) && send_window_updates(c, conn_inc, s->sid, stream_inc) < 0)
        conn_fail(c);
    return ret;
}

static ssize_t write_data(nk_h2mux_stream *s, const void *data, size_t len, int single,
                          int end_stream, char *err, size_t errlen)
{
    if (!s)
        return -1;
    h2mux_conn *c = s->conn;
    const unsigned char *p = (const unsigned char *)data;
    if (!len && end_stream) {
        tx_acquire(c, H2_TX_PRIO_CTRL, s->sid);
        pthread_mutex_lock(&c->state_lock);
        if (s->aborted || s->reset || c->dead) {
            pthread_mutex_unlock(&c->state_lock);
            tx_release(c);
            snprintf(err, errlen, "h2mux: stream closed");
            return -1;
        }
        s->local_eof = 1;
        pthread_mutex_unlock(&c->state_lock);
        int rc = send_frame_locked(c, H2_FRAME_DATA, H2_FLAG_END_STREAM, s->sid, NULL, 0);
        tx_release(c);
        if (rc < 0) {
            conn_fail(c);
            snprintf(err, errlen, "h2mux: send end failed");
            return -1;
        }
        return 0;
    }
    while (len) {
        pthread_mutex_lock(&c->state_lock);
        struct timespec deadline;
        int have_deadline = 0;
        while (!s->aborted && !s->reset && !c->dead &&
               (c->peer_conn_window <= 0 || s->peer_stream_window <= 0)) {
            if (single) {
                pthread_mutex_unlock(&c->state_lock);
                return 0;
            }
            if (!have_deadline) {
#if defined(_POSIX_CLOCK_SELECTION) && !defined(__APPLE__) && (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
                clock_gettime(CLOCK_MONOTONIC, &deadline);
#else
                clock_gettime(CLOCK_REALTIME, &deadline);
#endif
                deadline.tv_sec += H2MUX_TX_TIMEOUT_SEC;
                have_deadline = 1;
            }
            if (pthread_cond_timedwait(&c->tx_cond, &c->state_lock, &deadline) == ETIMEDOUT) {
                pthread_mutex_unlock(&c->state_lock);
                snprintf(err, errlen, "h2mux: flow control timeout");
                return -1;
            }
        }
        if (s->aborted || s->reset || c->dead) {
            pthread_mutex_unlock(&c->state_lock);
            snprintf(err, errlen, "h2mux: stream closed");
            return -1;
        }
        pthread_mutex_unlock(&c->state_lock);

        /* Reserve window & verify stream state under TX token -> state_lock
         * so reader_main cannot emit RST_STREAM before our DATA hits the wire. */
        int prio = len <= H2MUX_INTERACTIVE_MAX ? H2_TX_PRIO_INTERACTIVE : H2_TX_PRIO_BULK;
        tx_acquire(c, prio, s->sid);
        pthread_mutex_lock(&c->state_lock);
        if (s->aborted || s->reset || c->dead) {
            pthread_mutex_unlock(&c->state_lock);
            tx_release(c);
            snprintf(err, errlen, "h2mux: stream closed");
            return -1;
        }
        if (c->peer_conn_window <= 0 || s->peer_stream_window <= 0) {
            pthread_mutex_unlock(&c->state_lock);
            tx_release(c);
            continue;
        }
        uint32_t max_data = c->peer_max_frame;
        if (c->tls && max_data == 16384u)
            max_data = 16384u - 9u;
        size_t n = len;
        if (n > max_data)
            n = max_data;
        if (n > (size_t)c->peer_conn_window)
            n = (size_t)c->peer_conn_window;
        if (n > (size_t)s->peer_stream_window)
            n = (size_t)s->peer_stream_window;
        c->peer_conn_window -= (int32_t)n;
        s->peer_stream_window -= (int32_t)n;
        uint8_t flags = (end_stream && n == len) ? H2_FLAG_END_STREAM : 0;
        if (flags & H2_FLAG_END_STREAM)
            s->local_eof = 1;
        pthread_mutex_unlock(&c->state_lock);

        int rc = send_frame_locked(c, H2_FRAME_DATA, flags, s->sid, p, (uint32_t)n);
        tx_release(c);
        if (rc < 0) {
            conn_fail(c);
            snprintf(err, errlen, "h2mux: send data failed");
            return -1;
        }
        if (single)
            return (ssize_t)n;
        p += n;
        len -= n;
    }
    return 0;
}

int nk_h2mux_write(nk_h2mux_stream *s, const void *data, size_t len, char *err, size_t errlen)
{
#ifdef NK_HY2
    if (s && s->h3s)
        return nk_h3mux_write_end(s->h3s, data, len, 0, err, errlen);
#endif
    return (int)write_data(s, data, len, 0, 0, err, errlen);
}

int nk_h2mux_write_end(nk_h2mux_stream *s, const void *data, size_t len, int end_stream,
                       char *err, size_t errlen)
{
#ifdef NK_HY2
    if (s && s->h3s)
        return nk_h3mux_write_end(s->h3s, data, len, end_stream, err, errlen);
#endif
    return (int)write_data(s, data, len, 0, end_stream, err, errlen);
}

/* Non-blocking stream cancellation safe to call from the TUN event loop. */
void nk_h2mux_abort(nk_h2mux_stream *s)
{
    if (!s)
        return;
#ifdef NK_HY2
    if (s->h3s) {
        nk_h3mux_abort(s->h3s);
        return;
    }
#endif
    h2mux_conn *c = s->conn;
    pthread_mutex_lock(&c->state_lock);
    s->aborted = 1;
    pthread_cond_signal(&s->rx_cond);
    pthread_cond_broadcast(&c->tx_cond);
    pthread_mutex_unlock(&c->state_lock);
}

void nk_h2mux_close(nk_h2mux_stream *s)
{
    if (!s)
        return;
#ifdef NK_HY2
    if (s->h3s) {
        nk_h3mux_close(s->h3s);
        free(s);
        return;
    }
#endif
    h2mux_conn *c = s->conn;
    nk_h2mux *m = c->mux;
    uint32_t sid = s->sid;
    uint32_t conn_inc = 0;
    int send_rst = 0;
    int send_end = 0;
    int kick_drain = 0;

    pthread_mutex_lock(&c->state_lock);
    s->aborted = 1;
    kick_drain = unlink_stream_locked(c, s);
    if (s->rx_len) {
        c->recv_conn_unacked += (uint32_t)s->rx_len;
        c->rx_total_bytes = c->rx_total_bytes >= s->rx_len ? c->rx_total_bytes - s->rx_len : 0;
        s->rx_len = 0;
    }
    if (!c->dead) {
        if (c->recv_conn_unacked >= m->conn_wu_thresh) {
            conn_inc = c->recv_conn_unacked;
            c->recv_conn_unacked = 0;
        }
        if (!s->reset) {
            if (s->remote_eof) {
                if (!s->local_eof)
                    send_end = 1;
            } else {
                send_rst = 1;
            }
        }
    }
    int fd = c->fd;
    pthread_mutex_unlock(&c->state_lock);

    if (send_rst || send_end || conn_inc) {
        unsigned char buf[13 + 13];
        size_t n = 0;
        if (conn_inc) {
            put_frame_hdr(buf + n, H2_FRAME_WINDOW, 0, 0, 4);
            n += 9;
            put_be32(buf + n, conn_inc);
            n += 4;
        }
        if (send_rst) {
            put_frame_hdr(buf + n, H2_FRAME_RST, 0, sid, 4);
            n += 9;
            put_be32(buf + n, H2_ERR_CANCEL);
            n += 4;
        } else if (send_end) {
            put_frame_hdr(buf + n, H2_FRAME_DATA, H2_FLAG_END_STREAM, sid, 0);
            n += 9;
        }
        tx_acquire(c, H2_TX_PRIO_CTRL, 0);
        int rc = raw_write(c, buf, n);
        tx_release(c);
        if (rc < 0)
            conn_fail(c);
    }
    if (kick_drain && fd >= 0)
        shutdown(fd, SHUT_RDWR);

    pthread_cond_destroy(&s->rx_cond);
    free(s->rx_buf);
    free(s);
    conn_unref(c);
}

/* Bridge many local sockets to the mux with one writer. Never wait on an
 * individual stream's receive condition or its HTTP/2 flow-control window.
 * TLS writes retain the connection's existing serialized write path. */
static short pump_interest(nk_h2mux_stream *s)
{
    h2mux_conn *c = s->conn;
    pthread_mutex_lock(&c->state_lock);
    int end = c->dead || s->reset || s->remote_eof || s->aborted;
    int read_ready = (s->headers_done || s->remote_eof) && s->rx_len;
    int credit = c->peer_conn_window > 0 && s->peer_stream_window > 0;
    pthread_mutex_unlock(&c->state_lock);
    if (end && !read_ready && !s->left)
        return -1;
    short events = read_ready || s->left ? POLLOUT : 0;
    if (credit)
        s->blocked_at = 0;
    if (!end && !s->blocked_at)
        events |= POLLIN;
    if (s->blocked_at && monotonic_ms() - s->blocked_at >= H2MUX_TX_TIMEOUT_SEC * 1000u)
        return -1;
    return events;
}

static int pump_step(nk_h2mux_stream *s, short events)
{
    uint8_t buf[16384];
    if (events & (POLLERR | POLLHUP | POLLNVAL))
        return -1;
    if (events & POLLOUT) {
        const uint8_t *data;
        size_t len;
        if (s->left) {
            data = s->pending + s->off;
            len = s->left;
        } else {
            /* The pump is the only consumer. pollset includes POLLOUT
             * only when rx_len was positive under state_lock. */
            ssize_t n = nk_h2mux_read(s, buf, sizeof(buf));
            if (n <= 0)
                return -1;
            data = buf;
            len = (size_t)n;
            while (len && s->reply_seen < s->reply_size) {
                if (!s->reply_seen && *data)
                    return -1;
                if (s->reply_seen == 1)
                    s->reply_size += *data;
                ++s->reply_seen;
                ++data;
                --len;
            }
        }
        if (len) {
            ssize_t n = send(s->local, data, len, NK_MSG_NOSIGNAL);
            if (n < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                    return -1;
                n = 0;
            }
            if (s->left) {
                s->off += (size_t)n;
                s->left -= (size_t)n;
                if (!s->left) {
                    free(s->pending);
                    s->pending = NULL;
                }
            } else if ((size_t)n < len) {
                s->off = 0;
                s->left = len - (size_t)n;
                s->pending = malloc(s->left);
                if (!s->pending)
                    return -1;
                memcpy(s->pending, data + n, s->left);
            }
        }
    }
    if (events & POLLIN) {
        ssize_t n = recv(s->local, buf, sizeof(buf), MSG_PEEK);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            return 0;
        if (n <= 0)
            return -1;
        char err[96];
        ssize_t sent = write_data(s, buf, (size_t)n, 1, 0, err, sizeof(err));
        if (sent < 0)
            return -1;
        if (!sent)
            s->blocked_at = monotonic_ms();
        while (sent > 0) {
            n = recv(s->local, buf, (size_t)sent, 0);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                return -1;
            sent -= n;
        }
    }
    return 0;
}

static void pump_release(nk_h2mux *m, nk_h2mux_stream **slot)
{
    nk_h2mux_stream *s = *slot;
    *slot = s->pump_next;
    close(s->local);
    free(s->pending);
    nk_h2mux_close(s);
    pthread_mutex_lock(&m->lock);
    --m->pump_count;
    pthread_mutex_unlock(&m->lock);
}

static void *pump_main(void *arg)
{
    nk_h2mux *m = arg;
    struct pollfd *pf = m->pollset;
    nk_h2mux_stream *head = NULL;
    pf[0] = (struct pollfd){m->notify[0], POLLIN, 0};
    for (;;) {
        __atomic_store_n(&m->notified, 0, __ATOMIC_RELEASE);
        pthread_mutex_lock(&m->lock);
        while (m->incoming) {
            nk_h2mux_stream *s = m->incoming;
            m->incoming = s->pump_next;
            s->pump_next = head;
            head = s;
        }
        int stop = m->stopped;
        pthread_mutex_unlock(&m->lock);
        unsigned count = 1;
        nk_h2mux_stream **slot = &head;
        while (*slot) {
            nk_h2mux_stream *s = *slot;
            short events = pump_interest(s);
            if (stop || events < 0) {
                pump_release(m, slot);
                continue;
            }
            pf[count++] = (struct pollfd){s->local, events, 0};
            slot = &s->pump_next;
        }
        if (stop)
            return NULL;
        if (poll(pf, count, 1000) <= 0)
            continue;
        if (pf[0].revents) {
            char tmp[64];
            while (read(m->notify[0], tmp, sizeof(tmp)) > 0)
                ;
        }
        slot = &head;
        for (unsigned i = 1; i < count; ++i) {
            if (pf[i].revents && pump_step(*slot, pf[i].revents))
                pump_release(m, slot);
            else
                slot = &(*slot)->pump_next;
        }
    }
}

int nk_h2mux_has_pump(const nk_h2mux *m)
{
    return m && m->pollset;
}

int nk_h2mux_socket(nk_h2mux *m, const char *host, int port, char *err, size_t errlen)
{
    uint8_t uuid[16], hdr[320];
    if (!nk_h2mux_has_pump(m) || !m->ob->uuid || nk_uuid_parse(m->ob->uuid, uuid))
        return -1;
    size_t len = nk_vless_build_request(hdr, sizeof(hdr), uuid, 1, host, port);
    int pair[2];
    if (!len || socketpair(AF_UNIX, SOCK_STREAM, 0, pair))
        return -1;
    struct timeval limit = {5, 0};
    setsockopt(pair[0], SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
    if (nk_set_nonblock(pair[1], 1) || nk_write_all(pair[0], hdr, len))
        goto fail;
    nk_h2mux_stream *s = nk_h2mux_open(m, err, errlen);
    if (!s)
        goto fail;
    pthread_mutex_lock(&m->lock);
    if (m->stopped || m->pump_count == m->pump_cap) {
        pthread_mutex_unlock(&m->lock);
        nk_h2mux_close(s);
        goto fail;
    }
    ++m->pump_count;
    s->reply_size = 2;
    s->local = pair[1];
    s->pump_next = m->incoming;
    m->incoming = s;
    pthread_mutex_unlock(&m->lock);
    signal_pump(m);
    return pair[0];
fail:
    close(pair[0]);
    close(pair[1]);
    return -1;
}
