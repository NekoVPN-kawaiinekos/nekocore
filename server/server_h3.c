/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"

#ifndef NK_HY2

void nk_srv_h3_serve(nk_srv_cfg *cfg, nk_srv_inbound *inb, int *active_conns, volatile int *stop)
{
    (void)cfg;
    (void)inb;
    (void)active_conns;
    (void)stop;
}

#else /* NK_HY2 */

#include "hy2_brutal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>

#define H3S_SCID_LEN       16
#define H3S_MAX_SCIDS      16
#define H3S_QUIC_MAX_PKT   1500
#define H3S_QUIC_TX_MTU    1350
#define H3S_WIRE_MAX       2048
#define H3S_BATCH_MAX      32
#define H3S_STREAM_RX_WIN  (2u * 1024u * 1024u)
#define H3S_STREAM_TX_CAP  (256u * 1024u)
#define H3S_CONN_RX_WIN    (8u * 1024u * 1024u)
#define H3S_IDLE_TIMEOUT   (45ULL * NGTCP2_SECONDS)
#define H3S_MAX_HDRS       128
#define H3S_STACK_SIZE     (256 * 1024)

#if defined(__linux__) && (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
#define H3S_HAS_MMSG       1
#define H3S_UDP_SEGMENT    103
#define H3S_UDP_GRO        104
#define H3S_GRO_BUF_SZ     (64 * 1024)
#endif

typedef struct h3_srv h3_srv;
typedef struct h3_srv_conn h3_srv_conn;
typedef struct h3_srv_stream h3_srv_stream;

struct h3_srv_stream {
    h3_srv *srv;
    h3_srv_conn *conn;
    h3_srv_stream *next;
    int64_t sid;
    char client_ip[48];

    nk_srv_http_req req;
    int req_dispatched;

    pthread_mutex_t mu;
    pthread_cond_t cv;
    int refs; /* owner + worker */

    /* Request body RX ring (QUIC -> worker) */
    uint8_t *rx;
    size_t rx_cap;
    size_t rx_head;
    size_t rx_len;
    size_t rx_consumed_pending;
    int rx_eof;
    int rx_err;

    /* Response headers & body TX ring (worker -> QUIC) */
    int resp_pending;
    int resp_submitted;
    int resp_status;
    char resp_ct[64];
    int resp_end_stream;

    uint8_t *tx;
    size_t tx_cap;
    uint64_t tx_ack;
    uint64_t tx_sent;
    uint64_t tx_end;
    int tx_fin;
    int tx_resume;

    int worker_done;
    int h3_closed;
};

struct h3_srv_conn {
    h3_srv *srv;
    h3_srv_conn *next;
    ngtcp2_conn *qconn;
    nghttp3_conn *h3conn;
    void *tls_state;

    ngtcp2_cid scids[H3S_MAX_SCIDS];
    size_t nscids;
    ngtcp2_cid orig_dcid;

    struct sockaddr_storage remote;
    socklen_t remote_len;
    char client_ip[48];

    uint64_t max_bidi_streams;
    int brutal_active;
    int early_data_rx;
    int dead;

    h3_srv_stream *streams;
};

struct h3_srv {
    nk_srv_cfg *cfg;
    nk_srv_inbound *inb;
    nk_srv_hy2_ctx *ctx;
    int *active_conns;
    volatile int *stop;

    int udp_fd;
    struct sockaddr_storage local;
    socklen_t local_len;
    int wake_pipe[2];
    nk_udpmask *mask;
    int no_gso;
    int gro;

    int nworkers;
    h3_srv_conn *conns;
    size_t nconns;
};

static uint64_t h3s_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * NGTCP2_SECONDS + (uint64_t)ts.tv_nsec;
}

static void h3s_wake(h3_srv *srv)
{
    uint8_t b = 1;
    ssize_t r = write(srv->wake_pipe[1], &b, 1);
    (void)r;
}

static void h3s_sa_to_ip(const struct sockaddr_storage *ss, char out[48])
{
    out[0] = '\0';
    if (ss->ss_family == AF_INET) {
        inet_ntop(AF_INET, &((const struct sockaddr_in *)ss)->sin_addr, out, 48);
    } else if (ss->ss_family == AF_INET6) {
        const struct in6_addr *a6 = &((const struct sockaddr_in6 *)ss)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(a6)) {
            struct in_addr a4;
            memcpy(&a4, a6->s6_addr + 12, 4);
            inet_ntop(AF_INET, &a4, out, 48);
        } else {
            inet_ntop(AF_INET6, a6, out, 48);
        }
    }
}

static int cid_eq(const ngtcp2_cid *a, const uint8_t *b, size_t blen)
{
    return a->datalen == blen && memcmp(a->data, b, blen) == 0;
}

static void conn_add_scid(h3_srv_conn *c, const ngtcp2_cid *cid)
{
    for (size_t i = 0; i < c->nscids; i++) {
        if (cid_eq(&c->scids[i], cid->data, cid->datalen))
            return;
    }
    if (c->nscids < H3S_MAX_SCIDS)
        c->scids[c->nscids++] = *cid;
}

static void conn_remove_scid(h3_srv_conn *c, const ngtcp2_cid *cid)
{
    for (size_t i = 0; i < c->nscids; i++) {
        if (cid_eq(&c->scids[i], cid->data, cid->datalen)) {
            c->scids[i] = c->scids[c->nscids - 1];
            c->nscids--;
            return;
        }
    }
}

static h3_srv_conn *find_conn_by_dcid(h3_srv *srv, const uint8_t *dcid, size_t len)
{
    for (h3_srv_conn *c = srv->conns; c; c = c->next) {
        for (size_t i = 0; i < c->nscids; i++) {
            if (cid_eq(&c->scids[i], dcid, len))
                return c;
        }
        if (cid_eq(&c->orig_dcid, dcid, len))
            return c;
    }
    return NULL;
}

static void stream_unref(h3_srv_stream *st)
{
    if (!st)
        return;
    pthread_mutex_lock(&st->mu);
    int left = --st->refs;
    pthread_mutex_unlock(&st->mu);
    if (left == 0) {
        pthread_cond_destroy(&st->cv);
        pthread_mutex_destroy(&st->mu);
        free(st->req.headers);
        free(st->rx);
        free(st->tx);
        free(st);
    }
}

static int stream_rx_grow_locked(h3_srv_stream *st, size_t need)
{
    if (need <= st->rx_cap)
        return 0;
    if (need > H3S_STREAM_RX_WIN)
        return -1;
    size_t ncap = st->rx_cap ? st->rx_cap : 32768u;
    while (ncap < need && ncap < H3S_STREAM_RX_WIN)
        ncap <<= 1;
    if (ncap > H3S_STREAM_RX_WIN)
        ncap = H3S_STREAM_RX_WIN;
    if (ncap < need)
        return -1;
    uint8_t *nb = (uint8_t *)malloc(ncap);
    if (!nb)
        return -1;
    if (st->rx_len > 0) {
        size_t first = st->rx_cap - st->rx_head;
        if (first > st->rx_len)
            first = st->rx_len;
        memcpy(nb, st->rx + st->rx_head, first);
        if (st->rx_len > first)
            memcpy(nb + first, st->rx, st->rx_len - first);
    }
    free(st->rx);
    st->rx = nb;
    st->rx_cap = ncap;
    st->rx_head = 0;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Worker stream ops (called from detached request handler threads)    */
/* ------------------------------------------------------------------ */

static int h3s_ops_send_response(void *vst, int status, const char *ct, int end_stream)
{
    h3_srv_stream *st = (h3_srv_stream *)vst;
    pthread_mutex_lock(&st->mu);
    if (st->h3_closed || st->rx_err || st->resp_submitted || st->resp_pending) {
        pthread_mutex_unlock(&st->mu);
        return -1;
    }
    if (!end_stream && !st->tx) {
        st->tx = (uint8_t *)malloc(H3S_STREAM_TX_CAP);
        if (!st->tx) {
            pthread_mutex_unlock(&st->mu);
            return -1;
        }
        st->tx_cap = H3S_STREAM_TX_CAP;
    }
    st->resp_status = status;
    snprintf(st->resp_ct, sizeof(st->resp_ct), "%s", ct ? ct : "");
    st->resp_end_stream = end_stream ? 1 : 0;
    st->resp_pending = 1;
    h3_srv *srv = st->srv;
    pthread_mutex_unlock(&st->mu);
    h3s_wake(srv);
    return 0;
}

static ssize_t h3s_ops_read(void *vst, void *buf, size_t len)
{
    h3_srv_stream *st = (h3_srv_stream *)vst;
    if (!st || len == 0)
        return 0;
    pthread_mutex_lock(&st->mu);
    while (st->rx_len == 0 && !st->rx_eof && !st->rx_err && !st->h3_closed &&
           !nk_is_stopped((const int *)st->srv->stop))
        pthread_cond_wait(&st->cv, &st->mu);
    if (st->rx_len == 0) {
        int eof = st->rx_eof && !st->rx_err;
        pthread_mutex_unlock(&st->mu);
        return eof ? 0 : -1;
    }
    size_t take = st->rx_len < len ? st->rx_len : len;
    uint8_t *dst = (uint8_t *)buf;
    size_t first = st->rx_cap - st->rx_head;
    if (first > take)
        first = take;
    memcpy(dst, st->rx + st->rx_head, first);
    if (take > first)
        memcpy(dst + first, st->rx, take - first);
    st->rx_head = (st->rx_head + take) % st->rx_cap;
    st->rx_len -= take;
    st->rx_consumed_pending += take;
    h3_srv *srv = st->srv;
    pthread_mutex_unlock(&st->mu);
    h3s_wake(srv);
    return (ssize_t)take;
}

static int h3s_ops_write(void *vst, const void *buf, size_t len)
{
    h3_srv_stream *st = (h3_srv_stream *)vst;
    if (!st || len == 0)
        return 0;
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;

    pthread_mutex_lock(&st->mu);
    if (!st->tx) {
        pthread_mutex_unlock(&st->mu);
        return -1;
    }
    while (off < len) {
        while ((size_t)(st->tx_end - st->tx_ack) >= st->tx_cap &&
               !st->h3_closed && !st->rx_err && !nk_is_stopped((const int *)st->srv->stop))
            pthread_cond_wait(&st->cv, &st->mu);
        if (st->h3_closed || st->rx_err || nk_is_stopped((const int *)st->srv->stop)) {
            pthread_mutex_unlock(&st->mu);
            return -1;
        }
        size_t space = st->tx_cap - (size_t)(st->tx_end - st->tx_ack);
        size_t chunk = (len - off) < space ? (len - off) : space;
        size_t pos = (size_t)(st->tx_end % st->tx_cap);
        size_t first = st->tx_cap - pos;
        if (first > chunk)
            first = chunk;
        memcpy(st->tx + pos, p + off, first);
        if (chunk > first)
            memcpy(st->tx, p + off + first, chunk - first);
        st->tx_end += (uint64_t)chunk;
        st->tx_resume = 1;
        off += chunk;
        h3_srv *srv = st->srv;
        pthread_mutex_unlock(&st->mu);
        h3s_wake(srv);
        pthread_mutex_lock(&st->mu);
    }
    pthread_mutex_unlock(&st->mu);
    return 0;
}

static void h3s_ops_finish(void *vst, int send_grpc_trailers)
{
    (void)send_grpc_trailers;
    h3_srv_stream *st = (h3_srv_stream *)vst;
    if (!st)
        return;
    pthread_mutex_lock(&st->mu);
    st->tx_fin = 1;
    st->tx_resume = 1;
    h3_srv *srv = st->srv;
    pthread_mutex_unlock(&st->mu);
    h3s_wake(srv);
}

static const nk_srv_http_stream_ops g_h3s_ops = {
    h3s_ops_send_response,
    h3s_ops_read,
    h3s_ops_write,
    h3s_ops_finish
};

static void *h3s_req_worker(void *arg)
{
    h3_srv_stream *st = (h3_srv_stream *)arg;
    h3_srv *srv = st->srv;

    nk_srv_xhttp_handle_mux_req(srv->cfg, srv->inb, &st->req, st->client_ip, st, &g_h3s_ops,
                                srv->stop);

    pthread_mutex_lock(&st->mu);
    st->tx_fin = 1;
    st->tx_resume = 1;
    st->worker_done = 1;
    pthread_cond_broadcast(&st->cv);
    pthread_mutex_unlock(&st->mu);

    h3s_wake(srv);
    __atomic_sub_fetch(&srv->nworkers, 1, __ATOMIC_RELEASE);
    if (srv->active_conns)
        __atomic_sub_fetch(srv->active_conns, 1, __ATOMIC_RELEASE);
    stream_unref(st);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* nghttp3 server callbacks                                            */
/* ------------------------------------------------------------------ */

static nghttp3_ssize h3s_read_data(nghttp3_conn *conn, int64_t stream_id, nghttp3_vec *vec,
                                   size_t veccnt, uint32_t *pflags, void *conn_user_data,
                                   void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    (void)conn_user_data;
    h3_srv_stream *st = (h3_srv_stream *)stream_user_data;
    if (!st || veccnt == 0)
        return NGHTTP3_ERR_CALLBACK_FAILURE;

    pthread_mutex_lock(&st->mu);
    uint64_t avail = st->tx_end - st->tx_sent;
    if (avail == 0) {
        int fin = st->tx_fin;
        pthread_mutex_unlock(&st->mu);
        if (fin) {
            *pflags |= NGHTTP3_DATA_FLAG_EOF;
            return 0;
        }
        return NGHTTP3_ERR_WOULDBLOCK;
    }
    size_t want = avail > 65536u ? 65536u : (size_t)avail;
    size_t pos = (size_t)(st->tx_sent % st->tx_cap);
    size_t first = st->tx_cap - pos;
    if (first > want)
        first = want;
    vec[0].base = st->tx + pos;
    vec[0].len = first;
    nghttp3_ssize nvec = 1;
    size_t total = first;
    if (want > first && veccnt >= 2) {
        vec[1].base = st->tx;
        vec[1].len = want - first;
        nvec = 2;
        total = want;
    }
    st->tx_sent += (uint64_t)total;
    if (st->tx_fin && st->tx_sent == st->tx_end)
        *pflags |= NGHTTP3_DATA_FLAG_EOF;
    pthread_mutex_unlock(&st->mu);
    return nvec;
}

static int h3s_cb_begin_headers(nghttp3_conn *conn, int64_t stream_id, void *conn_user_data,
                                void *stream_user_data)
{
    h3_srv_conn *c = (h3_srv_conn *)conn_user_data;
    if (stream_user_data)
        return 0;
    h3_srv_stream *st = (h3_srv_stream *)calloc(1, sizeof(*st));
    if (!st)
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    st->srv = c->srv;
    st->conn = c;
    st->sid = stream_id;
    snprintf(st->client_ip, sizeof(st->client_ip), "%s", c->client_ip);
    pthread_mutex_init(&st->mu, NULL);
    pthread_cond_init(&st->cv, NULL);
    st->refs = 1; /* owner ref */
    st->next = c->streams;
    c->streams = st;
    nghttp3_conn_set_stream_user_data(conn, stream_id, st);
    return 0;
}

static int h3s_cb_recv_header(nghttp3_conn *conn, int64_t stream_id, int32_t token,
                              nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags,
                              void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    (void)flags;
    (void)conn_user_data;
    h3_srv_stream *st = (h3_srv_stream *)stream_user_data;
    if (!st || st->req_dispatched)
        return 0;

    nghttp3_vec nv = nghttp3_rcbuf_get_buf(name);
    nghttp3_vec vv = nghttp3_rcbuf_get_buf(value);

    if (token == NGHTTP3_QPACK_TOKEN__METHOD) {
        size_t n = vv.len < sizeof(st->req.method) - 1 ? vv.len : sizeof(st->req.method) - 1;
        memcpy(st->req.method, vv.base, n);
        st->req.method[n] = '\0';
    } else if (token == NGHTTP3_QPACK_TOKEN__PATH) {
        size_t n = vv.len < sizeof(st->req.path) - 1 ? vv.len : sizeof(st->req.path) - 1;
        memcpy(st->req.path, vv.base, n);
        st->req.path[n] = '\0';
    } else if (token == NGHTTP3_QPACK_TOKEN__AUTHORITY) {
        size_t n = vv.len < sizeof(st->req.authority) - 1 ? vv.len : sizeof(st->req.authority) - 1;
        memcpy(st->req.authority, vv.base, n);
        st->req.authority[n] = '\0';
    } else if (token == NGHTTP3_QPACK_TOKEN__SCHEME) {
        size_t n = vv.len < sizeof(st->req.scheme) - 1 ? vv.len : sizeof(st->req.scheme) - 1;
        memcpy(st->req.scheme, vv.base, n);
        st->req.scheme[n] = '\0';
    } else if (nv.len > 0 && nv.base[0] != ':' && st->req.nheaders < H3S_MAX_HDRS) {
        nk_srv_hdr *nh = (nk_srv_hdr *)realloc(st->req.headers,
                                               (st->req.nheaders + 1) * sizeof(*nh));
        if (!nh)
            return NGHTTP3_ERR_CALLBACK_FAILURE;
        st->req.headers = nh;
        nk_srv_hdr *h = &st->req.headers[st->req.nheaders++];
        size_t kl = nv.len < sizeof(h->key) - 1 ? nv.len : sizeof(h->key) - 1;
        size_t vl = vv.len < sizeof(h->val) - 1 ? vv.len : sizeof(h->val) - 1;
        memcpy(h->key, nv.base, kl);
        h->key[kl] = '\0';
        memcpy(h->val, vv.base, vl);
        h->val[vl] = '\0';
    }
    return 0;
}

static int h3s_cb_end_headers(nghttp3_conn *conn, int64_t stream_id, int fin,
                              void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    h3_srv_conn *c = (h3_srv_conn *)conn_user_data;
    h3_srv_stream *st = (h3_srv_stream *)stream_user_data;
    if (!st || st->req_dispatched)
        return 0;
    st->req_dispatched = 1;
    if (fin) {
        pthread_mutex_lock(&st->mu);
        st->rx_eof = 1;
        pthread_mutex_unlock(&st->mu);
    }

    h3_srv *srv = c->srv;
    if (srv->active_conns) {
        int cur = __atomic_add_fetch(srv->active_conns, 1, __ATOMIC_ACQ_REL);
        if (cur > srv->cfg->max_conns) {
            __atomic_sub_fetch(srv->active_conns, 1, __ATOMIC_RELEASE);
            pthread_mutex_lock(&st->mu);
            st->resp_status = 503;
            st->resp_end_stream = 1;
            st->resp_pending = 1;
            st->worker_done = 1;
            pthread_mutex_unlock(&st->mu);
            return 0;
        }
    }

    pthread_mutex_lock(&st->mu);
    st->refs++; /* worker ref */
    pthread_mutex_unlock(&st->mu);
    __atomic_add_fetch(&srv->nworkers, 1, __ATOMIC_ACQ_REL);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, H3S_STACK_SIZE);
    pthread_t tid;
    int rc = pthread_create(&tid, &attr, h3s_req_worker, st);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        __atomic_sub_fetch(&srv->nworkers, 1, __ATOMIC_RELEASE);
        if (srv->active_conns)
            __atomic_sub_fetch(srv->active_conns, 1, __ATOMIC_RELEASE);
        pthread_mutex_lock(&st->mu);
        st->resp_status = 503;
        st->resp_end_stream = 1;
        st->resp_pending = 1;
        st->worker_done = 1;
        pthread_mutex_unlock(&st->mu);
        stream_unref(st);
    }
    return 0;
}

static int h3s_cb_recv_data(nghttp3_conn *conn, int64_t stream_id, const uint8_t *data,
                            size_t datalen, void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    h3_srv_conn *c = (h3_srv_conn *)conn_user_data;
    h3_srv_stream *st = (h3_srv_stream *)stream_user_data;
    if (datalen == 0)
        return 0;
    if (!st) {
        ngtcp2_conn_extend_max_stream_offset(c->qconn, stream_id, datalen);
        ngtcp2_conn_extend_max_offset(c->qconn, datalen);
        return 0;
    }
    pthread_mutex_lock(&st->mu);
    if (st->worker_done || st->h3_closed) {
        pthread_mutex_unlock(&st->mu);
        ngtcp2_conn_extend_max_stream_offset(c->qconn, stream_id, datalen);
        ngtcp2_conn_extend_max_offset(c->qconn, datalen);
        return 0;
    }
    if (st->rx_len + datalen > H3S_STREAM_RX_WIN ||
        stream_rx_grow_locked(st, st->rx_len + datalen) != 0) {
        st->rx_err = 1;
        pthread_cond_broadcast(&st->cv);
        pthread_mutex_unlock(&st->mu);
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    size_t tail = (st->rx_head + st->rx_len) % st->rx_cap;
    size_t first = st->rx_cap - tail;
    if (first > datalen)
        first = datalen;
    memcpy(st->rx + tail, data, first);
    if (datalen > first)
        memcpy(st->rx, data + first, datalen - first);
    st->rx_len += datalen;
    pthread_cond_broadcast(&st->cv);
    pthread_mutex_unlock(&st->mu);
    return 0;
}

static int h3s_cb_deferred_consume(nghttp3_conn *conn, int64_t stream_id, size_t consumed,
                                   void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_user_data;
    h3_srv_conn *c = (h3_srv_conn *)conn_user_data;
    if (consumed > 0) {
        ngtcp2_conn_extend_max_stream_offset(c->qconn, stream_id, consumed);
        ngtcp2_conn_extend_max_offset(c->qconn, consumed);
    }
    return 0;
}

static int h3s_cb_acked_stream_data(nghttp3_conn *conn, int64_t stream_id, uint64_t datalen,
                                    void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    (void)conn_user_data;
    h3_srv_stream *st = (h3_srv_stream *)stream_user_data;
    if (!st)
        return 0;
    pthread_mutex_lock(&st->mu);
    st->tx_ack += datalen;
    pthread_cond_broadcast(&st->cv);
    pthread_mutex_unlock(&st->mu);
    return 0;
}

static int h3s_cb_end_stream(nghttp3_conn *conn, int64_t stream_id, void *conn_user_data,
                             void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    (void)conn_user_data;
    h3_srv_stream *st = (h3_srv_stream *)stream_user_data;
    if (!st)
        return 0;
    pthread_mutex_lock(&st->mu);
    st->rx_eof = 1;
    pthread_cond_broadcast(&st->cv);
    pthread_mutex_unlock(&st->mu);
    return 0;
}

static int h3s_cb_stream_close(nghttp3_conn *conn, int64_t stream_id, uint64_t app_error_code,
                               void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    (void)conn_user_data;
    h3_srv_stream *st = (h3_srv_stream *)stream_user_data;
    if (!st)
        return 0;
    pthread_mutex_lock(&st->mu);
    if (app_error_code != 0 && app_error_code != NGHTTP3_H3_NO_ERROR)
        st->rx_err = 1;
    else
        st->rx_eof = 1;
    st->h3_closed = 1;
    pthread_cond_broadcast(&st->cv);
    pthread_mutex_unlock(&st->mu);
    return 0;
}

static int h3s_cb_stop_sending(nghttp3_conn *conn, int64_t stream_id, uint64_t app_error_code,
                               void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_user_data;
    h3_srv_conn *c = (h3_srv_conn *)conn_user_data;
    if (ngtcp2_conn_shutdown_stream_read(c->qconn, 0, stream_id, app_error_code) != 0)
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    return 0;
}

static int h3s_cb_reset_stream(nghttp3_conn *conn, int64_t stream_id, uint64_t app_error_code,
                               void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_user_data;
    h3_srv_conn *c = (h3_srv_conn *)conn_user_data;
    if (ngtcp2_conn_shutdown_stream_write(c->qconn, 0, stream_id, app_error_code) != 0)
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    return 0;
}

static int h3s_setup_h3(h3_srv_conn *c)
{
    if (c->h3conn)
        return 0;
    nghttp3_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.acked_stream_data = h3s_cb_acked_stream_data;
    cbs.stream_close = h3s_cb_stream_close;
    cbs.recv_data = h3s_cb_recv_data;
    cbs.deferred_consume = h3s_cb_deferred_consume;
    cbs.begin_headers = h3s_cb_begin_headers;
    cbs.recv_header = h3s_cb_recv_header;
    cbs.end_headers = h3s_cb_end_headers;
    cbs.end_stream = h3s_cb_end_stream;
    cbs.stop_sending = h3s_cb_stop_sending;
    cbs.reset_stream = h3s_cb_reset_stream;

    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    settings.qpack_max_dtable_capacity = 4096;
    settings.qpack_blocked_streams = 100;

    if (nghttp3_conn_server_new(&c->h3conn, &cbs, &settings, NULL, c) != 0)
        return -1;

    int64_t ctrl_sid = -1, qenc_sid = -1, qdec_sid = -1;
    if (ngtcp2_conn_open_uni_stream(c->qconn, &ctrl_sid, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->qconn, &qenc_sid, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->qconn, &qdec_sid, NULL) != 0 ||
        nghttp3_conn_bind_control_stream(c->h3conn, ctrl_sid) != 0 ||
        nghttp3_conn_bind_qpack_streams(c->h3conn, qenc_sid, qdec_sid) != 0) {
        nghttp3_conn_del(c->h3conn);
        c->h3conn = NULL;
        return -1;
    }

    const ngtcp2_transport_params *lparams = ngtcp2_conn_get_local_transport_params2(c->qconn);
    if (lparams)
        nghttp3_conn_set_max_client_streams_bidi(c->h3conn, lparams->initial_max_streams_bidi);

    uint64_t brutal_tx = nk_hy2_negotiate_brutal_tx(
        c->srv->inb->hy2_congestion, c->srv->inb->hy2_up_bps, 0, 0, 1, 0);
    if (brutal_tx > 0 &&
        nk_hy2_brutal_attach(c->qconn, brutal_tx, c->srv->inb->hy2_brutal_no_loss_comp) == 0) {
        c->brutal_active = 1;
        NK_LOGD("[%s] h3 brutal CC active tx=%llu B/s ip=%s", c->srv->inb->tag,
                (unsigned long long)brutal_tx, c->client_ip);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* ngtcp2 server callbacks                                             */
/* ------------------------------------------------------------------ */

static void qs_cb_rand(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx)
{
    (void)rand_ctx;
    (void)nk_rand_bytes(dest, destlen);
}

static int qs_cb_new_cid(ngtcp2_conn *conn, ngtcp2_cid *cid, ngtcp2_stateless_reset_token *token,
                         size_t cidlen, void *user_data)
{
    (void)conn;
    h3_srv_conn *c = (h3_srv_conn *)user_data;
    cid->datalen = cidlen;
    if (nk_rand_bytes(cid->data, cidlen) != 0 ||
        nk_rand_bytes(token->data, sizeof(token->data)) != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    conn_add_scid(c, cid);
    return 0;
}

static int qs_cb_remove_cid(ngtcp2_conn *conn, const ngtcp2_cid *cid, void *user_data)
{
    (void)conn;
    h3_srv_conn *c = (h3_srv_conn *)user_data;
    conn_remove_scid(c, cid);
    return 0;
}

static int qs_cb_handshake_completed(ngtcp2_conn *conn, void *user_data)
{
    (void)conn;
    h3_srv_conn *c = (h3_srv_conn *)user_data;
    if (c->early_data_rx) {
        NK_LOGD("[%s] h3 0-RTT accepted ip=%s", c->srv->inb->tag, c->client_ip);
    }
    if (h3s_setup_h3(c) != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int qs_cb_recv_stream_data(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                                  uint64_t offset, const uint8_t *data, size_t datalen,
                                  void *user_data, void *stream_user_data)
{
    (void)offset;
    (void)stream_user_data;
    h3_srv_conn *c = (h3_srv_conn *)user_data;
    if (flags & NGTCP2_STREAM_DATA_FLAG_0RTT)
        c->early_data_rx = 1;
    if (!c->h3conn && h3s_setup_h3(c) != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    int fin = (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0;
    nghttp3_ssize nconsumed = nghttp3_conn_read_stream2(c->h3conn, stream_id, data, datalen, fin,
                                                        h3s_now_ns());
    if (nconsumed < 0) {
        NK_LOGD("[%s] h3 read_stream sid=%lld err=%s", c->srv->inb->tag, (long long)stream_id,
                nghttp3_strerror((int)nconsumed));
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (nconsumed > 0) {
        ngtcp2_conn_extend_max_stream_offset(conn, stream_id, (size_t)nconsumed);
        ngtcp2_conn_extend_max_offset(conn, (size_t)nconsumed);
    }
    return 0;
}

static int qs_cb_acked_stream_data(ngtcp2_conn *conn, int64_t stream_id, uint64_t offset,
                                   uint64_t datalen, void *user_data, void *stream_user_data)
{
    (void)conn;
    (void)offset;
    (void)stream_user_data;
    h3_srv_conn *c = (h3_srv_conn *)user_data;
    if (c->h3conn) {
        int rv = nghttp3_conn_add_ack_offset(c->h3conn, stream_id, datalen);
        if (rv != 0) {
            NK_LOGD("[%s] h3 add_ack_offset sid=%lld err=%s", c->srv->inb->tag,
                    (long long)stream_id, nghttp3_strerror(rv));
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

static int qs_cb_stream_close(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                              uint64_t app_error_code, void *user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_user_data;
    h3_srv_conn *c = (h3_srv_conn *)user_data;
    if (!(flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET))
        app_error_code = NGHTTP3_H3_NO_ERROR;
    if (c->h3conn) {
        int rv = nghttp3_conn_close_stream(c->h3conn, stream_id, app_error_code);
        if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND) {
            NK_LOGD("[%s] h3 close_stream sid=%lld err=%s", c->srv->inb->tag,
                    (long long)stream_id, nghttp3_strerror(rv));
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    if (ngtcp2_is_bidi_stream(stream_id) && (stream_id & 1) == 0) {
        ngtcp2_conn_extend_max_streams_bidi(conn, 1);
        c->max_bidi_streams++;
        if (c->h3conn)
            nghttp3_conn_set_max_client_streams_bidi(c->h3conn, c->max_bidi_streams);
    }
    return 0;
}

static int qs_cb_stream_reset(ngtcp2_conn *conn, int64_t stream_id, uint64_t final_size,
                              uint64_t app_error_code, void *user_data, void *stream_user_data)
{
    (void)conn;
    (void)final_size;
    (void)app_error_code;
    (void)stream_user_data;
    h3_srv_conn *c = (h3_srv_conn *)user_data;
    if (c->h3conn) {
        int rv = nghttp3_conn_shutdown_stream_read(c->h3conn, stream_id);
        if (rv != 0) {
            NK_LOGD("[%s] h3 shutdown_stream_read sid=%lld err=%s", c->srv->inb->tag,
                    (long long)stream_id, nghttp3_strerror(rv));
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

static int qs_cb_stream_stop_sending(ngtcp2_conn *conn, int64_t stream_id, uint64_t app_error_code,
                                     void *user_data, void *stream_user_data)
{
    (void)conn;
    (void)app_error_code;
    (void)stream_user_data;
    h3_srv_conn *c = (h3_srv_conn *)user_data;
    if (c->h3conn)
        nghttp3_conn_shutdown_stream_write(c->h3conn, stream_id);
    return 0;
}

static int qs_cb_extend_max_stream_data(ngtcp2_conn *conn, int64_t stream_id, uint64_t max_data,
                                        void *user_data, void *stream_user_data)
{
    (void)conn;
    (void)max_data;
    (void)stream_user_data;
    h3_srv_conn *c = (h3_srv_conn *)user_data;
    if (c->h3conn) {
        int rv = nghttp3_conn_unblock_stream(c->h3conn, stream_id);
        if (rv != 0) {
            NK_LOGD("[%s] h3 unblock_stream sid=%lld err=%s", c->srv->inb->tag,
                    (long long)stream_id, nghttp3_strerror(rv));
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Connection lifecycle & packet I/O                                   */
/* ------------------------------------------------------------------ */

static void conn_destroy(h3_srv_conn *c)
{
    if (!c)
        return;
    while (c->streams) {
        h3_srv_stream *st = c->streams;
        c->streams = st->next;
        pthread_mutex_lock(&st->mu);
        st->conn = NULL;
        st->h3_closed = 1;
        st->rx_err = 1;
        pthread_cond_broadcast(&st->cv);
        pthread_mutex_unlock(&st->mu);
        stream_unref(st);
    }
    if (c->h3conn) {
        nghttp3_conn_del(c->h3conn);
        c->h3conn = NULL;
    }
    if (c->qconn) {
        ngtcp2_conn_del(c->qconn);
        c->qconn = NULL;
    }
    if (c->tls_state) {
        nk_srv_quic_detach_tls(c->tls_state);
        c->tls_state = NULL;
    }
    free(c);
}

static h3_srv_conn *accept_conn(h3_srv *srv, const ngtcp2_version_cid *vc,
                                const struct sockaddr_storage *peer, socklen_t peer_len,
                                uint64_t ts)
{
    if (srv->nconns >= (size_t)(srv->cfg->max_conns > 0 ? srv->cfg->max_conns : 1024))
        return NULL;
    h3_srv_conn *c = (h3_srv_conn *)calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    c->srv = srv;
    c->remote = *peer;
    c->remote_len = peer_len;
    h3s_sa_to_ip(peer, c->client_ip);

    ngtcp2_cid scid = { .datalen = H3S_SCID_LEN };
    ngtcp2_cid dcid, odcid;
    if (nk_rand_bytes(scid.data, scid.datalen) != 0) {
        free(c);
        return NULL;
    }
    ngtcp2_cid_init(&dcid, vc->scid, vc->scidlen);
    ngtcp2_cid_init(&odcid, vc->dcid, vc->dcidlen);
    c->orig_dcid = odcid;
    conn_add_scid(c, &scid);

    ngtcp2_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    cbs.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    cbs.encrypt = ngtcp2_crypto_encrypt_cb;
    cbs.decrypt = ngtcp2_crypto_decrypt_cb;
    cbs.hp_mask = ngtcp2_crypto_hp_mask_cb;
    cbs.rand = qs_cb_rand;
    cbs.get_new_connection_id2 = qs_cb_new_cid;
    cbs.remove_connection_id = qs_cb_remove_cid;
    cbs.update_key = ngtcp2_crypto_update_key_cb;
    cbs.path_validation = NULL;
    cbs.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    cbs.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cbs.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cbs.handshake_completed = qs_cb_handshake_completed;
    cbs.recv_stream_data = qs_cb_recv_stream_data;
    cbs.acked_stream_data_offset = qs_cb_acked_stream_data;
    cbs.stream_close = qs_cb_stream_close;
    cbs.stream_reset = qs_cb_stream_reset;
    cbs.stream_stop_sending = qs_cb_stream_stop_sending;
    cbs.extend_max_stream_data = qs_cb_extend_max_stream_data;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = ts;
    settings.cc_algo = (ngtcp2_cc_algo)nk_srv_quic_cc_algo(srv->ctx);
    size_t mask_oh = nk_udpmask_overhead(srv->mask);
    size_t tx_mtu = H3S_QUIC_TX_MTU > mask_oh + 1200 ? H3S_QUIC_TX_MTU - mask_oh : 1200;
    size_t rx_mtu = H3S_QUIC_MAX_PKT > mask_oh + 1200 ? H3S_QUIC_MAX_PKT - mask_oh : 1200;
    settings.max_tx_udp_payload_size = tx_mtu;
    settings.no_pmtud = 0;

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_streams_bidi = 128;
    c->max_bidi_streams = 128;
    params.initial_max_streams_uni = 3;
    params.initial_max_stream_data_bidi_local = H3S_STREAM_RX_WIN;
    params.initial_max_stream_data_bidi_remote = H3S_STREAM_RX_WIN;
    params.initial_max_stream_data_uni = 65536;
    params.initial_max_data = H3S_CONN_RX_WIN;
    params.max_udp_payload_size = rx_mtu;
    params.max_idle_timeout = H3S_IDLE_TIMEOUT;
    params.original_dcid = odcid;
    params.original_dcid_present = 1;
    (void)nk_rand_bytes(params.stateless_reset_token, sizeof(params.stateless_reset_token));
    params.stateless_reset_token_present = 1;

    ngtcp2_path path = {
        .local = { .addr = (struct sockaddr *)&srv->local, .addrlen = srv->local_len },
        .remote = { .addr = (struct sockaddr *)peer, .addrlen = peer_len },
    };

    int rc = ngtcp2_conn_server_new(&c->qconn, &dcid, &scid, &path, vc->version,
                                    &cbs, &settings, &params, NULL, c);
    if (rc != 0) {
        free(c);
        return NULL;
    }
    if (nk_srv_quic_attach_tls(srv->ctx, c->qconn, &c->tls_state) != 0) {
        conn_destroy(c);
        return NULL;
    }

    c->next = srv->conns;
    srv->conns = c;
    srv->nconns++;
    return c;
}

static void h3s_service_streams(h3_srv_conn *c)
{
    if (!c->h3conn)
        return;
    h3_srv_stream **pp = &c->streams;
    while (*pp) {
        h3_srv_stream *st = *pp;
        pthread_mutex_lock(&st->mu);
        int do_resp = st->resp_pending && !st->resp_submitted && !st->h3_closed;
        int resp_status = st->resp_status;
        char resp_ct[64];
        snprintf(resp_ct, sizeof(resp_ct), "%s", st->resp_ct);
        int resp_end = st->resp_end_stream;
        if (do_resp) {
            st->resp_pending = 0;
            st->resp_submitted = 1;
        }
        int do_resume = st->tx_resume && st->resp_submitted && !st->h3_closed;
        st->tx_resume = 0;
        size_t consumed = st->rx_consumed_pending;
        st->rx_consumed_pending = 0;
        int done = st->worker_done && st->h3_closed;
        int abort_open = st->worker_done && !st->resp_submitted && !st->h3_closed;
        pthread_mutex_unlock(&st->mu);

        if (do_resp) {
            char sbuf[16];
            snprintf(sbuf, sizeof(sbuf), "%d", resp_status > 0 ? resp_status : 200);
            static uint8_t k_status[] = ":status";
            static uint8_t k_ct[] = "content-type";
            static uint8_t k_cc[] = "cache-control";
            static uint8_t v_cc[] = "no-store";
            static uint8_t k_xab[] = "x-accel-buffering";
            static uint8_t v_xab[] = "no";
            nghttp3_nv nva[4];
            size_t n = 0;
            nva[n++] = (nghttp3_nv){ k_status, (uint8_t *)sbuf, sizeof(k_status) - 1,
                                     strlen(sbuf), NGHTTP3_NV_FLAG_NONE };
            if (resp_ct[0]) {
                nva[n++] = (nghttp3_nv){ k_ct, (uint8_t *)resp_ct, sizeof(k_ct) - 1,
                                         strlen(resp_ct), NGHTTP3_NV_FLAG_NONE };
            }
            if (!resp_end) {
                nva[n++] = (nghttp3_nv){ k_cc, v_cc, sizeof(k_cc) - 1, sizeof(v_cc) - 1,
                                         NGHTTP3_NV_FLAG_NONE };
                nva[n++] = (nghttp3_nv){ k_xab, v_xab, sizeof(k_xab) - 1, sizeof(v_xab) - 1,
                                         NGHTTP3_NV_FLAG_NONE };
            }
            nghttp3_data_reader dr = { h3s_read_data };
            if (nghttp3_conn_submit_response(c->h3conn, st->sid, nva, n,
                                             resp_end ? NULL : &dr) != 0) {
                ngtcp2_conn_shutdown_stream(c->qconn, 0, st->sid, NGHTTP3_H3_INTERNAL_ERROR);
            }
        }
        if (do_resume)
            (void)nghttp3_conn_resume_stream(c->h3conn, st->sid);
        if (consumed > 0) {
            ngtcp2_conn_extend_max_stream_offset(c->qconn, st->sid, consumed);
            ngtcp2_conn_extend_max_offset(c->qconn, consumed);
        }
        if (abort_open) {
            (void)nghttp3_conn_set_stream_user_data(c->h3conn, st->sid, NULL);
            ngtcp2_conn_shutdown_stream(c->qconn, 0, st->sid, NGHTTP3_H3_REQUEST_CANCELLED);
            (void)nghttp3_conn_close_stream(c->h3conn, st->sid, NGHTTP3_H3_REQUEST_CANCELLED);
            pthread_mutex_lock(&st->mu);
            st->h3_closed = 1;
            pthread_mutex_unlock(&st->mu);
            done = 1;
        }

        if (done) {
            *pp = st->next;
            stream_unref(st);
        } else {
            pp = &st->next;
        }
    }
}

#ifdef H3S_HAS_MMSG
static int sa_same(const struct sockaddr_storage *a, socklen_t alen,
                   const struct sockaddr_storage *b, socklen_t blen)
{
    return alen == blen && memcmp(a, b, alen) == 0;
}

static void h3s_flush_tx_batch(h3_srv *srv, struct iovec *iov, struct sockaddr_storage *dst,
                               struct mmsghdr *msgs, unsigned count)
{
    for (unsigned i = 0; i < count;) {
        if (!srv->no_gso && i + 1 < count && iov[i].iov_len > 0 && iov[i].iov_len <= 65535 &&
            sa_same(&dst[i], msgs[i].msg_hdr.msg_namelen,
                    &dst[i + 1], msgs[i + 1].msg_hdr.msg_namelen)) {
            size_t seg = iov[i].iov_len;
            unsigned end = i + 1;
            while (end < count &&
                   sa_same(&dst[i], msgs[i].msg_hdr.msg_namelen,
                           &dst[end], msgs[end].msg_hdr.msg_namelen) &&
                   iov[end].iov_len == seg)
                end++;
            if (end < count &&
                sa_same(&dst[i], msgs[i].msg_hdr.msg_namelen,
                        &dst[end], msgs[end].msg_hdr.msg_namelen) &&
                iov[end].iov_len > 0 && iov[end].iov_len < seg)
                end++;
            if (end - i >= 2) {
                uint16_t gso = (uint16_t)seg;
                union {
                    struct cmsghdr align;
                    uint8_t bytes[CMSG_SPACE(sizeof(gso))];
                } ctrl;
                memset(&ctrl, 0, sizeof(ctrl));
                struct msghdr mh;
                memset(&mh, 0, sizeof(mh));
                mh.msg_name = &dst[i];
                mh.msg_namelen = msgs[i].msg_hdr.msg_namelen;
                mh.msg_iov = &iov[i];
                mh.msg_iovlen = end - i;
                mh.msg_control = ctrl.bytes;
                mh.msg_controllen = sizeof(ctrl.bytes);
                struct cmsghdr *ch = CMSG_FIRSTHDR(&mh);
                ch->cmsg_level = IPPROTO_UDP;
                ch->cmsg_type = H3S_UDP_SEGMENT;
                ch->cmsg_len = CMSG_LEN(sizeof(gso));
                memcpy(CMSG_DATA(ch), &gso, sizeof(gso));
                if (sendmsg(srv->udp_fd, &mh, NK_MSG_NOSIGNAL | MSG_DONTWAIT) >= 0) {
                    i = end;
                    continue;
                }
                if (errno == EINVAL || errno == ENOPROTOOPT || errno == EOPNOTSUPP || errno == EIO)
                    srv->no_gso = 1;
            }
        }
        if (count - i == 1) {
            (void)sendto(srv->udp_fd, iov[i].iov_base, iov[i].iov_len,
                         NK_MSG_NOSIGNAL | MSG_DONTWAIT,
                         (struct sockaddr *)&dst[i], msgs[i].msg_hdr.msg_namelen);
            i++;
        } else {
            int n = sendmmsg(srv->udp_fd, msgs + i, count - i, NK_MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n > 0)
                i += (unsigned)n;
            else
                break;
        }
    }
}
#endif

static void h3s_write_packets(h3_srv *srv, h3_srv_conn *c, uint64_t ts)
{
    ngtcp2_path_storage ps;
    ngtcp2_pkt_info pi;
    size_t mask_oh = nk_udpmask_overhead(srv->mask);
    size_t max_pkt = H3S_QUIC_MAX_PKT > mask_oh + 1200 ? H3S_QUIC_MAX_PKT - mask_oh : 1200;
    uint8_t qpkt[H3S_QUIC_MAX_PKT];

#ifdef H3S_HAS_MMSG
    uint8_t tx_bufs[H3S_BATCH_MAX][H3S_WIRE_MAX];
    struct iovec tx_iov[H3S_BATCH_MAX];
    struct sockaddr_storage tx_dst[H3S_BATCH_MAX];
    struct mmsghdr tx_msgs[H3S_BATCH_MAX];
    unsigned tx_n = 0;
#else
    uint8_t pkt_single[H3S_WIRE_MAX];
#endif

    size_t quantum = ngtcp2_conn_get_send_quantum2(c->qconn);
    size_t burst_bytes = 0;

    for (int budget = 0; budget < 64 && !c->dead; budget++) {
        if (c->brutal_active && burst_bytes >= quantum)
            break;
#ifdef H3S_HAS_MMSG
        uint8_t *pkt = srv->mask ? qpkt : tx_bufs[tx_n];
#else
        uint8_t *pkt = srv->mask ? qpkt : pkt_single;
#endif
        ngtcp2_path_storage_zero(&ps);
        memset(&pi, 0, sizeof(pi));
        ngtcp2_ssize nwrite = 0;

        for (;;) {
            nghttp3_vec hvec[8];
            int64_t sid = -1;
            int fin = 0;
            nghttp3_ssize svccnt = 0;
            if (c->h3conn) {
                svccnt = nghttp3_conn_writev_stream(c->h3conn, &sid, &fin, hvec, 8);
                if (svccnt < 0) {
                    NK_LOGD("[%s] h3 writev_stream err=%s", srv->inb->tag,
                            nghttp3_strerror((int)svccnt));
                    c->dead = 1;
                    break;
                }
            }

            uint32_t sflags = 0;
            if (sid >= 0) {
                sflags = NGTCP2_WRITE_STREAM_FLAG_MORE;
                if (fin)
                    sflags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
            }

            ngtcp2_ssize wdatalen = -1;
            nwrite = ngtcp2_conn_writev_stream(c->qconn, &ps.path, &pi, pkt, max_pkt, &wdatalen,
                                               sflags, sid, (const ngtcp2_vec *)hvec,
                                               (size_t)svccnt, ts);
            if (nwrite < 0) {
                if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                    nghttp3_conn_block_stream(c->h3conn, sid);
                    continue;
                }
                if (nwrite == NGTCP2_ERR_STREAM_SHUT_WR || nwrite == NGTCP2_ERR_STREAM_NOT_FOUND) {
                    nghttp3_conn_shutdown_stream_write(c->h3conn, sid);
                    continue;
                }
                if (nwrite == NGTCP2_ERR_WRITE_MORE) {
                    if (sid >= 0 && wdatalen >= 0 &&
                        nghttp3_conn_add_write_offset(c->h3conn, sid, (size_t)wdatalen) != 0) {
                        c->dead = 1;
                        break;
                    }
                    continue;
                }
                NK_LOGD("[%s] h3 ngtcp2_conn_writev_stream err=%s", srv->inb->tag,
                        ngtcp2_strerror((int)nwrite));
                c->dead = 1;
                break;
            }
            if (sid >= 0 && wdatalen >= 0 &&
                nghttp3_conn_add_write_offset(c->h3conn, sid, (size_t)wdatalen) != 0) {
                c->dead = 1;
                break;
            }
            break;
        }
        if (c->dead || nwrite == 0)
            break;

        burst_bytes += (size_t)nwrite;
        size_t wlen = (size_t)nwrite;
#ifdef H3S_HAS_MMSG
        if (srv->mask) {
            ssize_t enc = nk_udpmask_encode(srv->mask, qpkt, wlen, tx_bufs[tx_n], H3S_WIRE_MAX);
            if (enc <= 0)
                continue;
            wlen = (size_t)enc;
        }
        memcpy(&tx_dst[tx_n], ps.path.remote.addr, ps.path.remote.addrlen);
        tx_iov[tx_n].iov_base = tx_bufs[tx_n];
        tx_iov[tx_n].iov_len = wlen;
        memset(&tx_msgs[tx_n], 0, sizeof(tx_msgs[tx_n]));
        tx_msgs[tx_n].msg_hdr.msg_name = &tx_dst[tx_n];
        tx_msgs[tx_n].msg_hdr.msg_namelen = ps.path.remote.addrlen;
        tx_msgs[tx_n].msg_hdr.msg_iov = &tx_iov[tx_n];
        tx_msgs[tx_n].msg_hdr.msg_iovlen = 1;
        tx_n++;
        if (tx_n == H3S_BATCH_MAX) {
            h3s_flush_tx_batch(srv, tx_iov, tx_dst, tx_msgs, tx_n);
            tx_n = 0;
        }
#else
        if (srv->mask) {
            ssize_t enc = nk_udpmask_encode(srv->mask, qpkt, wlen, pkt_single, H3S_WIRE_MAX);
            if (enc <= 0)
                continue;
            wlen = (size_t)enc;
        }
        (void)sendto(srv->udp_fd, pkt_single, wlen, NK_MSG_NOSIGNAL | MSG_DONTWAIT,
                     ps.path.remote.addr, ps.path.remote.addrlen);
#endif
    }

#ifdef H3S_HAS_MMSG
    if (tx_n > 0)
        h3s_flush_tx_batch(srv, tx_iov, tx_dst, tx_msgs, tx_n);
#endif
    if (!c->dead)
        ngtcp2_conn_update_pkt_tx_time(c->qconn, ts);
}

static void h3s_handle_wire_pkt(h3_srv *srv, const uint8_t *wire, size_t wlen,
                                const struct sockaddr_storage *peer, socklen_t peer_len,
                                uint64_t ts)
{
    uint8_t dec[H3S_WIRE_MAX];
    if (wlen == 0 || wlen > H3S_WIRE_MAX)
        return;
    const uint8_t *rbuf = wire;
    size_t r = wlen;
    if (srv->mask) {
        ssize_t n = nk_udpmask_decode(srv->mask, wire, wlen, dec, sizeof(dec));
        if (n <= 0)
            return;
        rbuf = dec;
        r = (size_t)n;
    }
    ngtcp2_version_cid vc;
    if (ngtcp2_pkt_decode_version_cid(&vc, rbuf, r, H3S_SCID_LEN) != 0)
        return;
    h3_srv_conn *c = find_conn_by_dcid(srv, vc.dcid, vc.dcidlen);
    if (!c) {
        if ((rbuf[0] & 0x80u) && vc.version == NGTCP2_PROTO_VER_V1 && vc.dcidlen >= 8)
            c = accept_conn(srv, &vc, peer, peer_len, ts);
        if (!c)
            return;
    }
    c->remote = *peer;
    c->remote_len = peer_len;
    ngtcp2_path path = {
        .local = { .addr = (struct sockaddr *)&srv->local, .addrlen = srv->local_len },
        .remote = { .addr = (struct sockaddr *)peer, .addrlen = peer_len },
    };
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    int rc = ngtcp2_conn_read_pkt(c->qconn, &path, &pi, rbuf, r, ts);
    if (rc != 0) {
        if (rc != NGTCP2_ERR_DRAINING && rc != NGTCP2_ERR_CLOSING)
            NK_LOGD("[%s] h3 read_pkt err=%d (%s)", srv->inb->tag, rc, ngtcp2_strerror(rc));
        c->dead = 1;
    }
}

static int bind_udp(const char *host, int port, struct sockaddr_storage *local_out,
                    socklen_t *local_len, char *err, size_t errlen)
{
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(host && *host ? host : "0.0.0.0", pstr, &hints, &res) != 0 || !res) {
        snprintf(err, errlen, "resolve %s:%d failed", host ? host : "0.0.0.0", port);
        return -1;
    }
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        int s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s < 0)
            continue;
        int one = 1;
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (ai->ai_family == AF_INET6 && host && !strcmp(host, "::")) {
            int zero = 0;
            (void)setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
        }
        int sbuf = 2 * 1024 * 1024;
        (void)setsockopt(s, SOL_SOCKET, SO_RCVBUF, &sbuf, sizeof(sbuf));
        (void)setsockopt(s, SOL_SOCKET, SO_SNDBUF, &sbuf, sizeof(sbuf));
        if (bind(s, ai->ai_addr, ai->ai_addrlen) == 0) {
            nk_set_nonblock(s, 1);
            *local_len = sizeof(*local_out);
            if (getsockname(s, (struct sockaddr *)local_out, local_len) != 0) {
                memcpy(local_out, ai->ai_addr, ai->ai_addrlen);
                *local_len = (socklen_t)ai->ai_addrlen;
            }
            fd = s;
            break;
        }
        close(s);
    }
    freeaddrinfo(res);
    if (fd < 0)
        snprintf(err, errlen, "udp bind %s:%d: %s", host ? host : "0.0.0.0", port, strerror(errno));
    return fd;
}

void nk_srv_h3_serve(nk_srv_cfg *cfg, nk_srv_inbound *inb, int *active_conns, volatile int *stop)
{
    h3_srv srv;
    memset(&srv, 0, sizeof(srv));
    srv.cfg = cfg;
    srv.inb = inb;
    srv.ctx = inb->hy2_ctx;
    srv.active_conns = active_conns;
    srv.stop = stop;
    srv.udp_fd = -1;
    srv.wake_pipe[0] = srv.wake_pipe[1] = -1;

    if (inb->nudp_masks > 0) {
        srv.mask = nk_udpmask_new(inb->udp_masks, inb->nudp_masks);
        if (!srv.mask) {
            NK_LOGE("[%s] failed to initialize UDP finalmask for H3", inb->tag);
            return;
        }
        srv.no_gso = 1;
    }

    char err[256] = { 0 };
    srv.udp_fd = bind_udp(inb->listen, inb->port, &srv.local, &srv.local_len, err, sizeof(err));
    if (srv.udp_fd < 0) {
        NK_LOGE("[%s] %s", inb->tag, err);
        nk_udpmask_free(srv.mask);
        return;
    }
#ifdef H3S_HAS_MMSG
    {
        const char *gro_env = getenv("NEKOCORE_UDP_GRO");
        if (!srv.mask && (!gro_env || strcmp(gro_env, "0") != 0)) {
            int one = 1;
            if (setsockopt(srv.udp_fd, IPPROTO_UDP, H3S_UDP_GRO, &one, sizeof(one)) == 0)
                srv.gro = 1;
        }
    }
#endif
    if (pipe(srv.wake_pipe) != 0) {
        close(srv.udp_fd);
        nk_udpmask_free(srv.mask);
        return;
    }
    nk_set_nonblock(srv.wake_pipe[0], 1);
    nk_set_nonblock(srv.wake_pipe[1], 1);

#ifdef H3S_HAS_MMSG
    uint8_t *gro_buf = srv.gro ? (uint8_t *)malloc(H3S_GRO_BUF_SZ) : NULL;
    uint8_t (*rx_bufs)[H3S_WIRE_MAX] =
        srv.gro ? NULL : (uint8_t (*)[H3S_WIRE_MAX])malloc(H3S_BATCH_MAX * H3S_WIRE_MAX);
    if (srv.gro ? !gro_buf : !rx_bufs) {
        free(gro_buf);
        free(rx_bufs);
        close(srv.wake_pipe[0]);
        close(srv.wake_pipe[1]);
        close(srv.udp_fd);
        nk_udpmask_free(srv.mask);
        return;
    }
#endif

    while (!nk_is_stopped((const int *)stop)) {
        uint64_t ts = h3s_now_ns();
        uint64_t next_exp = UINT64_MAX;
        int any_brutal = 0;

        for (h3_srv_conn *c = srv.conns; c; c = c->next) {
            if (c->dead)
                continue;
            uint64_t exp = ngtcp2_conn_get_expiry2(c->qconn);
            if (exp < next_exp)
                next_exp = exp;
            if (c->brutal_active)
                any_brutal = 1;
        }

        int timeout_ms = 250;
        uint64_t wait_ns = 250ULL * NGTCP2_MILLISECONDS;
        if (next_exp != UINT64_MAX) {
            if (next_exp <= ts) {
                timeout_ms = 0;
                wait_ns = 0;
            } else {
                uint64_t diff = next_exp - ts;
                if (diff < wait_ns) {
                    wait_ns = diff;
                    timeout_ms = (int)((diff + NGTCP2_MILLISECONDS - 1) / NGTCP2_MILLISECONDS);
                }
            }
        }

        struct pollfd pfds[2];
        pfds[0].fd = srv.udp_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = srv.wake_pipe[0];
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int pr;
#ifdef H3S_HAS_MMSG
        if (any_brutal && wait_ns > 0 && wait_ns < 5ULL * NGTCP2_MILLISECONDS) {
            struct timespec pts = {
                .tv_sec = (time_t)(wait_ns / NGTCP2_SECONDS),
                .tv_nsec = (long)(wait_ns % NGTCP2_SECONDS),
            };
            pr = ppoll(pfds, 2, &pts, NULL);
        } else
#endif
        {
            (void)any_brutal;
            (void)wait_ns;
            pr = poll(pfds, 2, timeout_ms);
        }
        if (pr < 0 && errno == EINTR)
            continue;
        ts = h3s_now_ns();

        if (pr > 0 && (pfds[1].revents & POLLIN)) {
            uint8_t drain[64];
            while (read(srv.wake_pipe[0], drain, sizeof(drain)) > 0)
                ;
        }

        if (pr > 0 && (pfds[0].revents & POLLIN)) {
#ifdef H3S_HAS_MMSG
            if (srv.gro) {
                for (int round = 0; round < 32; round++) {
                    struct sockaddr_storage peer;
                    union {
                        struct cmsghdr align;
                        uint8_t bytes[CMSG_SPACE(sizeof(int))];
                    } ctrl;
                    struct iovec iov = { gro_buf, H3S_GRO_BUF_SZ };
                    struct msghdr mh;
                    memset(&mh, 0, sizeof(mh));
                    mh.msg_name = &peer;
                    mh.msg_namelen = sizeof(peer);
                    mh.msg_iov = &iov;
                    mh.msg_iovlen = 1;
                    mh.msg_control = ctrl.bytes;
                    mh.msg_controllen = sizeof(ctrl.bytes);
                    ssize_t r = recvmsg(srv.udp_fd, &mh, MSG_DONTWAIT);
                    if (r <= 0)
                        break;
                    if (mh.msg_flags & (MSG_TRUNC | MSG_CTRUNC))
                        continue;
                    int seg = (int)r;
                    for (struct cmsghdr *ch = CMSG_FIRSTHDR(&mh); ch; ch = CMSG_NXTHDR(&mh, ch)) {
                        if (ch->cmsg_level == IPPROTO_UDP && ch->cmsg_type == H3S_UDP_GRO &&
                            ch->cmsg_len >= CMSG_LEN(sizeof(seg)))
                            memcpy(&seg, CMSG_DATA(ch), sizeof(seg));
                    }
                    if (seg <= 0 || seg > H3S_WIRE_MAX)
                        continue;
                    for (ssize_t off = 0; off < r; off += seg) {
                        size_t plen = (size_t)(r - off < seg ? r - off : seg);
                        h3s_handle_wire_pkt(&srv, gro_buf + off, plen, &peer, mh.msg_namelen, ts);
                    }
                }
            } else {
                struct sockaddr_storage rx_peers[H3S_BATCH_MAX];
                struct iovec rx_iov[H3S_BATCH_MAX];
                struct mmsghdr rx_msgs[H3S_BATCH_MAX];
                for (int round = 0; round < 4; round++) {
                    for (unsigned k = 0; k < H3S_BATCH_MAX; k++) {
                        rx_iov[k].iov_base = rx_bufs[k];
                        rx_iov[k].iov_len = H3S_WIRE_MAX;
                        memset(&rx_msgs[k], 0, sizeof(rx_msgs[k]));
                        rx_msgs[k].msg_hdr.msg_name = &rx_peers[k];
                        rx_msgs[k].msg_hdr.msg_namelen = sizeof(rx_peers[k]);
                        rx_msgs[k].msg_hdr.msg_iov = &rx_iov[k];
                        rx_msgs[k].msg_hdr.msg_iovlen = 1;
                    }
                    int got = recvmmsg(srv.udp_fd, rx_msgs, H3S_BATCH_MAX, MSG_DONTWAIT, NULL);
                    if (got <= 0)
                        break;
                    for (int k = 0; k < got; k++) {
                        if (!(rx_msgs[k].msg_hdr.msg_flags & MSG_TRUNC)) {
                            h3s_handle_wire_pkt(&srv, rx_bufs[k], rx_msgs[k].msg_len,
                                                &rx_peers[k], rx_msgs[k].msg_hdr.msg_namelen, ts);
                        }
                    }
                    if (got < H3S_BATCH_MAX)
                        break;
                }
            }
#else
            uint8_t rbuf[H3S_WIRE_MAX];
            for (int n = 0; n < 128; n++) {
                struct sockaddr_storage peer;
                socklen_t peer_len = sizeof(peer);
                ssize_t r = recvfrom(srv.udp_fd, rbuf, sizeof(rbuf), MSG_DONTWAIT,
                                     (struct sockaddr *)&peer, &peer_len);
                if (r <= 0)
                    break;
                h3s_handle_wire_pkt(&srv, rbuf, (size_t)r, &peer, peer_len, ts);
            }
#endif
        }

        h3_srv_conn **pp = &srv.conns;
        while (*pp) {
            h3_srv_conn *c = *pp;
            if (!c->dead && ngtcp2_conn_get_expiry2(c->qconn) <= ts) {
                if (ngtcp2_conn_handle_expiry(c->qconn, ts) != 0)
                    c->dead = 1;
            }
            if (!c->dead)
                h3s_service_streams(c);
            if (!c->dead)
                h3s_write_packets(&srv, c, ts);

            if (c->dead) {
                *pp = c->next;
                srv.nconns--;
                conn_destroy(c);
            } else {
                pp = &c->next;
            }
        }
    }

    while (srv.conns) {
        h3_srv_conn *c = srv.conns;
        srv.conns = c->next;
        conn_destroy(c);
    }
    /* Wait briefly for detached request workers to observe stop/close before closing wake_pipe. */
    for (int i = 0; i < 100 && __atomic_load_n(&srv.nworkers, __ATOMIC_ACQUIRE) > 0; i++)
        usleep(10000);

#ifdef H3S_HAS_MMSG
    free(gro_buf);
    free(rx_bufs);
#endif
    close(srv.wake_pipe[0]);
    close(srv.wake_pipe[1]);
    close(srv.udp_fd);
    nk_udpmask_free(srv.mask);
}

#endif /* NK_HY2 */
