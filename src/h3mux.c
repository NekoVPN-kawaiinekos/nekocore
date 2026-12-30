/* SPDX-License-Identifier: MPL-2.0 */
#include "h3mux.h"

#include <ctype.h>
#include <string.h>
#include <strings.h>

int nk_alpn_is_h3(const char *alpn)
{
    if (!alpn)
        return 0;
    while (*alpn == ' ' || *alpn == '\t')
        alpn++;
    size_t len = strlen(alpn);
    while (len > 0 && (alpn[len - 1] == ' ' || alpn[len - 1] == '\t'))
        len--;
    return len == 2 && !strncasecmp(alpn, "h3", 2);
}

int nk_alpn_has_h3(const char *alpn)
{
    if (!alpn || !*alpn)
        return 0;
    const char *p = alpn;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',')
            p++;
        const char *start = p;
        while (*p && *p != ',')
            p++;
        size_t len = (size_t)(p - start);
        while (len > 0 && (start[len - 1] == ' ' || start[len - 1] == '\t'))
            len--;
        if (len == 2 && !strncasecmp(start, "h3", 2))
            return 1;
    }
    return 0;
}

#ifdef NK_HY2

#include "hy2_brutal.h"
#include "quic_0rtt.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>

#ifdef NK_TLS_OPENSSL
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#else
#include "hy2_tls.h"
#endif

#define H3_QUIC_MAX_PKT  1500
#define H3_QUIC_TX_MTU   1350
#define H3_WIRE_MAX      2048
#define H3_BATCH_MAX     32
#define H3_MAX_HDRS      128
#define H3_STACK_SIZE    (256 * 1024)
#define H3_IDLE_TIMEOUT  (45ULL * NGTCP2_SECONDS)
#define H3_HS_TIMEOUT    (10ULL * NGTCP2_SECONDS)

#if defined(__linux__) && (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
#define H3_HAS_MMSG      1
#define H3_UDP_SEGMENT   103
#define H3_UDP_GRO       104
#define H3_GRO_BUF_SZ    (64 * 1024)
#endif

typedef struct h3_conn h3_conn;

struct nk_h3mux_stream {
    nk_h3mux *mux;
    h3_conn *conn;
    struct nk_h3mux_stream *next;
    int64_t sid; /* -1 until opened on QUIC conn */

    /* Pending request headers (freed once submitted to nghttp3) */
    char *req_head;
    size_t req_head_len;
    int has_body;
    int discard_body;
    int submitted;
    int sent_0rtt;
    int used_reused_conn;

    /* Response state */
    int headers_done;
    int status;
    int rx_eof;
    int rx_err;
    char err_msg[128];

    /* RX ring buffer (grows lazily up to mux->rx_window) */
    uint8_t *rx;
    size_t rx_cap;
    size_t rx_head;
    size_t rx_len;
    size_t rx_consumed_pending;

    /* TX ring buffer (fixed address once allocated for nghttp3 zero-copy borrow) */
    uint8_t *tx;
    size_t tx_cap;
    uint64_t tx_ack;
    uint64_t tx_sent;
    uint64_t tx_end;
    int tx_fin;
    int tx_resume;

    /* Lifecycle (freed only when both caller_closed && h3_closed) */
    int abort_req;
    int h3_closed;
    int caller_closed;
};

struct h3_conn {
    nk_h3mux *mux;
    int fd;
    struct sockaddr_storage local;
    struct sockaddr_storage remote;
    ngtcp2_path path;
    ngtcp2_conn *qconn;
    nghttp3_conn *h3conn;
    int h3_ready;
    int handshake_done;
    int early_data;
    int early_data_rejected;
    int resetting_0rtt;
    int brutal_active;
    int gro;
    int dead;
    int reused;
    uint64_t handshake_deadline;
    char fail_err[128];

#ifdef NK_TLS_OPENSSL
    SSL_CTX *ssl_ctx;
    SSL *ssl;
    ngtcp2_crypto_ossl_ctx *ossl_ctx;
    ngtcp2_crypto_conn_ref conn_ref;
#else
    hy2_tls tls;
#endif
};

struct nk_h3mux {
    const nk_outbound *ob;
    nk_tls_cfg tls;
    char sni_buf[256];
    char ca_buf[512];
    nk_udpmask *mask;
    nk_quic_0rtt zero_rtt;
    const char *cc_name;
    int cc_algo;

    size_t rx_window;
    size_t tx_window;
    size_t conn_window;
    int udp_sockbuf;
    int no_gso;
    int no_mmsg;

    pthread_mutex_t mu;
    pthread_cond_t cv;
    int wake[2];
    pthread_t thread;
    int thread_started;
    int stop;

    h3_conn *active;
    nk_h3mux_stream *streams; /* all streams attached to active or pending */
};

static uint64_t h3_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * NGTCP2_SECONDS + (uint64_t)ts.tv_nsec;
}

static uint64_t h3_idle_timeout_ns(void)
{
    const char *v = getenv("NEKOCORE_QUIC_IDLE_MS");
    if (v && *v) {
        long ms = strtol(v, NULL, 10);
        if (ms >= 500 && ms <= 60000)
            return (uint64_t)ms * NGTCP2_MILLISECONDS;
    }
    return H3_IDLE_TIMEOUT;
}

static void h3_wake(nk_h3mux *m)
{
    uint8_t b = 1;
    ssize_t r = write(m->wake[1], &b, 1);
    (void)r;
}

static int h3_parse_cc(const char *name)
{
    if (name && *name) {
        if (!strcasecmp(name, "cubic"))
            return NGTCP2_CC_ALGO_CUBIC;
        if (!strcasecmp(name, "reno"))
            return NGTCP2_CC_ALGO_RENO;
    }
    return NGTCP2_CC_ALGO_BBR;
}

static void stream_free_unlocked(nk_h3mux_stream *s)
{
    if (!s)
        return;
    free(s->req_head);
    free(s->rx);
    free(s->tx);
    free(s);
}

static void stream_set_err_locked(nk_h3mux_stream *s, const char *msg)
{
    if (!s->rx_err) {
        s->rx_err = 1;
        if (msg && *msg && !s->err_msg[0])
            snprintf(s->err_msg, sizeof(s->err_msg), "%s", msg);
    }
}

static int stream_rx_grow_locked(nk_h3mux_stream *s, size_t need, size_t limit)
{
    if (need <= s->rx_cap)
        return 0;
    if (need > limit)
        return -1;
    size_t ncap = s->rx_cap ? s->rx_cap : 32768u;
    while (ncap < need && ncap < limit)
        ncap <<= 1;
    if (ncap > limit)
        ncap = limit;
    if (ncap < need)
        return -1;
    uint8_t *nb = (uint8_t *)malloc(ncap);
    if (!nb)
        return -1;
    if (s->rx_len > 0) {
        size_t first = s->rx_cap - s->rx_head;
        if (first > s->rx_len)
            first = s->rx_len;
        memcpy(nb, s->rx + s->rx_head, first);
        if (s->rx_len > first)
            memcpy(nb + first, s->rx, s->rx_len - first);
    }
    free(s->rx);
    s->rx = nb;
    s->rx_cap = ncap;
    s->rx_head = 0;
    return 0;
}

/* ------------------------------------------------------------------ */
/* HTTP/1.1 request head -> nghttp3_nv[] conversion                    */
/* ------------------------------------------------------------------ */

static int is_h3_forbidden_hdr(const char *k, size_t kl)
{
    return (kl == 10 && !strncasecmp(k, "connection", 10)) ||
           (kl == 10 && !strncasecmp(k, "keep-alive", 10)) ||
           (kl == 17 && !strncasecmp(k, "transfer-encoding", 17)) ||
           (kl == 16 && !strncasecmp(k, "proxy-connection", 16)) ||
           (kl == 7 && !strncasecmp(k, "upgrade", 7)) ||
           (kl == 2 && !strncasecmp(k, "te", 2));
}

static int submit_h3_request(h3_conn *c, nk_h3mux_stream *s)
{
    const char *head = s->req_head;
    size_t head_len = s->req_head_len;
    if (!head || head_len == 0)
        return -1;

    char *copy = (char *)malloc(head_len + 1);
    if (!copy)
        return -1;
    memcpy(copy, head, head_len);
    copy[head_len] = '\0';

    nghttp3_nv nva[H3_MAX_HDRS];
    size_t n = 0;

    char *eol = strstr(copy, "\r\n");
    if (!eol) {
        free(copy);
        return -1;
    }
    *eol = '\0';
    char *sp1 = strchr(copy, ' ');
    if (!sp1) {
        free(copy);
        return -1;
    }
    *sp1++ = '\0';
    char *sp2 = strchr(sp1, ' ');
    if (sp2)
        *sp2 = '\0';

    const char *method = copy;
    const char *path = sp1;
    const char *authority = c->mux->sni_buf[0] ? c->mux->sni_buf : c->mux->ob->addr;

    /* Reserve slots 0..3 for pseudo-headers (:method, :scheme, :authority, :path) */
    n = 4;

    char *line = eol + 2;
    while (*line) {
        char *next = strstr(line, "\r\n");
        if (!next)
            break;
        *next = '\0';
        if (next == line)
            break;
        char *colon = strchr(line, ':');
        if (colon) {
            *colon = '\0';
            char *k = line;
            size_t kl = (size_t)(colon - k);
            while (kl > 0 && (k[kl - 1] == ' ' || k[kl - 1] == '\t'))
                k[--kl] = '\0';
            char *v = colon + 1;
            while (*v == ' ' || *v == '\t')
                v++;
            size_t vl = strlen(v);
            while (vl > 0 && (v[vl - 1] == ' ' || v[vl - 1] == '\t'))
                v[--vl] = '\0';

            if (kl == 4 && !strncasecmp(k, "host", 4)) {
                if (vl > 0)
                    authority = v;
            } else if (kl > 0 && !is_h3_forbidden_hdr(k, kl) && n < H3_MAX_HDRS) {
                for (size_t i = 0; i < kl; i++)
                    k[i] = (char)tolower((unsigned char)k[i]);
                nva[n].name = (uint8_t *)k;
                nva[n].namelen = kl;
                nva[n].value = (uint8_t *)v;
                nva[n].valuelen = vl;
                nva[n].flags = NGHTTP3_NV_FLAG_NONE;
                n++;
            }
        }
        line = next + 2;
    }

    static uint8_t k_method[] = ":method";
    static uint8_t k_scheme[] = ":scheme";
    static uint8_t v_https[] = "https";
    static uint8_t k_authority[] = ":authority";
    static uint8_t k_path[] = ":path";

    nva[0] = (nghttp3_nv){ k_method, (uint8_t *)method, sizeof(k_method) - 1, strlen(method),
                           NGHTTP3_NV_FLAG_NONE };
    nva[1] = (nghttp3_nv){ k_scheme, v_https, sizeof(k_scheme) - 1, sizeof(v_https) - 1,
                           NGHTTP3_NV_FLAG_NONE };
    nva[2] = (nghttp3_nv){ k_authority, (uint8_t *)authority, sizeof(k_authority) - 1,
                           strlen(authority), NGHTTP3_NV_FLAG_NONE };
    nva[3] = (nghttp3_nv){ k_path, (uint8_t *)path, sizeof(k_path) - 1, strlen(path),
                           NGHTTP3_NV_FLAG_NONE };

    int64_t sid = -1;
    int rc = ngtcp2_conn_open_bidi_stream(c->qconn, &sid, NULL);
    if (rc != 0) {
        free(copy);
        return rc == NGTCP2_ERR_STREAM_ID_BLOCKED ? 0 : -1;
    }

    s->sid = sid;
    extern nghttp3_ssize h3_cli_read_data(nghttp3_conn *conn, int64_t stream_id, nghttp3_vec *vec,
                                          size_t veccnt, uint32_t *pflags, void *conn_user_data,
                                          void *stream_user_data);
    nghttp3_data_reader dr = { h3_cli_read_data };
    rc = nghttp3_conn_submit_request(c->h3conn, sid, nva, n, s->has_body ? &dr : NULL, s);
    free(copy);
    if (rc != 0) {
        ngtcp2_conn_shutdown_stream(c->qconn, 0, sid, NGHTTP3_H3_REQUEST_CANCELLED);
        s->sid = -1;
        return -1;
    }
    s->submitted = 1;
    s->conn = c;
    s->used_reused_conn = c->reused;
    c->reused = 1;
    if (c->handshake_done) {
        s->sent_0rtt = 0;
        free(s->req_head);
        s->req_head = NULL;
        s->req_head_len = 0;
    } else {
        s->sent_0rtt = 1;
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* nghttp3 client callbacks (called from owner thread; mu unlocked)    */
/* ------------------------------------------------------------------ */

nghttp3_ssize h3_cli_read_data(nghttp3_conn *conn, int64_t stream_id, nghttp3_vec *vec,
                               size_t veccnt, uint32_t *pflags, void *conn_user_data,
                               void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    h3_conn *c = (h3_conn *)conn_user_data;
    nk_h3mux_stream *s = (nk_h3mux_stream *)stream_user_data;
    if (!s || veccnt == 0)
        return NGHTTP3_ERR_CALLBACK_FAILURE;

    pthread_mutex_lock(&c->mux->mu);
    uint64_t avail = s->tx_end - s->tx_sent;
    if (avail == 0) {
        int fin = s->tx_fin;
        pthread_mutex_unlock(&c->mux->mu);
        if (fin) {
            *pflags |= NGHTTP3_DATA_FLAG_EOF;
            return 0;
        }
        return NGHTTP3_ERR_WOULDBLOCK;
    }
    size_t want = avail > 65536u ? 65536u : (size_t)avail;
    size_t pos = (size_t)(s->tx_sent % s->tx_cap);
    size_t first = s->tx_cap - pos;
    if (first > want)
        first = want;
    vec[0].base = s->tx + pos;
    vec[0].len = first;
    nghttp3_ssize nvec = 1;
    size_t total = first;
    if (want > first && veccnt >= 2) {
        vec[1].base = s->tx;
        vec[1].len = want - first;
        nvec = 2;
        total = want;
    }
    s->tx_sent += (uint64_t)total;
    if (s->tx_fin && s->tx_sent == s->tx_end)
        *pflags |= NGHTTP3_DATA_FLAG_EOF;
    pthread_mutex_unlock(&c->mux->mu);
    return nvec;
}

static int h3_cb_acked_stream_data(nghttp3_conn *conn, int64_t stream_id, uint64_t datalen,
                                   void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    h3_conn *c = (h3_conn *)conn_user_data;
    nk_h3mux_stream *s = (nk_h3mux_stream *)stream_user_data;
    if (!s || c->resetting_0rtt)
        return 0;
    pthread_mutex_lock(&c->mux->mu);
    s->tx_ack += datalen;
    pthread_cond_broadcast(&c->mux->cv);
    pthread_mutex_unlock(&c->mux->mu);
    return 0;
}

static int h3_cb_recv_header(nghttp3_conn *conn, int64_t stream_id, int32_t token,
                             nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags,
                             void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    (void)name;
    (void)flags;
    h3_conn *c = (h3_conn *)conn_user_data;
    nk_h3mux_stream *s = (nk_h3mux_stream *)stream_user_data;
    if (!s || c->resetting_0rtt)
        return 0;
    if (token == NGHTTP3_QPACK_TOKEN__STATUS) {
        nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
        int code = 0;
        for (size_t i = 0; i < v.len && v.base[i] >= '0' && v.base[i] <= '9'; i++)
            code = code * 10 + (v.base[i] - '0');
        pthread_mutex_lock(&c->mux->mu);
        s->status = code;
        pthread_mutex_unlock(&c->mux->mu);
    }
    return 0;
}

static int h3_cb_end_headers(nghttp3_conn *conn, int64_t stream_id, int fin,
                             void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    h3_conn *c = (h3_conn *)conn_user_data;
    nk_h3mux_stream *s = (nk_h3mux_stream *)stream_user_data;
    if (!s || c->resetting_0rtt)
        return 0;
    pthread_mutex_lock(&c->mux->mu);
    if (s->status >= 100 && s->status < 200) {
        /* Interim 1xx response: keep waiting for final headers */
        s->status = 0;
    } else {
        s->headers_done = 1;
        if (fin)
            s->rx_eof = 1;
        pthread_cond_broadcast(&c->mux->cv);
    }
    pthread_mutex_unlock(&c->mux->mu);
    return 0;
}

static int h3_cb_recv_data(nghttp3_conn *conn, int64_t stream_id, const uint8_t *data,
                           size_t datalen, void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    h3_conn *c = (h3_conn *)conn_user_data;
    nk_h3mux_stream *s = (nk_h3mux_stream *)stream_user_data;
    if (datalen == 0)
        return 0;
    if (!s || s->discard_body || s->caller_closed) {
        ngtcp2_conn_extend_max_stream_offset(c->qconn, stream_id, datalen);
        ngtcp2_conn_extend_max_offset(c->qconn, datalen);
        return 0;
    }
    pthread_mutex_lock(&c->mux->mu);
    if (s->rx_len + datalen > c->mux->rx_window ||
        stream_rx_grow_locked(s, s->rx_len + datalen, c->mux->rx_window) != 0) {
        stream_set_err_locked(s, "h3 stream rx overflow");
        pthread_cond_broadcast(&c->mux->cv);
        pthread_mutex_unlock(&c->mux->mu);
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    size_t tail = (s->rx_head + s->rx_len) % s->rx_cap;
    size_t first = s->rx_cap - tail;
    if (first > datalen)
        first = datalen;
    memcpy(s->rx + tail, data, first);
    if (datalen > first)
        memcpy(s->rx, data + first, datalen - first);
    s->rx_len += datalen;
    pthread_cond_broadcast(&c->mux->cv);
    pthread_mutex_unlock(&c->mux->mu);
    return 0;
}

static int h3_cb_deferred_consume(nghttp3_conn *conn, int64_t stream_id, size_t consumed,
                                  void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_user_data;
    h3_conn *c = (h3_conn *)conn_user_data;
    if (consumed > 0) {
        ngtcp2_conn_extend_max_stream_offset(c->qconn, stream_id, consumed);
        ngtcp2_conn_extend_max_offset(c->qconn, consumed);
    }
    return 0;
}

static int h3_cb_end_stream(nghttp3_conn *conn, int64_t stream_id, void *conn_user_data,
                            void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    h3_conn *c = (h3_conn *)conn_user_data;
    nk_h3mux_stream *s = (nk_h3mux_stream *)stream_user_data;
    if (!s || c->resetting_0rtt)
        return 0;
    pthread_mutex_lock(&c->mux->mu);
    s->rx_eof = 1;
    pthread_cond_broadcast(&c->mux->cv);
    pthread_mutex_unlock(&c->mux->mu);
    return 0;
}

static int h3_cb_stream_close(nghttp3_conn *conn, int64_t stream_id, uint64_t app_error_code,
                              void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_id;
    h3_conn *c = (h3_conn *)conn_user_data;
    nk_h3mux_stream *s = (nk_h3mux_stream *)stream_user_data;
    if (!s || c->resetting_0rtt)
        return 0;
    pthread_mutex_lock(&c->mux->mu);
    if (app_error_code != 0 && app_error_code != NGHTTP3_H3_NO_ERROR)
        stream_set_err_locked(s, "h3 stream reset");
    else
        s->rx_eof = 1;
    s->h3_closed = 1;
    pthread_cond_broadcast(&c->mux->cv);
    pthread_mutex_unlock(&c->mux->mu);
    return 0;
}

static int h3_cb_stop_sending(nghttp3_conn *conn, int64_t stream_id, uint64_t app_error_code,
                              void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_user_data;
    h3_conn *c = (h3_conn *)conn_user_data;
    if (ngtcp2_conn_shutdown_stream_read(c->qconn, 0, stream_id, app_error_code) != 0)
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    return 0;
}

static int h3_cb_reset_stream(nghttp3_conn *conn, int64_t stream_id, uint64_t app_error_code,
                              void *conn_user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_user_data;
    h3_conn *c = (h3_conn *)conn_user_data;
    if (ngtcp2_conn_shutdown_stream_write(c->qconn, 0, stream_id, app_error_code) != 0)
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    return 0;
}

static int h3_cb_shutdown(nghttp3_conn *conn, int64_t id, void *conn_user_data)
{
    (void)conn;
    (void)id;
    h3_conn *c = (h3_conn *)conn_user_data;
    c->dead = 1;
    return 0;
}

/* ------------------------------------------------------------------ */
/* ngtcp2 client callbacks                                             */
/* ------------------------------------------------------------------ */

#ifdef NK_TLS_OPENSSL
static pthread_once_t g_h3_ossl_once = PTHREAD_ONCE_INIT;
static void h3_init_ossl_once(void)
{
    (void)ngtcp2_crypto_ossl_init();
}

static ngtcp2_conn *ossl_get_conn(ngtcp2_crypto_conn_ref *ref)
{
    h3_conn *c = (h3_conn *)ref->user_data;
    return c ? c->qconn : NULL;
}

static int h3_ossl_new_session_cb(SSL *ssl, SSL_SESSION *session)
{
    ngtcp2_crypto_conn_ref *ref = (ngtcp2_crypto_conn_ref *)SSL_get_app_data(ssl);
    h3_conn *c = ref ? (h3_conn *)ref->user_data : NULL;
    if (!c || !session)
        return 0;
    int der_len = i2d_SSL_SESSION(session, NULL);
    if (der_len > 0 && (size_t)der_len <= NK_QUIC_0RTT_TICKET_MAX) {
        unsigned char *p = c->mux->zero_rtt.ticket;
        int n = i2d_SSL_SESSION(session, &p);
        if (n > 0) {
            c->mux->zero_rtt.ticket_len = (size_t)n;
            c->mux->zero_rtt.allow_early_data = SSL_SESSION_get_max_early_data(session) > 0 ? 1 : 0;
            NK_LOGD("h3: saved TLS 1.3 session ticket (%dB, early_data=%d)", n,
                    c->mux->zero_rtt.allow_early_data);
        }
    }
    return 0;
}
#endif

static void q_cb_rand(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx)
{
    (void)rand_ctx;
    (void)nk_rand_bytes(dest, destlen);
}

static int q_cb_new_cid(ngtcp2_conn *conn, ngtcp2_cid *cid, ngtcp2_stateless_reset_token *token,
                        size_t cidlen, void *user_data)
{
    (void)conn;
    (void)user_data;
    cid->datalen = cidlen;
    if (nk_rand_bytes(cid->data, cidlen) != 0 ||
        nk_rand_bytes(token->data, sizeof(token->data)) != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int q_setup_h3(h3_conn *c)
{
    if (c->h3conn)
        return 0;
    nghttp3_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.acked_stream_data = h3_cb_acked_stream_data;
    cbs.stream_close = h3_cb_stream_close;
    cbs.recv_data = h3_cb_recv_data;
    cbs.deferred_consume = h3_cb_deferred_consume;
    cbs.recv_header = h3_cb_recv_header;
    cbs.end_headers = h3_cb_end_headers;
    cbs.end_stream = h3_cb_end_stream;
    cbs.stop_sending = h3_cb_stop_sending;
    cbs.reset_stream = h3_cb_reset_stream;
    cbs.shutdown = h3_cb_shutdown;

    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    settings.qpack_max_dtable_capacity = 4096;
    settings.qpack_blocked_streams = 100;

    if (nghttp3_conn_client_new(&c->h3conn, &cbs, &settings, NULL, c) != 0)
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

    if (!c->brutal_active) {
        uint64_t brutal_tx = nk_hy2_negotiate_brutal_tx(
            c->mux->cc_name, c->mux->ob->hy2_up_bps, 0, 0, 0, 0);
        if (brutal_tx > 0 &&
            nk_hy2_brutal_attach(c->qconn, brutal_tx, c->mux->ob->hy2_brutal_no_loss_comp) == 0) {
            c->brutal_active = 1;
            NK_LOGI("h3: brutal CC active tx=%llu B/s", (unsigned long long)brutal_tx);
        }
    }

    c->h3_ready = 1;
    return 0;
}

static void h3_reset_0rtt_state(h3_conn *c)
{
    c->early_data = 0;
    c->early_data_rejected = 1;
    c->h3_ready = 0;
    nk_quic_0rtt_clear(&c->mux->zero_rtt);
    if (c->h3conn) {
        c->resetting_0rtt = 1;
        nghttp3_conn_del(c->h3conn);
        c->h3conn = NULL;
        c->resetting_0rtt = 0;
    }
    pthread_mutex_lock(&c->mux->mu);
    for (nk_h3mux_stream *s = c->mux->streams; s; s = s->next) {
        if (s->conn == c && s->sent_0rtt && !s->h3_closed) {
            s->submitted = 0;
            s->sent_0rtt = 0;
            s->sid = -1;
            s->tx_sent = 0;
            s->tx_ack = 0;
            s->tx_resume = 0;
            s->conn = NULL;
        }
    }
    pthread_mutex_unlock(&c->mux->mu);
}

static int q_cb_early_data_rejected(ngtcp2_conn *conn, void *user_data)
{
    (void)conn;
    h3_conn *c = (h3_conn *)user_data;
    if (!c->early_data)
        return 0;
    NK_LOGD("h3: 0-RTT rejected by server, retrying on 1-RTT");
    h3_reset_0rtt_state(c);
    return 0;
}

static int q_cb_handshake_completed(ngtcp2_conn *conn, void *user_data)
{
    h3_conn *c = (h3_conn *)user_data;
#ifdef NK_TLS_OPENSSL
    const unsigned char *alpn = NULL;
    unsigned int alpn_len = 0;
    SSL_get0_alpn_selected(c->ssl, &alpn, &alpn_len);
    if (!alpn || alpn_len != 2 || memcmp(alpn, "h3", 2) != 0) {
        snprintf(c->fail_err, sizeof(c->fail_err), "h3: server did not negotiate ALPN h3");
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    int ed_accepted = SSL_get_early_data_status(c->ssl) == SSL_EARLY_DATA_ACCEPTED;
#else
    const char *alpn = ptls_get_negotiated_protocol(c->tls.session.ptls);
    if (!alpn || strcmp(alpn, "h3") != 0) {
        snprintf(c->fail_err, sizeof(c->fail_err), "h3: server did not negotiate ALPN h3");
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    int ed_accepted = hy2_tls_early_data_accepted(&c->tls);
#endif
    if (c->early_data) {
        if (ed_accepted) {
            NK_LOGD("h3: 0-RTT accepted by server");
        } else {
            if (ngtcp2_conn_tls_early_data_rejected(conn) != 0)
                return NGTCP2_ERR_CALLBACK_FAILURE;
            if (!c->early_data_rejected)
                h3_reset_0rtt_state(c);
        }
    }
    c->handshake_done = 1;
    pthread_mutex_lock(&c->mux->mu);
    for (nk_h3mux_stream *s = c->mux->streams; s; s = s->next) {
        if (s->conn == c && s->sent_0rtt) {
            s->sent_0rtt = 0;
            free(s->req_head);
            s->req_head = NULL;
            s->req_head_len = 0;
        }
    }
    pthread_mutex_unlock(&c->mux->mu);
    if (q_setup_h3(c) != 0) {
        snprintf(c->fail_err, sizeof(c->fail_err), "h3: HTTP/3 session setup failed");
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    ngtcp2_ssize tplen = ngtcp2_conn_encode_0rtt_transport_params2(
        conn, c->mux->zero_rtt.tp, sizeof(c->mux->zero_rtt.tp));
    if (tplen > 0)
        c->mux->zero_rtt.tp_len = (size_t)tplen;
    NK_LOGD("h3: QUIC/HTTP3 connected to %s:%d", c->mux->ob->addr, c->mux->ob->port);
    return 0;
}

static int q_cb_recv_stream_data(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                                 uint64_t offset, const uint8_t *data, size_t datalen,
                                 void *user_data, void *stream_user_data)
{
    (void)offset;
    (void)stream_user_data;
    h3_conn *c = (h3_conn *)user_data;
    if (!c->h3conn) {
        if (datalen > 0) {
            ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
            ngtcp2_conn_extend_max_offset(conn, datalen);
        }
        return 0;
    }
    int fin = (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0;
    nghttp3_ssize nconsumed = nghttp3_conn_read_stream2(c->h3conn, stream_id, data, datalen, fin,
                                                        h3_now_ns());
    if (nconsumed < 0) {
        NK_LOGD("h3: read_stream err=%s", nghttp3_strerror((int)nconsumed));
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (nconsumed > 0) {
        ngtcp2_conn_extend_max_stream_offset(conn, stream_id, (size_t)nconsumed);
        ngtcp2_conn_extend_max_offset(conn, (size_t)nconsumed);
    }
    return 0;
}

static int q_cb_acked_stream_data(ngtcp2_conn *conn, int64_t stream_id, uint64_t offset,
                                  uint64_t datalen, void *user_data, void *stream_user_data)
{
    (void)conn;
    (void)offset;
    (void)stream_user_data;
    h3_conn *c = (h3_conn *)user_data;
    if (c->h3conn) {
        int rv = nghttp3_conn_add_ack_offset(c->h3conn, stream_id, datalen);
        if (rv != 0) {
            NK_LOGD("h3: add_ack_offset sid=%lld err=%s", (long long)stream_id,
                    nghttp3_strerror(rv));
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

static int q_cb_stream_close(ngtcp2_conn *conn, uint32_t flags, int64_t stream_id,
                             uint64_t app_error_code, void *user_data, void *stream_user_data)
{
    (void)conn;
    (void)stream_user_data;
    h3_conn *c = (h3_conn *)user_data;
    if (!(flags & NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET))
        app_error_code = NGHTTP3_H3_NO_ERROR;
    if (c->h3conn) {
        int rv = nghttp3_conn_close_stream(c->h3conn, stream_id, app_error_code);
        if (rv != 0 && rv != NGHTTP3_ERR_STREAM_NOT_FOUND) {
            NK_LOGD("h3: close_stream sid=%lld err=%s", (long long)stream_id,
                    nghttp3_strerror(rv));
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

static int q_cb_stream_reset(ngtcp2_conn *conn, int64_t stream_id, uint64_t final_size,
                             uint64_t app_error_code, void *user_data, void *stream_user_data)
{
    (void)conn;
    (void)final_size;
    (void)app_error_code;
    (void)stream_user_data;
    h3_conn *c = (h3_conn *)user_data;
    if (c->h3conn) {
        int rv = nghttp3_conn_shutdown_stream_read(c->h3conn, stream_id);
        if (rv != 0) {
            NK_LOGD("h3: shutdown_stream_read sid=%lld err=%s", (long long)stream_id,
                    nghttp3_strerror(rv));
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

static int q_cb_stream_stop_sending(ngtcp2_conn *conn, int64_t stream_id, uint64_t app_error_code,
                                    void *user_data, void *stream_user_data)
{
    (void)conn;
    (void)app_error_code;
    (void)stream_user_data;
    h3_conn *c = (h3_conn *)user_data;
    if (c->h3conn)
        nghttp3_conn_shutdown_stream_write(c->h3conn, stream_id);
    return 0;
}

static int q_cb_extend_max_stream_data(ngtcp2_conn *conn, int64_t stream_id, uint64_t max_data,
                                       void *user_data, void *stream_user_data)
{
    (void)conn;
    (void)max_data;
    (void)stream_user_data;
    h3_conn *c = (h3_conn *)user_data;
    if (c->h3conn) {
        int rv = nghttp3_conn_unblock_stream(c->h3conn, stream_id);
        if (rv != 0) {
            NK_LOGD("h3: unblock_stream sid=%lld err=%s", (long long)stream_id,
                    nghttp3_strerror(rv));
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Connection open / destroy / RX / TX                                 */
/* ------------------------------------------------------------------ */

static void h3_conn_destroy(h3_conn *c)
{
    if (!c)
        return;
    if (c->h3conn) {
        nghttp3_conn_del(c->h3conn);
        c->h3conn = NULL;
    }
    if (c->qconn) {
        ngtcp2_conn_del(c->qconn);
        c->qconn = NULL;
    }
#ifdef NK_TLS_OPENSSL
    if (c->ssl) {
        SSL_set_app_data(c->ssl, NULL);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->ossl_ctx) {
        ngtcp2_crypto_ossl_ctx_del(c->ossl_ctx);
        c->ossl_ctx = NULL;
    }
    if (c->ssl_ctx) {
        SSL_CTX_free(c->ssl_ctx);
        c->ssl_ctx = NULL;
    }
#else
    hy2_tls_dispose(&c->tls);
#endif
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    free(c);
}

static h3_conn *h3_conn_open(nk_h3mux *m, char *err, size_t errlen)
{
    h3_conn *c = (h3_conn *)calloc(1, sizeof(*c));
    if (!c) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    c->mux = m;
    c->fd = nk_udp_connect(m->ob->addr, m->ob->port);
    if (c->fd < 0) {
        snprintf(err, errlen, "h3: UDP connect %s:%d failed", m->ob->addr, m->ob->port);
        free(c);
        return NULL;
    }
    (void)setsockopt(c->fd, SOL_SOCKET, SO_RCVBUF, &m->udp_sockbuf, sizeof(m->udp_sockbuf));
    (void)setsockopt(c->fd, SOL_SOCKET, SO_SNDBUF, &m->udp_sockbuf, sizeof(m->udp_sockbuf));
#ifdef H3_HAS_MMSG
    const char *gro = getenv("NEKOCORE_UDP_GRO");
    if (!m->mask && gro && !strcmp(gro, "1")) {
        int one = 1;
        if (setsockopt(c->fd, IPPROTO_UDP, H3_UDP_GRO, &one, sizeof(one)) == 0)
            c->gro = 1;
    }
#endif
    socklen_t llen = sizeof(c->local), rlen = sizeof(c->remote);
    if (getsockname(c->fd, (struct sockaddr *)&c->local, &llen) != 0 ||
        getpeername(c->fd, (struct sockaddr *)&c->remote, &rlen) != 0) {
        snprintf(err, errlen, "h3: getsockname/getpeername failed");
        h3_conn_destroy(c);
        return NULL;
    }
    c->path.local.addr = (struct sockaddr *)&c->local;
    c->path.local.addrlen = llen;
    c->path.remote.addr = (struct sockaddr *)&c->remote;
    c->path.remote.addrlen = rlen;

    if (m->mask)
        nk_udpmask_send_noise(m->mask, c->fd);

    ngtcp2_callbacks callbacks;
    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.client_initial = ngtcp2_crypto_client_initial_cb;
    callbacks.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.encrypt = ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt = ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask = ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_retry = ngtcp2_crypto_recv_retry_cb;
    callbacks.rand = q_cb_rand;
    callbacks.update_key = ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.version_negotiation = ngtcp2_crypto_version_negotiation_cb;
    callbacks.get_new_connection_id2 = q_cb_new_cid;
    callbacks.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    callbacks.handshake_completed = q_cb_handshake_completed;
    callbacks.tls_early_data_rejected = q_cb_early_data_rejected;
    callbacks.recv_stream_data = q_cb_recv_stream_data;
    callbacks.acked_stream_data_offset = q_cb_acked_stream_data;
    callbacks.stream_close = q_cb_stream_close;
    callbacks.stream_reset = q_cb_stream_reset;
    callbacks.stream_stop_sending = q_cb_stream_stop_sending;
    callbacks.extend_max_stream_data = q_cb_extend_max_stream_data;

    ngtcp2_cid dcid = { .datalen = 16 }, scid = { .datalen = 8 };
    if (nk_rand_bytes(dcid.data, dcid.datalen) != 0 ||
        nk_rand_bytes(scid.data, scid.datalen) != 0) {
        snprintf(err, errlen, "h3: RNG failure");
        h3_conn_destroy(c);
        return NULL;
    }

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = h3_now_ns();
    settings.handshake_timeout = H3_HS_TIMEOUT;
    settings.cc_algo = (ngtcp2_cc_algo)m->cc_algo;
    size_t mask_oh = nk_udpmask_overhead(m->mask);
    size_t tx_mtu = H3_QUIC_TX_MTU > mask_oh + 1200 ? H3_QUIC_TX_MTU - mask_oh : 1200;
    size_t rx_mtu = H3_QUIC_MAX_PKT > mask_oh + 1200 ? H3_QUIC_MAX_PKT - mask_oh : 1200;
    settings.max_tx_udp_payload_size = tx_mtu;
    settings.no_pmtud = 0;
    c->handshake_deadline = settings.initial_ts + H3_HS_TIMEOUT + 2ULL * NGTCP2_SECONDS;

    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_streams_uni = 3;
    params.initial_max_stream_data_uni = 65536;
    params.initial_max_stream_data_bidi_local = m->rx_window;
    params.initial_max_data = m->conn_window;
    params.max_udp_payload_size = rx_mtu;
    params.max_idle_timeout = h3_idle_timeout_ns();

    int rc = ngtcp2_conn_client_new(&c->qconn, &dcid, &scid, &c->path, NGTCP2_PROTO_VER_V1,
                                    &callbacks, &settings, &params, NULL, c);
    if (rc != 0) {
        snprintf(err, errlen, "h3: ngtcp2_conn_client_new: %s", ngtcp2_strerror(rc));
        h3_conn_destroy(c);
        return NULL;
    }

    const char *sni = m->sni_buf[0] ? m->sni_buf : m->ob->addr;
#ifdef NK_TLS_OPENSSL
    pthread_once(&g_h3_ossl_once, h3_init_ossl_once);
    c->ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!c->ssl_ctx) {
        snprintf(err, errlen, "h3: OpenSSL QUIC context setup failed");
        h3_conn_destroy(c);
        return NULL;
    }
    SSL_CTX_set_min_proto_version(c->ssl_ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(c->ssl_ctx, TLS1_3_VERSION);
    const char *cs = nk_prefer_aes()
                         ? "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384"
                         : "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384";
    (void)SSL_CTX_set_ciphersuites(c->ssl_ctx, cs);
    if (m->tls.verify) {
        if (m->ca_buf[0]) {
            if (SSL_CTX_load_verify_locations(c->ssl_ctx, m->ca_buf, NULL) != 1) {
                snprintf(err, errlen, "h3: failed to load CA file");
                h3_conn_destroy(c);
                return NULL;
            }
        } else {
            (void)SSL_CTX_set_default_verify_paths(c->ssl_ctx);
        }
        SSL_CTX_set_verify(c->ssl_ctx, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_CTX_set_verify(c->ssl_ctx, SSL_VERIFY_NONE, NULL);
    }
    SSL_CTX_set_session_cache_mode(c->ssl_ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
    SSL_CTX_sess_set_new_cb(c->ssl_ctx, h3_ossl_new_session_cb);
    c->ssl = SSL_new(c->ssl_ctx);
    if (!c->ssl || ngtcp2_crypto_ossl_configure_client_session(c->ssl) != 0 ||
        ngtcp2_crypto_ossl_ctx_new(&c->ossl_ctx, c->ssl) != 0) {
        snprintf(err, errlen, "h3: OpenSSL QUIC session setup failed");
        h3_conn_destroy(c);
        return NULL;
    }
    SSL_set_connect_state(c->ssl);
    if (sni && *sni) {
        (void)SSL_set_tlsext_host_name(c->ssl, sni);
        if (m->tls.verify)
            (void)SSL_set1_host(c->ssl, sni);
    }
    static const uint8_t alpn_h3[] = { 2, 'h', '3' };
    (void)SSL_set_alpn_protos(c->ssl, alpn_h3, sizeof(alpn_h3));
    if (m->zero_rtt.ticket_len > 0 && m->zero_rtt.ticket_len <= NK_QUIC_0RTT_TICKET_MAX) {
        const unsigned char *p = m->zero_rtt.ticket;
        SSL_SESSION *sess = d2i_SSL_SESSION(NULL, &p, (long)m->zero_rtt.ticket_len);
        if (sess) {
            if (SSL_set_session(c->ssl, sess) == 1 && nk_quic_0rtt_ready(&m->zero_rtt) &&
                SSL_SESSION_get_max_early_data(sess) > 0) {
                SSL_set_quic_tls_early_data_enabled(c->ssl, 1);
                c->early_data = 1;
            }
            SSL_SESSION_free(sess);
        }
    }
    c->conn_ref.get_conn = ossl_get_conn;
    c->conn_ref.user_data = c;
    SSL_set_app_data(c->ssl, &c->conn_ref);
    ngtcp2_conn_set_tls_native_handle(c->qconn, c->ossl_ctx);
#else
    if (hy2_tls_start_0rtt(&c->tls, c->qconn, sni, m->ca_buf[0] ? m->ca_buf : NULL,
                           m->tls.verify, &m->zero_rtt, &c->early_data) != 0) {
        snprintf(err, errlen, "h3: TLS context setup failed");
        h3_conn_destroy(c);
        return NULL;
    }
#endif
    if (c->early_data) {
        if (ngtcp2_conn_decode_and_set_0rtt_transport_params(
                c->qconn, m->zero_rtt.tp, m->zero_rtt.tp_len) == 0 &&
            q_setup_h3(c) == 0) {
            NK_LOGD("h3: attempting QUIC 0-RTT to %s:%d", m->ob->addr, m->ob->port);
        } else {
            c->early_data = 0;
#ifdef NK_TLS_OPENSSL
            SSL_set_quic_tls_early_data_enabled(c->ssl, 0);
#endif
        }
    }
    return c;
}

static void h3_flush_tx(h3_conn *c, struct iovec *iov, unsigned count)
{
#ifdef H3_HAS_MMSG
    struct mmsghdr msgs[H3_BATCH_MAX];
    memset(msgs, 0, sizeof(msgs));
    for (unsigned i = 0; i < count; i++) {
        msgs[i].msg_hdr.msg_iov = &iov[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }
#endif
    for (unsigned i = 0; i < count;) {
#ifdef H3_HAS_MMSG
        if (!c->mux->no_gso && i + 1 < count && iov[i].iov_len == iov[i + 1].iov_len &&
            iov[i].iov_len > 0 && iov[i].iov_len <= 65535) {
            unsigned end = i + 2;
            while (end < count && iov[end].iov_len == iov[i].iov_len)
                end++;
            uint16_t seg = (uint16_t)iov[i].iov_len;
            union {
                struct cmsghdr align;
                uint8_t bytes[CMSG_SPACE(sizeof(seg))];
            } ctrl;
            memset(&ctrl, 0, sizeof(ctrl));
            struct msghdr mh;
            memset(&mh, 0, sizeof(mh));
            mh.msg_iov = &iov[i];
            mh.msg_iovlen = end - i;
            mh.msg_control = ctrl.bytes;
            mh.msg_controllen = sizeof(ctrl.bytes);
            struct cmsghdr *ch = CMSG_FIRSTHDR(&mh);
            ch->cmsg_level = IPPROTO_UDP;
            ch->cmsg_type = H3_UDP_SEGMENT;
            ch->cmsg_len = CMSG_LEN(sizeof(seg));
            memcpy(CMSG_DATA(ch), &seg, sizeof(seg));
            if (sendmsg(c->fd, &mh, NK_MSG_NOSIGNAL | MSG_DONTWAIT) >= 0) {
                i = end;
                continue;
            }
            if (errno == EINVAL || errno == ENOPROTOOPT || errno == EOPNOTSUPP || errno == EIO)
                c->mux->no_gso = 1;
        }
        if (!c->mux->no_mmsg && count - i > 1) {
            int n = sendmmsg(c->fd, msgs + i, count - i, NK_MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n > 0) {
                i += (unsigned)n;
                continue;
            }
            if (errno == ENOSYS || errno == EPERM)
                c->mux->no_mmsg = 1;
        }
#endif
        ssize_t n = send(c->fd, iov[i].iov_base, iov[i].iov_len, NK_MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EMSGSIZE &&
            errno != ENOBUFS) {
            c->dead = 1;
            return;
        }
        i++;
    }
}

static void h3_write_packets(h3_conn *c, uint64_t ts)
{
    size_t mask_oh = nk_udpmask_overhead(c->mux->mask);
    size_t max_pkt = ngtcp2_conn_get_max_tx_udp_payload_size(c->qconn);
    size_t limit = H3_QUIC_MAX_PKT > mask_oh ? H3_QUIC_MAX_PKT - mask_oh : H3_QUIC_TX_MTU;
    if (!max_pkt || max_pkt > limit)
        max_pkt = H3_QUIC_TX_MTU > mask_oh + 1200 ? H3_QUIC_TX_MTU - mask_oh : 1200;

    uint8_t wire_bufs[H3_BATCH_MAX][H3_WIRE_MAX];
    uint8_t qpkt[H3_QUIC_MAX_PKT];
    struct iovec iov[H3_BATCH_MAX];
    unsigned count = 0;

    size_t quantum = ngtcp2_conn_get_send_quantum2(c->qconn);
    size_t burst_bytes = 0;

    for (int budget = 0; budget < 128 && !c->dead; budget++) {
        if (c->brutal_active && burst_bytes >= quantum)
            break;

        uint8_t *dst = c->mux->mask ? qpkt : wire_bufs[count];
        ngtcp2_ssize nwrite = 0;

        for (;;) {
            nghttp3_vec hvec[8];
            int64_t sid = -1;
            int fin = 0;
            nghttp3_ssize svccnt = 0;
            if (c->h3conn && c->h3_ready) {
                svccnt = nghttp3_conn_writev_stream(c->h3conn, &sid, &fin, hvec, 8);
                if (svccnt < 0) {
                    NK_LOGD("h3: writev_stream err=%s", nghttp3_strerror((int)svccnt));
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
            nwrite = ngtcp2_conn_writev_stream(c->qconn, NULL, NULL, dst, max_pkt, &wdatalen,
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
                NK_LOGD("h3: ngtcp2_conn_writev_stream err=%s", ngtcp2_strerror((int)nwrite));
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
        if (c->mux->mask) {
            ssize_t enc = nk_udpmask_encode(c->mux->mask, qpkt, wlen, wire_bufs[count], H3_WIRE_MAX);
            if (enc <= 0) {
                c->dead = 1;
                break;
            }
            wlen = (size_t)enc;
        }
        iov[count].iov_base = wire_bufs[count];
        iov[count].iov_len = wlen;
        count++;
        if (count == H3_BATCH_MAX) {
            h3_flush_tx(c, iov, count);
            count = 0;
        }
    }

    if (count > 0 && !c->dead)
        h3_flush_tx(c, iov, count);
    if (!c->dead)
        ngtcp2_conn_update_pkt_tx_time(c->qconn, ts);
}

static void h3_handle_rx_pkt(h3_conn *c, const uint8_t *wire, size_t wlen, uint64_t ts)
{
    uint8_t dec[H3_WIRE_MAX];
    const uint8_t *pkt = wire;
    size_t plen = wlen;
    if (c->mux->mask) {
        ssize_t n = nk_udpmask_decode(c->mux->mask, wire, wlen, dec, sizeof(dec));
        if (n <= 0)
            return;
        pkt = dec;
        plen = (size_t)n;
    }
    ngtcp2_pkt_info pi;
    memset(&pi, 0, sizeof(pi));
    int rc = ngtcp2_conn_read_pkt(c->qconn, &c->path, &pi, pkt, plen, ts);
    if (rc != 0) {
        if (!c->fail_err[0])
            snprintf(c->fail_err, sizeof(c->fail_err), "h3: QUIC read %s", ngtcp2_strerror(rc));
        c->dead = 1;
    }
}

static void h3_read_packets(h3_conn *c, uint64_t ts)
{
#ifdef H3_HAS_MMSG
    if (c->gro) {
        uint8_t gbuf[H3_GRO_BUF_SZ];
        for (int r = 0; r < 16 && !c->dead; r++) {
            union {
                struct cmsghdr align;
                uint8_t bytes[CMSG_SPACE(sizeof(int))];
            } ctrl;
            struct iovec iov = { gbuf, sizeof(gbuf) };
            struct msghdr mh;
            memset(&mh, 0, sizeof(mh));
            mh.msg_iov = &iov;
            mh.msg_iovlen = 1;
            mh.msg_control = ctrl.bytes;
            mh.msg_controllen = sizeof(ctrl.bytes);
            ssize_t n = recvmsg(c->fd, &mh, MSG_DONTWAIT);
            if (n <= 0)
                break;
            if (mh.msg_flags & (MSG_TRUNC | MSG_CTRUNC))
                continue;
            int seg = (int)n;
            for (struct cmsghdr *ch = CMSG_FIRSTHDR(&mh); ch; ch = CMSG_NXTHDR(&mh, ch)) {
                if (ch->cmsg_level == IPPROTO_UDP && ch->cmsg_type == H3_UDP_GRO &&
                    ch->cmsg_len >= CMSG_LEN(sizeof(seg)))
                    memcpy(&seg, CMSG_DATA(ch), sizeof(seg));
            }
            if (seg <= 0 || seg > H3_WIRE_MAX)
                continue;
            for (ssize_t off = 0; off < n && !c->dead; off += seg) {
                size_t chunk = (size_t)(n - off < seg ? n - off : seg);
                h3_handle_rx_pkt(c, gbuf + off, chunk, ts);
            }
        }
        return;
    }
    if (!c->mux->no_mmsg) {
        uint8_t rbufs[H3_BATCH_MAX][H3_WIRE_MAX];
        struct iovec iov[H3_BATCH_MAX];
        struct mmsghdr msgs[H3_BATCH_MAX];
        for (int round = 0; round < 8 && !c->dead; round++) {
            memset(msgs, 0, sizeof(msgs));
            for (unsigned k = 0; k < H3_BATCH_MAX; k++) {
                iov[k].iov_base = rbufs[k];
                iov[k].iov_len = H3_WIRE_MAX;
                msgs[k].msg_hdr.msg_iov = &iov[k];
                msgs[k].msg_hdr.msg_iovlen = 1;
            }
            int got = recvmmsg(c->fd, msgs, H3_BATCH_MAX, MSG_DONTWAIT, NULL);
            if (got < 0) {
                if (errno == ENOSYS || errno == EPERM)
                    c->mux->no_mmsg = 1;
                break;
            }
            if (got == 0)
                break;
            for (int k = 0; k < got && !c->dead; k++) {
                if (!(msgs[k].msg_hdr.msg_flags & MSG_TRUNC))
                    h3_handle_rx_pkt(c, rbufs[k], msgs[k].msg_len, ts);
            }
            if (got < H3_BATCH_MAX)
                break;
        }
        return;
    }
#endif
    uint8_t buf[H3_WIRE_MAX];
    for (int i = 0; i < 64 && !c->dead; i++) {
        ssize_t n = recv(c->fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n <= 0)
            break;
        h3_handle_rx_pkt(c, buf, (size_t)n, ts);
    }
}

/* Fail and detach all streams associated with a dead connection. */
static void fail_conn_streams(nk_h3mux *m, h3_conn *dead_c, const char *reason)
{
    pthread_mutex_lock(&m->mu);
    for (nk_h3mux_stream *s = m->streams; s; s = s->next) {
        if (s->conn == dead_c || (!s->submitted && !s->h3_closed)) {
            stream_set_err_locked(s, reason && *reason ? reason : "h3 connection closed");
            s->h3_closed = 1;
            s->conn = NULL;
        }
    }
    pthread_cond_broadcast(&m->cv);
    pthread_mutex_unlock(&m->mu);
}

static void reap_closed_streams(nk_h3mux *m)
{
    nk_h3mux_stream *to_free = NULL;
    pthread_mutex_lock(&m->mu);
    nk_h3mux_stream **pp = &m->streams;
    while (*pp) {
        nk_h3mux_stream *s = *pp;
        if (s->caller_closed && s->h3_closed) {
            *pp = s->next;
            s->next = to_free;
            to_free = s;
        } else {
            pp = &s->next;
        }
    }
    pthread_mutex_unlock(&m->mu);
    while (to_free) {
        nk_h3mux_stream *nxt = to_free->next;
        stream_free_unlocked(to_free);
        to_free = nxt;
    }
}

static void h3_service_streams(nk_h3mux *m, h3_conn *c)
{
    if (!c || c->dead || !c->h3_ready || !c->h3conn)
        return;
    pthread_mutex_lock(&m->mu);
    for (nk_h3mux_stream *s = m->streams; s && !c->dead; s = s->next) {
        if (s->h3_closed)
            continue;
        if (s->abort_req || s->caller_closed) {
            if (s->submitted && s->sid >= 0) {
                int64_t sid = s->sid;
                uint64_t aerr = (s->headers_done && s->rx_eof)
                                    ? NGHTTP3_H3_NO_ERROR
                                    : NGHTTP3_H3_REQUEST_CANCELLED;
                pthread_mutex_unlock(&m->mu);
                (void)nghttp3_conn_set_stream_user_data(c->h3conn, sid, NULL);
                ngtcp2_conn_shutdown_stream(c->qconn, 0, sid, aerr);
                (void)nghttp3_conn_close_stream(c->h3conn, sid, aerr);
                pthread_mutex_lock(&m->mu);
            }
            s->h3_closed = 1;
            stream_set_err_locked(s, "h3 stream aborted");
            pthread_cond_broadcast(&m->cv);
            continue;
        }
        if (!s->submitted) {
            pthread_mutex_unlock(&m->mu);
            int rc = submit_h3_request(c, s);
            pthread_mutex_lock(&m->mu);
            if (rc < 0) {
                stream_set_err_locked(s, "h3 submit request failed");
                s->h3_closed = 1;
                pthread_cond_broadcast(&m->cv);
            }
            continue;
        }
        if (s->tx_resume && s->sid >= 0) {
            s->tx_resume = 0;
            int64_t sid = s->sid;
            pthread_mutex_unlock(&m->mu);
            (void)nghttp3_conn_resume_stream(c->h3conn, sid);
            pthread_mutex_lock(&m->mu);
        }
        if (s->rx_consumed_pending > 0 && s->sid >= 0) {
            size_t n = s->rx_consumed_pending;
            s->rx_consumed_pending = 0;
            int64_t sid = s->sid;
            pthread_mutex_unlock(&m->mu);
            ngtcp2_conn_extend_max_stream_offset(c->qconn, sid, n);
            ngtcp2_conn_extend_max_offset(c->qconn, n);
            pthread_mutex_lock(&m->mu);
        }
    }
    pthread_mutex_unlock(&m->mu);
}

static void *h3_worker(void *arg)
{
    nk_h3mux *m = (nk_h3mux *)arg;

    for (;;) {
        reap_closed_streams(m);

        pthread_mutex_lock(&m->mu);
        int stopping = m->stop;
        int has_pending = 0;
        for (nk_h3mux_stream *s = m->streams; s; s = s->next) {
            if (!s->submitted && !s->h3_closed && !s->caller_closed && !s->abort_req) {
                has_pending = 1;
                break;
            }
        }
        pthread_mutex_unlock(&m->mu);

        if (stopping)
            break;

        /* Open a fresh QUIC/H3 connection lazily when streams are waiting */
        if (!m->active && has_pending) {
            char derr[128] = { 0 };
            m->active = h3_conn_open(m, derr, sizeof(derr));
            if (!m->active) {
                fail_conn_streams(m, NULL, derr);
                continue;
            }
            /* Submit queued streams immediately when 0-RTT is enabled so Initial + 0-RTT coalesce */
            if (m->active->h3_ready && m->active->h3conn)
                h3_service_streams(m, m->active);
            /* Kick off Initial (+ 0-RTT) flight immediately */
            h3_write_packets(m->active, h3_now_ns());
        }

        h3_conn *c = m->active;
        struct pollfd pfds[2];
        pfds[0].fd = m->wake[0];
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        nfds_t nfds = 1;
        int timeout_ms = 500;
        uint64_t wait_ns = 500ULL * NGTCP2_MILLISECONDS;

        if (c && !c->dead) {
            pfds[1].fd = c->fd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nfds = 2;

            uint64_t ts = h3_now_ns();
            uint64_t due = ngtcp2_conn_get_expiry2(c->qconn);
            if (!c->handshake_done && c->handshake_deadline < due)
                due = c->handshake_deadline;
            if (due <= ts) {
                timeout_ms = 0;
                wait_ns = 0;
            } else {
                uint64_t diff = due - ts;
                if (diff < wait_ns) {
                    wait_ns = diff;
                    timeout_ms = (int)((diff + NGTCP2_MILLISECONDS - 1) / NGTCP2_MILLISECONDS);
                }
            }
        }

        int pr;
#ifdef H3_HAS_MMSG
        if (c && c->brutal_active && wait_ns > 0 && wait_ns < 5ULL * NGTCP2_MILLISECONDS) {
            struct timespec pts = {
                .tv_sec = (time_t)(wait_ns / NGTCP2_SECONDS),
                .tv_nsec = (long)(wait_ns % NGTCP2_SECONDS),
            };
            pr = ppoll(pfds, nfds, &pts, NULL);
        } else
#endif
        {
            (void)wait_ns;
            pr = poll(pfds, nfds, timeout_ms);
        }
        if (pr < 0 && errno == EINTR)
            continue;

        if (pr > 0 && (pfds[0].revents & POLLIN)) {
            uint8_t drain[64];
            while (read(m->wake[0], drain, sizeof(drain)) > 0)
                ;
        }

        if (!c)
            continue;

        uint64_t ts = h3_now_ns();
        if (pr > 0 && nfds == 2 && (pfds[1].revents & (POLLIN | POLLERR | POLLHUP))) {
            if (pfds[1].revents & (POLLERR | POLLHUP)) {
                int so_err = 0;
                socklen_t sl = sizeof(so_err);
                (void)getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &so_err, &sl);
                if (so_err != 0) {
                    snprintf(c->fail_err, sizeof(c->fail_err), "h3: UDP error (%s)",
                             strerror(so_err));
                    c->dead = 1;
                }
            }
            if (!c->dead)
                h3_read_packets(c, ts);
        }

        if (!c->dead && !c->handshake_done && ts >= c->handshake_deadline) {
            snprintf(c->fail_err, sizeof(c->fail_err), "h3: handshake timed out");
            c->dead = 1;
        }
        if (!c->dead && ngtcp2_conn_get_expiry2(c->qconn) <= ts) {
            int rc = ngtcp2_conn_handle_expiry(c->qconn, ts);
            if (rc != 0) {
                if (!c->fail_err[0])
                    snprintf(c->fail_err, sizeof(c->fail_err), "h3: %s", ngtcp2_strerror(rc));
                c->dead = 1;
            }
        }

        /* Service pending stream submits, TX resumes, RX flow control grants, and aborts */
        h3_service_streams(m, c);

        if (!c->dead)
            h3_write_packets(c, ts);

        if (c->dead) {
            char reason[128];
            snprintf(reason, sizeof(reason), "%s",
                     c->fail_err[0] ? c->fail_err : "h3 connection closed");
            m->active = NULL;
            h3_conn_destroy(c);
            fail_conn_streams(m, c, reason);
        }
    }

    if (m->active) {
        h3_conn *c = m->active;
        m->active = NULL;
        h3_conn_destroy(c);
        fail_conn_streams(m, c, "h3 mux stopped");
    } else {
        fail_conn_streams(m, NULL, "h3 mux stopped");
    }
    reap_closed_streams(m);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

nk_h3mux *nk_h3mux_new(const nk_outbound *ob, const nk_tls_cfg *tls, int max_conns)
{
    if (!ob)
        return NULL;
    nk_h3mux *m = (nk_h3mux *)calloc(1, sizeof(*m));
    if (!m)
        return NULL;
    m->ob = ob;
    m->wake[0] = m->wake[1] = -1;
    if (tls) {
        m->tls = *tls;
        if (tls->sni && *tls->sni) {
            snprintf(m->sni_buf, sizeof(m->sni_buf), "%s", tls->sni);
            m->tls.sni = m->sni_buf;
        }
        if (tls->ca_file && *tls->ca_file) {
            snprintf(m->ca_buf, sizeof(m->ca_buf), "%s", tls->ca_file);
            m->tls.ca_file = m->ca_buf;
        }
    } else {
        m->tls.verify = 1;
    }
    if (!m->sni_buf[0] && ob->sni && *ob->sni) {
        snprintf(m->sni_buf, sizeof(m->sni_buf), "%s", ob->sni);
        m->tls.sni = m->sni_buf;
    }
    m->cc_name = ob->hy2_congestion;
    m->cc_algo = h3_parse_cc(m->cc_name);

    if (ob->nudp_masks > 0) {
        m->mask = nk_udpmask_new(ob->udp_masks, ob->nudp_masks);
        if (!m->mask) {
            free(m);
            return NULL;
        }
        m->no_gso = 1;
    }

    int low_mem = max_conns > 0 && max_conns <= 16;
    m->rx_window = low_mem ? (64u * 1024u) : (2u * 1024u * 1024u);
    m->tx_window = low_mem ? (64u * 1024u) : (256u * 1024u);
    m->conn_window = low_mem ? (512u * 1024u) : (8u * 1024u * 1024u);
    m->udp_sockbuf = low_mem ? (256u * 1024u) : (4u * 1024u * 1024u);

    if (pipe(m->wake) != 0) {
        nk_udpmask_free(m->mask);
        free(m);
        return NULL;
    }
    (void)nk_set_nonblock(m->wake[0], 1);
    (void)nk_set_nonblock(m->wake[1], 1);

    pthread_mutex_init(&m->mu, NULL);
    pthread_cond_init(&m->cv, NULL);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, H3_STACK_SIZE);
    int rc = pthread_create(&m->thread, &attr, h3_worker, m);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        pthread_cond_destroy(&m->cv);
        pthread_mutex_destroy(&m->mu);
        close(m->wake[0]);
        close(m->wake[1]);
        nk_udpmask_free(m->mask);
        free(m);
        return NULL;
    }
    m->thread_started = 1;
    return m;
}

void nk_h3mux_stop(nk_h3mux *m)
{
    if (!m)
        return;
    pthread_mutex_lock(&m->mu);
    m->stop = 1;
    pthread_cond_broadcast(&m->cv);
    pthread_mutex_unlock(&m->mu);
    h3_wake(m);
}

void nk_h3mux_free(nk_h3mux *m)
{
    if (!m)
        return;
    nk_h3mux_stop(m);
    if (m->thread_started) {
        pthread_join(m->thread, NULL);
        m->thread_started = 0;
    }
    while (m->streams) {
        nk_h3mux_stream *nxt = m->streams->next;
        stream_free_unlocked(m->streams);
        m->streams = nxt;
    }
    pthread_cond_destroy(&m->cv);
    pthread_mutex_destroy(&m->mu);
    if (m->wake[0] >= 0)
        close(m->wake[0]);
    if (m->wake[1] >= 0)
        close(m->wake[1]);
    nk_udpmask_free(m->mask);
    nk_quic_0rtt_clear(&m->zero_rtt);
    free(m);
}

nk_h3mux_stream *nk_h3mux_open_head(nk_h3mux *m, const char *head, size_t head_len,
                                    int has_body, int discard_body, char *err, size_t errlen)
{
    if (!m || !head || head_len == 0) {
        snprintf(err, errlen, "h3: invalid stream open arguments");
        return NULL;
    }
    nk_h3mux_stream *s = (nk_h3mux_stream *)calloc(1, sizeof(*s));
    if (!s) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    s->mux = m;
    s->sid = -1;
    s->has_body = has_body ? 1 : 0;
    s->discard_body = discard_body ? 1 : 0;
    s->req_head = (char *)malloc(head_len + 1);
    if (!s->req_head) {
        free(s);
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    memcpy(s->req_head, head, head_len);
    s->req_head[head_len] = '\0';
    s->req_head_len = head_len;

    if (has_body) {
        s->tx_cap = m->tx_window;
        s->tx = (uint8_t *)malloc(s->tx_cap);
        if (!s->tx) {
            free(s->req_head);
            free(s);
            snprintf(err, errlen, "out of memory");
            return NULL;
        }
    }

    pthread_mutex_lock(&m->mu);
    if (m->stop) {
        pthread_mutex_unlock(&m->mu);
        stream_free_unlocked(s);
        snprintf(err, errlen, "h3: mux stopped");
        return NULL;
    }
    s->next = m->streams;
    m->streams = s;
    pthread_mutex_unlock(&m->mu);

    h3_wake(m);
    return s;
}

int nk_h3mux_wait_headers(nk_h3mux_stream *s, char *err, size_t errlen)
{
    if (!s)
        return -1;
    nk_h3mux *m = s->mux;
    pthread_mutex_lock(&m->mu);
    while (!s->headers_done && !s->rx_err && !s->rx_eof && !m->stop)
        pthread_cond_wait(&m->cv, &m->mu);
    int ok = s->headers_done && !s->rx_err;
    int status = s->status;
    char emsg[128];
    snprintf(emsg, sizeof(emsg), "%s", s->err_msg);
    pthread_mutex_unlock(&m->mu);

    if (!ok) {
        snprintf(err, errlen, "%s", emsg[0] ? emsg : "h3: stream closed before response headers");
        return -1;
    }
    if (status < 200 || status >= 300) {
        snprintf(err, errlen, "h3: HTTP %d", status);
        return -1;
    }
    return 0;
}

int nk_h3mux_stream_retryable(const nk_h3mux_stream *s)
{
    if (!s)
        return 0;
    return s->used_reused_conn && !s->headers_done;
}

int nk_h3mux_poll_done(nk_h3mux_stream *s, int wait, char *err, size_t errlen)
{
    if (!s)
        return -1;
    nk_h3mux *m = s->mux;
    pthread_mutex_lock(&m->mu);
    while (wait && !s->headers_done && !s->rx_eof && !s->rx_err && !m->stop)
        pthread_cond_wait(&m->cv, &m->mu);
    if (!s->headers_done && !s->rx_eof && !s->rx_err && !m->stop) {
        pthread_mutex_unlock(&m->mu);
        return 0;
    }
    int status = s->status;
    int ok = s->headers_done && !s->rx_err && status >= 200 && status < 300;
    char emsg[128];
    snprintf(emsg, sizeof(emsg), "%s", s->err_msg);
    pthread_mutex_unlock(&m->mu);

    if (!ok) {
        if (status > 0 && (status < 200 || status >= 300))
            snprintf(err, errlen, "h3 upload: HTTP %d", status);
        else
            snprintf(err, errlen, "%s", emsg[0] ? emsg : "h3 upload failed");
        return -1;
    }
    return 1;
}

int nk_h3mux_begin_down(nk_h3mux_stream *s, char *err, size_t errlen)
{
    if (nk_h3mux_wait_headers(s, err, errlen) < 0)
        return -1;
    uint8_t head[2];
    size_t got = 0;
    while (got < 2) {
        ssize_t n = nk_h3mux_read(s, head + got, 2 - got);
        if (n <= 0) {
            snprintf(err, errlen, "VLESS response header: h3 stream closed");
            return -1;
        }
        got += (size_t)n;
    }
    if (head[0] != 0) {
        snprintf(err, errlen, "VLESS response version %u unsupported", head[0]);
        return -1;
    }
    size_t addon = head[1];
    while (addon > 0) {
        uint8_t tmp[64];
        size_t want = addon > sizeof(tmp) ? sizeof(tmp) : addon;
        ssize_t n = nk_h3mux_read(s, tmp, want);
        if (n <= 0) {
            snprintf(err, errlen, "VLESS response addons truncated");
            return -1;
        }
        addon -= (size_t)n;
    }
    return 0;
}

ssize_t nk_h3mux_read(nk_h3mux_stream *s, void *buf, size_t len)
{
    if (!s || len == 0)
        return 0;
    nk_h3mux *m = s->mux;
    pthread_mutex_lock(&m->mu);
    while (s->rx_len == 0 && !s->rx_eof && !s->rx_err && !s->abort_req && !m->stop)
        pthread_cond_wait(&m->cv, &m->mu);
    if (s->rx_len == 0) {
        int eof = s->rx_eof && !s->rx_err && !s->abort_req;
        pthread_mutex_unlock(&m->mu);
        return eof ? 0 : -1;
    }
    size_t take = s->rx_len < len ? s->rx_len : len;
    uint8_t *dst = (uint8_t *)buf;
    size_t first = s->rx_cap - s->rx_head;
    if (first > take)
        first = take;
    memcpy(dst, s->rx + s->rx_head, first);
    if (take > first)
        memcpy(dst + first, s->rx, take - first);
    s->rx_head = (s->rx_head + take) % s->rx_cap;
    s->rx_len -= take;
    s->rx_consumed_pending += take;
    pthread_mutex_unlock(&m->mu);
    h3_wake(m);
    return (ssize_t)take;
}

int nk_h3mux_write_end(nk_h3mux_stream *s, const void *data, size_t len, int end_stream,
                       char *err, size_t errlen)
{
    if (!s || !s->has_body || !s->tx) {
        snprintf(err, errlen, "h3: stream has no request body");
        return -1;
    }
    nk_h3mux *m = s->mux;
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;

    pthread_mutex_lock(&m->mu);
    while (off < len) {
        while ((size_t)(s->tx_end - s->tx_ack) >= s->tx_cap &&
               !s->rx_err && !s->h3_closed && !s->abort_req && !m->stop)
            pthread_cond_wait(&m->cv, &m->mu);
        if (s->rx_err || s->h3_closed || s->abort_req || m->stop) {
            char emsg[128];
            snprintf(emsg, sizeof(emsg), "%s", s->err_msg);
            pthread_mutex_unlock(&m->mu);
            snprintf(err, errlen, "%s", emsg[0] ? emsg : "h3: write on closed stream");
            return -1;
        }
        size_t space = s->tx_cap - (size_t)(s->tx_end - s->tx_ack);
        size_t chunk = (len - off) < space ? (len - off) : space;
        size_t pos = (size_t)(s->tx_end % s->tx_cap);
        size_t first = s->tx_cap - pos;
        if (first > chunk)
            first = chunk;
        memcpy(s->tx + pos, p + off, first);
        if (chunk > first)
            memcpy(s->tx, p + off + first, chunk - first);
        s->tx_end += (uint64_t)chunk;
        s->tx_resume = 1;
        off += chunk;
        pthread_mutex_unlock(&m->mu);
        h3_wake(m);
        pthread_mutex_lock(&m->mu);
    }
    if (end_stream) {
        s->tx_fin = 1;
        s->tx_resume = 1;
    }
    pthread_mutex_unlock(&m->mu);
    h3_wake(m);
    return 0;
}

void nk_h3mux_abort(nk_h3mux_stream *s)
{
    if (!s)
        return;
    nk_h3mux *m = s->mux;
    pthread_mutex_lock(&m->mu);
    s->abort_req = 1;
    stream_set_err_locked(s, "h3 stream aborted");
    pthread_cond_broadcast(&m->cv);
    pthread_mutex_unlock(&m->mu);
    h3_wake(m);
}

void nk_h3mux_close(nk_h3mux_stream *s)
{
    if (!s)
        return;
    nk_h3mux *m = s->mux;
    pthread_mutex_lock(&m->mu);
    s->caller_closed = 1;
    s->abort_req = 1;
    pthread_cond_broadcast(&m->cv);
    pthread_mutex_unlock(&m->mu);
    h3_wake(m);
}

#endif /* NK_HY2 */
