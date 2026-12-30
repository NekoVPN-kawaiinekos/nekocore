/* SPDX-License-Identifier: MPL-2.0 */
#ifdef NK_HY2
/* A single owner for all ngtcp2 state. Listener and TUN workers pass one
 * end of a socket pair to this thread and keep their usual blocking API. */
#include "hy2_brutal.h"
#include "hy2_tls.h"
#include "hy2_wire.h"
#include <picotls/mbedtls.h>
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <strings.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define FLOW_COUNT 64
#define INIT_RX_BUF 32768
#define LOW_WINDOW (64 * 1024)
#define NORM_RX_WINDOW (2 * 1024 * 1024)
#define NORM_TX_WINDOW (1024 * 1024)
#define MAX_UDP 4094
#define MAX_FRAGS 8
#define QUIC_MAX_PKT 1500
#define QUIC_TX_MTU 1350
#define DGRAM_SIZE 1100
#define WIRE_SIZE 2048
#define BATCH_MAX 32
#if defined(__linux__) && (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
#define NK_MMSG 1
/* Linux UAPI values also work with pre-GSO musl headers. */
#define NK_UDP_SEGMENT 103
#define NK_UDP_GRO 104
#endif

typedef struct {
    int fd, udp;
    char address[272];
} request;

typedef struct {
    /* The QUIC library borrows unsent and unacknowledged bytes in tx. Reuse
     * only the portion released by acked_stream_data_offset. tx is allocated
     * once at flow open so its address never moves while unacked data exists.
     * rx is a ring buffer that starts small (32 KiB) and grows lazily up to
     * c->rx_window only when a bulk download fills it. */
    uint8_t *tx;
    size_t tx_cap;
    uint8_t *rx;
    size_t rx_cap, rx_head, rx_len;
    uint64_t ack, sent, end;
    int ready, rx_fin;
    enum { TX_OPEN, TX_EOF, TX_FIN_SENT } tx_state;
} tcp_buf;

typedef struct {
    uint32_t sid;
    uint16_t packet, assembling;
    unsigned index, total, received;
    size_t len, size, offset[MAX_FRAGS], lengths[MAX_FRAGS];
    uint8_t tx[MAX_UDP], rx[MAX_UDP];
} udp_buf;

typedef struct {
    request req;
    int64_t stream;
    tcp_buf *tcp;
    udp_buf *udp;
    int dead;
} flow;

typedef struct {
    ngtcp2_conn *conn;
    hy2_tls tls;
    struct sockaddr_storage local, remote;
    ngtcp2_path path;
    int fd;
    int prev_fd;
    int prev_gro;
    uint64_t prev_fd_deadline;
    uint64_t next_hop_ns;
    uint16_t cur_port;
    enum { HANDSHAKE, AUTH, READY } state;
    uint64_t deadline;
    int udp;
    uint8_t request[HY2_AUTH_CAP], response[16384];
    size_t ctrl_sent, req_len, req_sent, resp_len;
    unsigned cursor;
    int more_io;
    int gro;
    int brutal_active;
    int early_data;
    int early_data_rejected;
    int handshake_done;
} session;

struct nk_hy2 {
    const nk_outbound *ob;
    const char *ca_file;
    const char *cc_name;
    nk_udpmask *mask;
    nk_quic_0rtt zero_rtt;
    size_t rx_window;
    size_t tx_window;
    size_t conn_window;
    int udp_sockbuf;
    int pair_buf;
    int cc_algo;
    unsigned max_flows;
    int control[2];
    pthread_t thread;
    session s;
    uint32_t next_udp;
    flow slots[FLOW_COUNT];
    unsigned batch, budget;
    int no_mmsg, no_gso;
    /* RX and TX run sequentially on the connection owner thread. */
    uint8_t wire[];
};

static uint64_t now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * NGTCP2_SECONDS + ts.tv_nsec;
}

static void random_bytes(uint8_t *p, size_t n, const ngtcp2_rand_ctx *unused)
{
    ptls_mbedtls_random_bytes(p, n);
}

static int new_id(ngtcp2_conn *conn, ngtcp2_cid *cid, ngtcp2_stateless_reset_token *token,
                  size_t len, void *ctx)
{
    cid->datalen = len;
    ptls_mbedtls_random_bytes(cid->data, len);
    ptls_mbedtls_random_bytes(token->data, sizeof(token->data));
    return 0;
}

static void grant(ngtcp2_conn *conn, int64_t id, size_t n)
{
    if (!n)
        return;
    ngtcp2_conn_extend_max_stream_offset(conn, id, n);
    ngtcp2_conn_extend_max_offset(conn, n);
}

static int rx_grow(tcp_buf *b, size_t need, size_t limit)
{
    if (need <= b->rx_cap)
        return 0;
    if (need > limit)
        return -1;
    size_t ncap = b->rx_cap ? b->rx_cap : INIT_RX_BUF;
    while (ncap < need && ncap < limit)
        ncap <<= 1;
    if (ncap > limit)
        ncap = limit;
    if (ncap < need)
        return -1;
    uint8_t *nb = malloc(ncap);
    if (!nb)
        return -1;
    if (b->rx_len) {
        size_t first = b->rx_cap - b->rx_head;
        if (first > b->rx_len)
            first = b->rx_len;
        memcpy(nb, b->rx + b->rx_head, first);
        if (b->rx_len > first)
            memcpy(nb + first, b->rx, b->rx_len - first);
    }
    free(b->rx);
    b->rx = nb;
    b->rx_cap = ncap;
    b->rx_head = 0;
    return 0;
}

static int receive_stream(ngtcp2_conn *conn, uint32_t flags, int64_t id, uint64_t offset,
                          const uint8_t *data, size_t len, void *ctx, void *user)
{
    nk_hy2 *c = ctx;
    session *s = &c->s;
    int fin = flags & NGTCP2_STREAM_DATA_FLAG_FIN;
    if (id == 0 && s->state == AUTH) {
        if (len > sizeof(s->response) - s->resp_len)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        if (len)
            memcpy(s->response + s->resp_len, data, len);
        s->resp_len += len;
        uint64_t remote_rx = 0;
        int remote_auto = 0;
        int rc = hy2_auth_reply(s->response, s->resp_len, &s->udp, &remote_rx, &remote_auto);
        if (rc < 0 || (!rc && fin)) {
            NK_LOGW("hy2: authentication rejected");
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        if (rc > 0) {
            s->udp &= ngtcp2_conn_get_remote_transport_params2(conn)->max_datagram_frame_size
                      >= DGRAM_SIZE + 3;
            uint64_t brutal_tx = nk_hy2_negotiate_brutal_tx(
                c->cc_name, c->ob->hy2_up_bps, remote_rx, remote_auto, 0, 0);
            if (brutal_tx > 0 &&
                nk_hy2_brutal_attach(conn, brutal_tx, c->ob->hy2_brutal_no_loss_comp) == 0) {
                s->brutal_active = 1;
                NK_LOGI("hy2: brutal CC active tx=%llu B/s (peer_rx=%llu B/s%s)",
                        (unsigned long long)brutal_tx, (unsigned long long)remote_rx,
                        c->ob->hy2_brutal_no_loss_comp ? ", no-loss-comp" : "");
            }
            s->state = READY;
            NK_LOGD("hy2: authenticated, UDP %s", s->udp ? "enabled" : "disabled");
        }
    }
    flow *f = user;
    if (!f || f->dead) {
        grant(conn, id, len);
        return 0;
    }
    tcp_buf *b = f->tcp;
    if (len > c->rx_window - b->rx_len)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    if (b->rx_len + len > b->rx_cap && rx_grow(b, b->rx_len + len, c->rx_window))
        return NGTCP2_ERR_CALLBACK_FAILURE;
    if (len) {
        size_t tail = (b->rx_head + b->rx_len) % b->rx_cap;
        size_t first = b->rx_cap - tail;
        if (first > len)
            first = len;
        memcpy(b->rx + tail, data, first);
        if (len > first)
            memcpy(b->rx, data + first, len - first);
        b->rx_len += len;
    }
    if (!b->ready) {
        /* Before ready, rx_head is always 0 and rx_len <= rx_cap, so contiguous. */
        int n = hy2_tcp_reply(b->rx, b->rx_len);
        if (n < 0 || (!n && fin)) {
            f->dead = 1;
            return 0;
        }
        if (n) {
            b->ready = 1;
            b->rx_head = (b->rx_head + (size_t)n) % b->rx_cap;
            b->rx_len -= (size_t)n;
            grant(conn, id, (size_t)n);
        }
    }
    b->rx_fin = fin;
    return 0;
}

static int acknowledged(ngtcp2_conn *conn, int64_t id, uint64_t offset, uint64_t len,
                        void *ctx, void *user)
{
    flow *f = user;
    if (f)
        f->tcp->ack = offset + len;
    return 0;
}

static int stream_closed(ngtcp2_conn *conn, uint32_t flags, int64_t id, uint64_t error,
                         void *ctx, void *user)
{
    (void)conn;
    (void)flags;
    (void)id;
    (void)error;
    flow *f = user;
    if (!f)
        return 0;
    f->stream = -1;
    if (f->tcp && f->tcp->ready && f->tcp->rx_len)
        f->tcp->rx_fin = 1;
    else
        f->dead = 1;
    return 0;
}

static int receive_udp(ngtcp2_conn *conn, uint32_t flags, const uint8_t *data,
                       size_t len, void *ctx)
{
    nk_hy2 *c = ctx;
    if (!c->s.udp || len < 10)
        return 0;
    uint32_t sid;
    uint16_t packet;
    memcpy(&sid, data, 4);
    memcpy(&packet, data + 4, 2);
    unsigned index = data[6], count = data[7];
    int n = hy2_get_address(data + 8, len - 8);
    if (n < 0 || count > MAX_FRAGS || index >= count)
        return 0;
    data += 8 + n;
    len -= 8 + n;
    if (!len || len > MAX_UDP)
        return 0;
    for (unsigned i = 0; i < c->max_flows; ++i) {
        flow *f = &c->slots[i];
        udp_buf *u = f->udp;
        if (!u || u->sid != sid)
            continue;
        if (count == 1) {
            send(f->req.fd, data, len, NK_MSG_NOSIGNAL);
            return 0;
        }
        /* At most one partially assembled datagram per destination. */
        if (packet != u->assembling || u->total != count) {
            u->assembling = packet;
            u->total = count;
            u->size = u->received = 0;
        }
        if ((u->received & (1u << index)) || len > MAX_UDP - u->size)
            return 0;
        memcpy(u->rx + u->size, data, len);
        u->offset[index] = u->size;
        u->lengths[index] = len;
        u->size += len;
        u->received |= 1u << index;
        if (u->received == (1u << count) - 1) {
            struct iovec vec[MAX_FRAGS];
            for (unsigned j = 0; j < count; ++j) {
                vec[j].iov_base = u->rx + u->offset[j];
                vec[j].iov_len = u->lengths[j];
            }
            struct msghdr msg = { .msg_iov = vec, .msg_iovlen = count };
            sendmsg(f->req.fd, &msg, NK_MSG_NOSIGNAL);
            u->total = 0;
        }
        return 0;
    }
    return 0;
}

static uint32_t hy2_port_count(const nk_outbound *ob)
{
    uint32_t total = 0;
    for (size_t i = 0; i < ob->nhy2_ports; i++)
        total += (uint32_t)(ob->hy2_ports[i].to - ob->hy2_ports[i].from) + 1u;
    return total;
}

static uint16_t hy2_port_at(const nk_outbound *ob, uint32_t idx)
{
    for (size_t i = 0; i < ob->nhy2_ports; i++) {
        uint32_t span = (uint32_t)(ob->hy2_ports[i].to - ob->hy2_ports[i].from) + 1u;
        if (idx < span)
            return (uint16_t)(ob->hy2_ports[i].from + idx);
        idx -= span;
    }
    return (uint16_t)ob->port;
}

static uint16_t pick_hy2_port(const nk_outbound *ob, uint16_t exclude)
{
    uint32_t total = hy2_port_count(ob);
    if (total == 0)
        return (uint16_t)ob->port;
    uint32_t rnd = 0;
    (void)nk_rand_bytes((uint8_t *)&rnd, sizeof(rnd));
    uint32_t idx = rnd % total;
    uint16_t port = hy2_port_at(ob, idx);
    if (total > 1 && port == exclude)
        port = hy2_port_at(ob, (idx + 1u) % total);
    return port;
}

static void schedule_next_hop(nk_hy2 *c, uint64_t ts)
{
    session *s = &c->s;
    if (hy2_port_count(c->ob) <= 1) {
        s->next_hop_ns = 0;
        return;
    }
    int secs = c->ob->hy2_hop_interval_s > 0 ? c->ob->hy2_hop_interval_s : 30;
    uint64_t base = (uint64_t)secs * NGTCP2_SECONDS;
    if (secs >= 5) {
        uint32_t rnd = 0;
        (void)nk_rand_bytes((uint8_t *)&rnd, sizeof(rnd));
        uint64_t span = base / 4u; /* +-12.5% jitter */
        base = base - span / 2u + (rnd % (span + 1u));
    }
    s->next_hop_ns = ts + base;
}

static int open_hop_socket(nk_hy2 *c, const struct sockaddr_storage *peer, socklen_t peer_len,
                           uint16_t port, int *gro_out)
{
    struct sockaddr_storage dst = *peer;
    if (dst.ss_family == AF_INET)
        ((struct sockaddr_in *)&dst)->sin_port = htons(port);
    else if (dst.ss_family == AF_INET6)
        ((struct sockaddr_in6 *)&dst)->sin6_port = htons(port);
    else
        return -1;
    int fd = socket(dst.ss_family, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    if (nk_protect_fd(fd) != 0 || nk_set_nonblock(fd, 1) != 0 ||
        connect(fd, (struct sockaddr *)&dst, peer_len) != 0) {
        close(fd);
        return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &c->udp_sockbuf, sizeof(c->udp_sockbuf));
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &c->udp_sockbuf, sizeof(c->udp_sockbuf));
    *gro_out = 0;
#ifdef NK_MMSG
    const char *gro = getenv("NEKOCORE_UDP_GRO");
    if (c->batch == BATCH_MAX && !c->mask && gro && !strcmp(gro, "1")) {
        int one = 1;
        *gro_out = !setsockopt(fd, IPPROTO_UDP, NK_UDP_GRO, &one, sizeof(one));
    }
#endif
    return fd;
}

static void hop_port(nk_hy2 *c, uint64_t ts)
{
    session *s = &c->s;
    uint16_t next_port = pick_hy2_port(c->ob, s->cur_port);
    int ngro = 0;
    int nfd = open_hop_socket(c, &s->remote, s->path.remote.addrlen, next_port, &ngro);
    if (nfd < 0) {
        schedule_next_hop(c, ts);
        return;
    }
    if (c->mask)
        nk_udpmask_send_noise(c->mask, nfd);
    if (s->prev_fd >= 0)
        close(s->prev_fd);
    s->prev_fd = s->fd;
    s->prev_gro = s->gro;
    s->prev_fd_deadline = ts + 2ULL * NGTCP2_SECONDS;
    s->fd = nfd;
    s->gro = ngro;
    s->cur_port = next_port;
    schedule_next_hop(c, ts);
    NK_LOGD("hy2: hopped UDP port -> %u", (unsigned)next_port);
}

static uint64_t hy2_idle_timeout_ns(void)
{
    const char *v = getenv("NEKOCORE_QUIC_IDLE_MS");
    if (v && *v) {
        long ms = strtol(v, NULL, 10);
        if (ms >= 500 && ms <= 60000)
            return (uint64_t)ms * NGTCP2_MILLISECONDS;
    }
    return 45ULL * NGTCP2_SECONDS;
}

static int hy2_early_data_rejected(ngtcp2_conn *conn, void *user_data)
{
    (void)conn;
    nk_hy2 *c = user_data;
    session *s = &c->s;
    if (!s->early_data)
        return 0;
    NK_LOGD("hy2: 0-RTT rejected by server, falling back to 1-RTT");
    s->early_data = 0;
    s->early_data_rejected = 1;
    s->state = HANDSHAKE;
    s->ctrl_sent = 0;
    s->req_sent = 0;
    s->resp_len = 0;
    nk_quic_0rtt_clear(&c->zero_rtt);
    return 0;
}

static int hy2_handshake_completed(ngtcp2_conn *conn, void *user_data)
{
    nk_hy2 *c = user_data;
    session *s = &c->s;
    const char *alpn = ptls_get_negotiated_protocol(s->tls.session.ptls);
    if (!alpn || strcmp(alpn, "h3") != 0)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    if (s->early_data) {
        if (hy2_tls_early_data_accepted(&s->tls)) {
            NK_LOGD("hy2: 0-RTT accepted by server");
        } else if (ngtcp2_conn_tls_early_data_rejected(conn) != 0) {
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    s->handshake_done = 1;
    ngtcp2_ssize tplen = ngtcp2_conn_encode_0rtt_transport_params2(
        conn, c->zero_rtt.tp, sizeof(c->zero_rtt.tp));
    if (tplen > 0)
        c->zero_rtt.tp_len = (size_t)tplen;
    return 0;
}

static int start(nk_hy2 *c)
{
    session *s = &c->s;
    const nk_outbound *ob = c->ob;
    uint16_t init_port = ob->nhy2_ports > 0 ? pick_hy2_port(ob, 0) : (uint16_t)ob->port;
    s->prev_fd = -1;
    s->fd = nk_udp_connect(ob->addr, (int)init_port);
    if (s->fd < 0 || !nk_mbed_rng())
        return -1;
    s->cur_port = init_port;
    setsockopt(s->fd, SOL_SOCKET, SO_RCVBUF, &c->udp_sockbuf, sizeof(c->udp_sockbuf));
    setsockopt(s->fd, SOL_SOCKET, SO_SNDBUF, &c->udp_sockbuf, sizeof(c->udp_sockbuf));
    socklen_t local = sizeof(s->local), remote = sizeof(s->remote);
#ifdef NK_MMSG
    const char *gro = getenv("NEKOCORE_UDP_GRO");
    if (c->batch == BATCH_MAX && !c->mask && gro && !strcmp(gro, "1")) {
        int one = 1;
        s->gro = !setsockopt(s->fd, IPPROTO_UDP, NK_UDP_GRO, &one, sizeof(one));
    }
#endif
    if (getsockname(s->fd, (struct sockaddr *)&s->local, &local) ||
        getpeername(s->fd, (struct sockaddr *)&s->remote, &remote))
        return -1;
    s->path.local.addr = (struct sockaddr *)&s->local;
    s->path.local.addrlen = local;
    s->path.remote.addr = (struct sockaddr *)&s->remote;
    s->path.remote.addrlen = remote;
    if (c->mask)
        nk_udpmask_send_noise(c->mask, s->fd);
    schedule_next_hop(c, now());
    ngtcp2_callbacks callbacks = {
        .client_initial = ngtcp2_crypto_client_initial_cb,
        .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
        .encrypt = ngtcp2_crypto_encrypt_cb,
        .decrypt = ngtcp2_crypto_decrypt_cb,
        .hp_mask = ngtcp2_crypto_hp_mask_cb,
        .recv_retry = ngtcp2_crypto_recv_retry_cb,
        .rand = random_bytes,
        .update_key = ngtcp2_crypto_update_key_cb,
        .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
        .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
        .version_negotiation = ngtcp2_crypto_version_negotiation_cb,
        .get_new_connection_id2 = new_id,
        .get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb,
        .handshake_completed = hy2_handshake_completed,
        .tls_early_data_rejected = hy2_early_data_rejected,
        .recv_stream_data = receive_stream,
        .acked_stream_data_offset = acknowledged,
        .stream_close = stream_closed,
        .recv_datagram = receive_udp,
    };
    ngtcp2_cid dcid = { .datalen = 16 }, scid = { .datalen = 8 };
    ptls_mbedtls_random_bytes(dcid.data, dcid.datalen);
    ptls_mbedtls_random_bytes(scid.data, scid.datalen);
    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = now();
    settings.handshake_timeout = 10 * NGTCP2_SECONDS;
    settings.cc_algo = (ngtcp2_cc_algo)c->cc_algo;
    size_t mask_oh = nk_udpmask_overhead(c->mask);
    size_t tx_mtu = QUIC_TX_MTU > mask_oh + 1200 ? QUIC_TX_MTU - mask_oh : 1200;
    size_t rx_mtu = QUIC_MAX_PKT > mask_oh + 1200 ? QUIC_MAX_PKT - mask_oh : 1200;
    settings.max_tx_udp_payload_size = tx_mtu;
    settings.no_pmtud = 0;
    s->deadline = settings.initial_ts + 12 * NGTCP2_SECONDS;
    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_streams_uni = 3;
    params.initial_max_stream_data_uni = 16384;
    params.initial_max_stream_data_bidi_local = c->rx_window;
    params.initial_max_data = c->conn_window;
    params.max_udp_payload_size = rx_mtu;
    params.max_datagram_frame_size = 16384;
    params.max_idle_timeout = hy2_idle_timeout_ns();
    if (ngtcp2_conn_client_new(&s->conn, &dcid, &scid, &s->path, NGTCP2_PROTO_VER_V1,
                               &callbacks, &settings, &params, NULL, c))
        return -1;
    if (hy2_tls_start_0rtt(&s->tls, s->conn, ob->sni && *ob->sni ? ob->sni : ob->addr,
                           c->ca_file, 1, &c->zero_rtt, &s->early_data))
        return -1;
    if (s->early_data) {
        if (ngtcp2_conn_decode_and_set_0rtt_transport_params(
                s->conn, c->zero_rtt.tp, c->zero_rtt.tp_len) == 0) {
            int64_t control = -1, auth = -1;
            size_t rlen = hy2_auth_request(s->request, c->ob->auth, c->ob->hy2_down_bps);
            if (rlen > 0 &&
                ngtcp2_conn_open_uni_stream(s->conn, &control, NULL) == 0 && control == 2 &&
                ngtcp2_conn_open_bidi_stream(s->conn, &auth, NULL) == 0 && auth == 0) {
                s->req_len = rlen;
                s->state = AUTH;
                NK_LOGD("hy2: attempting QUIC 0-RTT");
            } else {
                s->early_data = 0;
            }
        } else {
            s->early_data = 0;
        }
    }
    return 0;
}

static void release_flow(session *s, flow *f)
{
    if (f->req.fd < 0)
        return;
    if (s->conn && f->tcp && f->tcp->rx_len)
        ngtcp2_conn_extend_max_offset(s->conn, f->tcp->rx_len);
    if (s->conn && f->stream >= 0) {
        ngtcp2_conn_set_stream_user_data(s->conn, f->stream, NULL);
        ngtcp2_conn_shutdown_stream(s->conn, 0, f->stream, 0);
    }
    close(f->req.fd);
    if (f->tcp) {
        free(f->tcp->tx);
        free(f->tcp->rx);
        free(f->tcp);
    }
    free(f->udp);
    memset(f, 0, sizeof(*f));
    f->req.fd = -1;
}

static void reset(nk_hy2 *c)
{
    session *s = &c->s;
    if (s->conn)
        ngtcp2_conn_del(s->conn);
    s->conn = NULL;
    hy2_tls_dispose(&s->tls);
    if (s->fd >= 0)
        close(s->fd);
    if (s->prev_fd >= 0)
        close(s->prev_fd);
    for (unsigned i = 0; i < c->max_flows; ++i)
        release_flow(s, &c->slots[i]);
    memset(s, 0, sizeof(*s));
    s->fd = -1;
    s->prev_fd = -1;
}

static int accept_flow(nk_hy2 *c, const request *req)
{
    for (unsigned i = 0; i < c->max_flows; i++) {
        flow *f = &c->slots[i];
        if (f->req.fd >= 0)
            continue;
        f->req = *req;
        f->stream = -1;
        if (!c->s.conn && start(c))
            return -1;
        if (req->udp) {
            f->udp = calloc(1, sizeof(*f->udp));
            if (f->udp)
                f->udp->sid = htonl(++c->next_udp);
        } else {
            f->tcp = calloc(1, sizeof(*f->tcp));
            if (f->tcp) {
                f->tcp->tx_cap = c->tx_window;
                f->tcp->rx_cap = INIT_RX_BUF;
                f->tcp->tx = malloc(f->tcp->tx_cap);
                f->tcp->rx = malloc(f->tcp->rx_cap);
                if (!f->tcp->tx || !f->tcp->rx) {
                    release_flow(&c->s, f);
                    return 0;
                }
                f->tcp->end = hy2_tcp_request(f->tcp->tx, req->address);
            }
        }
        if (!f->tcp && !f->udp)
            release_flow(&c->s, f);
        return 0;
    }
    close(req->fd);
    return 0;
}

static int read_packet(nk_hy2 *c, const uint8_t *wire, size_t n, uint64_t ts)
{
    session *s = &c->s;
    uint8_t pkt[WIRE_SIZE];
    if (!n || n > WIRE_SIZE)
        return 0;
    if (c->mask) {
        ssize_t dec = nk_udpmask_decode(c->mask, wire, n, pkt, sizeof(pkt));
        if (dec <= 0)
            return 0;
        wire = pkt;
        n = (size_t)dec;
    }
    ngtcp2_pkt_info pi = { 0 };
    int rc = ngtcp2_conn_read_pkt(s->conn, &s->path, &pi, wire, n, ts);
    if (rc) {
        NK_LOGW("hy2: QUIC receive %s (TLS alert %u)", ngtcp2_strerror(rc),
                (unsigned)ngtcp2_conn_get_tls_alert(s->conn));
        return -1;
    }
    return 0;
}

#ifdef NK_MMSG
/* A GRO receive may span 64 KiB. Reuse the entire normal batch buffer. */
static int receive_gro(nk_hy2 *c, int fd, uint64_t ts)
{
    union { struct cmsghdr align; uint8_t bytes[CMSG_SPACE(sizeof(int))]; } control;
    struct iovec vec = {c->wire, WIRE_SIZE * BATCH_MAX};
    struct msghdr m = {0};
    m.msg_iov = &vec;
    m.msg_iovlen = 1;
    m.msg_control = control.bytes;
    m.msg_controllen = sizeof(control.bytes);
    ssize_t n = recvmsg(fd, &m, MSG_DONTWAIT);
    if (n < 0)
        return -1;
    if (!n || (m.msg_flags & (MSG_TRUNC | MSG_CTRUNC)))
        return 1;
    int size = (int)n;
    for (struct cmsghdr *h = CMSG_FIRSTHDR(&m); h; h = CMSG_NXTHDR(&m, h)) {
        if (h->cmsg_level == IPPROTO_UDP && h->cmsg_type == NK_UDP_GRO &&
            h->cmsg_len >= CMSG_LEN(sizeof(size)))
            memcpy(&size, CMSG_DATA(h), sizeof(size));
    }
    if (size <= 0 || size > WIRE_SIZE)
        return 1;
    for (int i = 0; i < n; i += size)
        if (read_packet(c, c->wire + i, n - i < size ? n - i : size, ts))
            return -2;
    return ((int)n + size - 1) / size;
}
#endif

static int receive_packets_fd(nk_hy2 *c, int fd, int gro)
{
    uint64_t ts = now();
#ifdef NK_MMSG
    struct mmsghdr msgs[BATCH_MAX] = {0};
    struct iovec vec[BATCH_MAX];
    if (!c->no_mmsg && !gro) {
        for (unsigned i = 0; i < c->batch; ++i) {
            vec[i] = (struct iovec){c->wire + i * WIRE_SIZE, WIRE_SIZE};
            msgs[i].msg_hdr.msg_iov = &vec[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
    }
#else
    (void)gro;
#endif
    for (unsigned seen = 0; seen < c->budget;) {
#ifdef NK_MMSG
        if (gro) {
            int n = receive_gro(c, fd, ts);
            if (n == -2)
                return -1;
            if (n > 0) {
                seen += (unsigned)n;
                continue;
            }
        } else if (!c->no_mmsg) {
            int n = recvmmsg(fd, msgs, c->batch, MSG_DONTWAIT, NULL);
            if (n >= 0) {
                for (int i = 0; i < n; i++)
                    if (!(msgs[i].msg_hdr.msg_flags & MSG_TRUNC) &&
                        read_packet(c, vec[i].iov_base, msgs[i].msg_len, ts))
                        return -1;
                if ((unsigned)n < c->batch)
                    return 0;
                seen += (unsigned)n;
                continue;
            }
            if (errno == ENOSYS || errno == EPERM) {
                c->no_mmsg = 1;
                continue;
            }
        } else
#endif
        {
            ssize_t n = recv(fd, c->wire, WIRE_SIZE, 0);
            if (n >= 0) {
                if (read_packet(c, c->wire, (size_t)n, ts))
                    return -1;
                ++seen;
                continue;
            }
        }
        if (errno != EMSGSIZE)
            return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? 0 : -1;
        ++seen;
    }
    c->s.more_io = 1;
    return 0;
}

static int prepare_streams(nk_hy2 *c)
{
    session *s = &c->s;
    if (s->state == HANDSHAKE && ngtcp2_conn_get_handshake_completed2(s->conn)) {
        const char *alpn = ptls_get_negotiated_protocol(s->tls.session.ptls);
        int64_t control, auth;
        if (!alpn || strcmp(alpn, "h3") ||
            ngtcp2_conn_open_uni_stream(s->conn, &control, NULL) || control != 2 ||
            ngtcp2_conn_open_bidi_stream(s->conn, &auth, NULL) || auth != 0)
            return -1;
        s->req_len = hy2_auth_request(s->request, c->ob->auth, c->ob->hy2_down_bps);
        if (!s->req_len)
            return -1;
        s->state = AUTH;
    }
    if (s->state != READY)
        return 0;
    for (unsigned i = 0; i < c->max_flows; ++i) {
        flow *f = &c->slots[i];
        if (f->udp && !s->udp)
            f->dead = 1;
        if (!f->dead && f->tcp && f->stream < 0 && !f->tcp->rx_fin) {
            int rc = ngtcp2_conn_open_bidi_stream(s->conn, &f->stream, f);
            if (rc != 0 && rc != NGTCP2_ERR_STREAM_ID_BLOCKED)
                return -1;
        }
    }
    return 0;
}

static ngtcp2_ssize send_udp(session *s, flow *f, uint8_t *pkt, size_t cap, uint64_t ts)
{
    udp_buf *u = f->udp;
    uint8_t d[DGRAM_SIZE];
    size_t off = 8 + hy2_put_address(d + 8, f->req.address);
    size_t chunk = sizeof(d) - off;
    size_t count = (u->len + chunk - 1) / chunk;
    size_t begin = u->index * chunk;
    size_t n = u->len - begin;
    if (n > chunk)
        n = chunk;
    memcpy(d, &u->sid, 4);
    uint16_t id = count == 1 ? 0 : htons(u->packet);
    memcpy(d + 4, &id, 2);
    d[6] = (uint8_t)u->index;
    d[7] = (uint8_t)count;
    memcpy(d + off, u->tx + begin, n);
    int accepted = 0;
    ngtcp2_ssize bytes = ngtcp2_conn_write_datagram(s->conn, NULL, NULL, pkt, cap,
                                                   &accepted, 0, 0, d, off + n, ts);
    if (accepted && ++u->index == count)
        u->len = u->index = 0;
    return bytes;
}

static ngtcp2_ssize next_packet(nk_hy2 *c, uint8_t *pkt, size_t cap, uint64_t ts)
{
    /* Empty HTTP/3 SETTINGS. Hysteria uses QUIC DATAGRAM directly. */
    static const uint8_t control[] = { 0, 4, 0 };
    session *s = &c->s;
    ngtcp2_conn *conn = s->conn;
    ngtcp2_ssize used = 0, n;
    if (s->state == AUTH && s->ctrl_sent < sizeof(control)) {
        n = ngtcp2_conn_write_stream(conn, NULL, NULL, pkt, cap, &used, 0, 2,
                                     control + s->ctrl_sent, sizeof(control) - s->ctrl_sent, ts);
        if (used > 0)
            s->ctrl_sent += used;
        return n;
    }
    if (s->state == AUTH && s->req_sent < s->req_len) {
        n = ngtcp2_conn_write_stream(conn, NULL, NULL, pkt, cap, &used,
                                     NGTCP2_WRITE_STREAM_FLAG_FIN, 0, s->request + s->req_sent,
                                     s->req_len - s->req_sent, ts);
        if (used > 0)
            s->req_sent += used;
        return n;
    }
    if (s->state == READY) {
        for (unsigned i = 0; i < c->max_flows; ++i) {
            flow *f = &c->slots[s->cursor++ % c->max_flows];
            if (f->dead)
                continue;
            if (f->udp && f->udp->len)
                return send_udp(s, f, pkt, cap, ts);
            tcp_buf *b = f->tcp;
            if (!b || f->stream < 0)
                continue;
            size_t pending = (size_t)(b->end - b->sent);
            /* A FIN without data consumes no flow control credit. */
            if (!pending && b->tx_state != TX_EOF)
                continue;
            if (pending && (!ngtcp2_conn_get_max_stream_data_left2(conn, f->stream) ||
                            !ngtcp2_conn_get_max_data_left2(conn)))
                continue;
            size_t pos = (size_t)(b->sent % b->tx_cap);
            size_t len = pending < b->tx_cap - pos ? pending : b->tx_cap - pos;
            /* Only the last contiguous portion of a wrapped upload can carry FIN. */
            uint32_t flags = b->tx_state == TX_EOF && len == pending ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0;
            n = ngtcp2_conn_write_stream(conn, NULL, NULL, pkt, cap, &used, flags,
                                         f->stream, b->tx + pos, len, ts);
            if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED)
                continue;
            if (n == NGTCP2_ERR_STREAM_NOT_FOUND || n == NGTCP2_ERR_STREAM_SHUT_WR) {
                f->dead = 1;
                continue;
            }
            if (used > 0)
                b->sent += (uint64_t)used;
            /* A packet containing only control frames leaves used at -1. */
            if (flags && n > 0 && used == (ngtcp2_ssize)len)
                b->tx_state = TX_FIN_SENT;
            return n;
        }
    }
    return ngtcp2_conn_write_pkt(conn, NULL, NULL, pkt, cap, ts);
}

static int flush_packets(nk_hy2 *c, struct iovec *vec, unsigned count)
{
#ifdef NK_MMSG
    struct mmsghdr msgs[BATCH_MAX] = {0};
    for (unsigned i = 0; i < count; ++i) {
        msgs[i].msg_hdr.msg_iov = &vec[i];
        msgs[i].msg_hdr.msg_iovlen = 1;
    }
#endif
    for (unsigned i = 0; i < count;) {
#ifdef NK_MMSG
        if (!c->no_gso && i + 1 < count && vec[i].iov_len == vec[i + 1].iov_len) {
            unsigned end = i + 2;
            while (end < count && vec[end].iov_len == vec[i].iov_len)
                ++end;
            uint16_t size = (uint16_t)vec[i].iov_len;
            union { struct cmsghdr align; uint8_t bytes[CMSG_SPACE(sizeof(size))]; } ctrl = {0};
            struct msghdr m = {0};
            m.msg_iov = &vec[i];
            m.msg_iovlen = end - i;
            m.msg_control = ctrl.bytes;
            m.msg_controllen = sizeof(ctrl.bytes);
            struct cmsghdr *h = CMSG_FIRSTHDR(&m);
            h->cmsg_level = IPPROTO_UDP;
            h->cmsg_type = NK_UDP_SEGMENT;
            h->cmsg_len = CMSG_LEN(sizeof(size));
            memcpy(CMSG_DATA(h), &size, sizeof(size));
            if (sendmsg(c->s.fd, &m, NK_MSG_NOSIGNAL) >= 0) {
                i = end;
                continue;
            }
            if (errno == EINVAL || errno == ENOPROTOOPT || errno == EOPNOTSUPP || errno == EIO)
                c->no_gso = 1;
        }
        if (!c->no_mmsg && count - i > 1) {
            int n = sendmmsg(c->s.fd, msgs + i, count - i, NK_MSG_NOSIGNAL);
            if (n > 0) {
                i += (unsigned)n;
                continue;
            }
            if (errno == ENOSYS || errno == EPERM)
                c->no_mmsg = 1;
        }
#endif
        /* Preserve the original transient-loss semantics for ngtcp2. */
        ssize_t n = send(c->s.fd, vec[i].iov_base, vec[i].iov_len, NK_MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EMSGSIZE && errno != ENOBUFS)
            return -1;
        ++i;
    }
    return 0;
}

static int transmit(nk_hy2 *c)
{
    uint64_t ts = now();
    size_t mask_oh = nk_udpmask_overhead(c->mask);
    size_t max_pkt = ngtcp2_conn_get_max_tx_udp_payload_size(c->s.conn);
    size_t limit = QUIC_MAX_PKT > mask_oh ? QUIC_MAX_PKT - mask_oh : QUIC_TX_MTU;
    if (max_pkt > limit || !max_pkt)
        max_pkt = QUIC_TX_MTU > mask_oh + 1200 ? QUIC_TX_MTU - mask_oh : 1200;
    size_t quantum = ngtcp2_conn_get_send_quantum2(c->s.conn);
    size_t burst_bytes = 0;
    struct iovec vec[BATCH_MAX];
    unsigned count = 0, sent = 0;
    for (; sent < c->budget; ++sent) {
        uint8_t pkt[QUIC_MAX_PKT];
        uint8_t *wire = c->wire + count * WIRE_SIZE;
        ngtcp2_ssize n = next_packet(c, c->mask ? pkt : wire, max_pkt, ts);
        if (n < 0) {
            NK_LOGW("hy2: QUIC send %s", ngtcp2_strerror((int)n));
            return -1;
        }
        if (!n)
            break;
        burst_bytes += (size_t)n;
        if (c->mask) {
            n = nk_udpmask_encode(c->mask, pkt, (size_t)n, wire, WIRE_SIZE);
            if (n <= 0)
                return -1;
        }
        vec[count++] = (struct iovec){wire, (size_t)n};
        if (count == c->batch) {
            if (flush_packets(c, vec, count))
                return -1;
            count = 0;
        }
        if (c->s.brutal_active && burst_bytes >= quantum) {
            ++sent;
            break;
        }
    }
    if (count && flush_packets(c, vec, count))
        return -1;
    ngtcp2_conn_update_pkt_tx_time(c->s.conn, ts);
    if (sent == c->budget && ngtcp2_conn_get_expiry2(c->s.conn) <= ts)
        c->s.more_io = 1;
    return 0;
}

static void service_flow(session *s, flow *f, int events)
{
    tcp_buf *b = f->tcp;
    if (events & (POLLERR | POLLHUP | POLLNVAL))
        f->dead = 1;
    if (!f->dead && b && b->ready && b->rx_len) {
        size_t drained = 0;
        while (b->rx_len) {
            size_t chunk = b->rx_cap - b->rx_head;
            if (chunk > b->rx_len)
                chunk = b->rx_len;
            ssize_t n = send(f->req.fd, b->rx + b->rx_head, chunk, NK_MSG_NOSIGNAL);
            if (n > 0) {
                b->rx_head = (b->rx_head + (size_t)n) % b->rx_cap;
                b->rx_len -= (size_t)n;
                drained += (size_t)n;
            } else if (errno == EINTR) {
                continue;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            } else {
                f->dead = 1;
                break;
            }
        }
        if (drained) {
            if (f->stream >= 0)
                ngtcp2_conn_extend_max_stream_offset(s->conn, f->stream, drained);
            ngtcp2_conn_extend_max_offset(s->conn, drained);
        }
    }
    /* Once both sides finish, let ngtcp2 acknowledge the upload and close
     * the stream. Releasing it early would reset any bytes still in flight. */
    if (b && b->rx_fin && !b->rx_len && (b->tx_state == TX_OPEN || f->stream < 0))
        f->dead = 1;
    if (!f->dead && (events & POLLIN)) {
        if (b && !b->rx_fin && b->tx_state == TX_OPEN) {
            while (b->end - b->ack < b->tx_cap) {
                size_t pos = (size_t)(b->end % b->tx_cap);
                size_t len = b->tx_cap - (size_t)(b->end - b->ack);
                if (len > b->tx_cap - pos)
                    len = b->tx_cap - pos;
                ssize_t n = recv(f->req.fd, b->tx + pos, len, 0);
                if (n > 0) {
                    b->end += (uint64_t)n;
                } else if (n == 0) {
                    /* The local writer is done. Flush its data and keep receiving. */
                    b->tx_state = TX_EOF;
                    break;
                } else if (n < 0 && errno == EINTR) {
                    continue;
                } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    break;
                } else {
                    f->dead = 1;
                    break;
                }
            }
        } else if (f->udp && !f->udp->len) {
            udp_buf *u = f->udp;
            ssize_t n = recv(f->req.fd, u->tx, MAX_UDP, 0);
            if (n > 0) {
                u->len = (size_t)n;
                if (!++u->packet)
                    ++u->packet;
            } else if (!n || (n < 0 && errno != EAGAIN && errno != EINTR)) {
                f->dead = 1;
            }
        }
    }
    if (f->dead)
        release_flow(s, f);
}

static int tick(nk_hy2 *c)
{
    session *s = &c->s;
    struct pollfd p[FLOW_COUNT + 3];
    memset(p, 0, sizeof(p));
    p[0].fd = c->control[1];
    p[0].events = POLLIN;
    p[1].fd = s->fd;
    p[1].events = POLLIN;
    p[2].fd = s->prev_fd;
    p[2].events = s->prev_fd >= 0 ? POLLIN : 0;
    int wait = -1;
    uint64_t wait_ns = UINT64_MAX;
    if (s->more_io) {
        wait = 0;
        wait_ns = 0;
        s->more_io = 0;
    } else if (s->conn) {
        uint64_t ts = now(), due = ngtcp2_conn_get_expiry2(s->conn);
        if (s->state != READY && s->deadline < due)
            due = s->deadline;
        if (s->state == READY && s->next_hop_ns && s->next_hop_ns < due)
            due = s->next_hop_ns;
        if (s->prev_fd >= 0 && s->prev_fd_deadline && s->prev_fd_deadline < due)
            due = s->prev_fd_deadline;
        if (due <= ts) {
            wait = 0;
            wait_ns = 0;
        } else {
            uint64_t diff = due - ts;
            if (diff > NGTCP2_SECONDS) {
                wait = 1000;
                wait_ns = NGTCP2_SECONDS;
            } else {
                wait_ns = diff;
                wait = (int)((diff + NGTCP2_MILLISECONDS - 1) / NGTCP2_MILLISECONDS);
            }
        }
    }
    for (unsigned i = 0; i < c->max_flows; ++i) {
        flow *f = &c->slots[i];
        p[i + 3].fd = f->req.fd;
        if ((f->udp && !f->udp->len) ||
            (f->tcp && !f->tcp->rx_fin && f->tcp->tx_state == TX_OPEN &&
             f->tcp->end - f->tcp->ack < f->tcp->tx_cap))
            p[i + 3].events |= POLLIN;
        if (f->tcp && f->tcp->ready && f->tcp->rx_len)
            p[i + 3].events |= POLLOUT;
    }
    int pr;
#if defined(__linux__) && (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
    if (s->brutal_active && wait_ns > 0 && wait_ns < 5ULL * NGTCP2_MILLISECONDS) {
        struct timespec pts = {
            .tv_sec = (time_t)(wait_ns / NGTCP2_SECONDS),
            .tv_nsec = (long)(wait_ns % NGTCP2_SECONDS),
        };
        pr = ppoll(p, c->max_flows + 3, &pts, NULL);
    } else
#endif
    {
        (void)wait_ns;
        pr = poll(p, c->max_flows + 3, wait);
    }
    if (pr < 0)
        return errno == EINTR ? 0 : -1;
    if (p[0].revents) {
        request req;
        ssize_t rn;
        do {
            rn = recv(c->control[1], &req, sizeof(req), 0);
        } while (rn < 0 && errno == EINTR);
        if (rn != (ssize_t)sizeof(req) || req.fd < 0)
            return 1;
        if (accept_flow(c, &req))
            return -1;
    }
    if (!s->conn)
        return 0;
    if (p[1].revents && receive_packets_fd(c, s->fd, s->gro))
        return -1;
    if (s->prev_fd >= 0 && p[2].revents) {
        if ((p[2].revents & (POLLERR | POLLHUP | POLLNVAL)) ||
            receive_packets_fd(c, s->prev_fd, s->prev_gro) != 0) {
            close(s->prev_fd);
            s->prev_fd = -1;
            s->prev_gro = 0;
            s->prev_fd_deadline = 0;
        }
    }
    uint64_t ts = now();
    if (s->prev_fd >= 0 && ts >= s->prev_fd_deadline) {
        close(s->prev_fd);
        s->prev_fd = -1;
        s->prev_gro = 0;
        s->prev_fd_deadline = 0;
    }
    if (s->state == READY && s->next_hop_ns && ts >= s->next_hop_ns)
        hop_port(c, ts);
    if ((s->state != READY && ts >= s->deadline) ||
        (ts >= ngtcp2_conn_get_expiry2(s->conn) && ngtcp2_conn_handle_expiry(s->conn, ts)))
        return -1;
    if (prepare_streams(c))
        return -1;
    for (unsigned i = 0; i < c->max_flows; i++)
        if (c->slots[i].req.fd >= 0)
            service_flow(s, &c->slots[i], p[i + 3].revents);
    return transmit(c);
}

static void *worker(void *arg)
{
    nk_hy2 *c = arg;
    for (;;) {
        int rc = tick(c);
        if (!rc)
            continue;
        if (rc < 0 && c->s.state != READY)
            NK_LOGW("hy2: connection setup failed");
        reset(c);
        if (rc > 0)
            return NULL;
    }
}

static int parse_hy2_cc(const char *name)
{
    if (name && *name) {
        if (!strcasecmp(name, "cubic"))
            return NGTCP2_CC_ALGO_CUBIC;
        if (!strcasecmp(name, "reno"))
            return NGTCP2_CC_ALGO_RENO;
    }
    return NGTCP2_CC_ALGO_BBR;
}

nk_hy2 *nk_hy2_new(const nk_outbound *ob, const char *ca_file, int max_conns,
                   const char *cc_override)
{
    int low_mem = max_conns > 0 && max_conns <= 16;
    const char *single = getenv("NEKOCORE_UDP_SINGLE");
    unsigned batch = single && !strcmp(single, "1") ? 1 : low_mem ? 8 : BATCH_MAX;
    nk_hy2 *c = calloc(1, sizeof(*c) + batch * WIRE_SIZE);
    if (!c)
        return NULL;
    c->ob = ob;
    c->ca_file = ca_file;
    c->cc_name = (cc_override && *cc_override) ? cc_override : ob->hy2_congestion;
    c->cc_algo = parse_hy2_cc(c->cc_name);
    if (ob->nudp_masks > 0) {
        c->mask = nk_udpmask_new(ob->udp_masks, ob->nudp_masks);
        if (!c->mask) {
            free(c);
            return NULL;
        }
    }
    c->batch = batch;
    c->budget = low_mem ? 64 : 256;
    c->no_mmsg = batch == 1;
    c->no_gso = c->mask != NULL || batch == 1;
    c->rx_window = low_mem ? LOW_WINDOW : NORM_RX_WINDOW;
    c->tx_window = low_mem ? INIT_RX_BUF : NORM_TX_WINDOW;
    c->conn_window = low_mem ? (512 * 1024) : (8 * 1024 * 1024);
    c->udp_sockbuf = low_mem ? (256 * 1024) : (4 * 1024 * 1024);
    c->pair_buf = low_mem ? INIT_RX_BUF : (256 * 1024);
    c->max_flows = low_mem ? 32 : FLOW_COUNT;
    c->s.fd = -1;
    c->s.prev_fd = -1;
    for (unsigned i = 0; i < FLOW_COUNT; ++i)
        c->slots[i].req.fd = -1;
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, c->control)) {
        nk_udpmask_free(c->mask);
        free(c);
        return NULL;
    }
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    int rc = pthread_create(&c->thread, &attr, worker, c);
    pthread_attr_destroy(&attr);
    if (rc) {
        close(c->control[0]);
        close(c->control[1]);
        nk_udpmask_free(c->mask);
        free(c);
        return NULL;
    }
    return c;
}

void nk_hy2_stop(nk_hy2 *c)
{
    if (c)
        shutdown(c->control[0], SHUT_WR);
}

void nk_hy2_free(nk_hy2 *c)
{
    if (!c)
        return;
    nk_hy2_stop(c);
    pthread_join(c->thread, NULL);
    close(c->control[0]);
    close(c->control[1]);
    nk_udpmask_free(c->mask);
    nk_quic_0rtt_clear(&c->zero_rtt);
    free(c);
}

int nk_hy2_open(nk_hy2 *c, const char *host, int port, int udp)
{
    request req = { .udp = udp };
    int n = snprintf(req.address, sizeof(req.address), strchr(host, ':') ? "[%s]:%d" : "%s:%d",
                     host, port);
    int pair[2];
    if (n <= 0 || (size_t)n >= sizeof(req.address) ||
        socketpair(AF_UNIX, udp ? SOCK_SEQPACKET : SOCK_STREAM, 0, pair))
        return -1;
    req.fd = pair[1];
    /* A stalled peer must not hold the TUN packet loop indefinitely. */
    struct timeval limit = { 5, 0 };
    int capacity = udp ? 16384 : c->pair_buf;
    setsockopt(pair[0], SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
    for (int i = 0; i < 2; ++i) {
        setsockopt(pair[i], SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity));
        setsockopt(pair[i], SOL_SOCKET, SO_RCVBUF, &capacity, sizeof(capacity));
    }
    if (nk_set_nonblock(req.fd, 1) ||
        send(c->control[0], &req, sizeof(req), NK_MSG_NOSIGNAL | MSG_DONTWAIT) != sizeof(req)) {
        close(pair[0]);
        close(pair[1]);
        return -1;
    }
    return pair[0];
}
#endif
