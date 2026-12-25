#ifdef NK_HY2
/* A single owner for all ngtcp2 state. Listener and TUN workers pass one
 * end of a socket pair to this thread and keep their usual blocking API. */
#include "hy2_tls.h"
#include "hy2_wire.h"
#include <picotls/mbedtls.h>
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define FLOW_COUNT 32
#define WINDOW 32768
#define MAX_UDP 4094
#define MAX_FRAGS 8
#define QUIC_MTU 1200
#define DGRAM_SIZE 1100

typedef struct {
    int fd, udp;
    char address[272];
} request;

typedef struct {
    /* The QUIC library borrows unsent and unacknowledged bytes. Reuse
     * only the portion released by acked_stream_data_offset. */
    uint8_t tx[WINDOW], rx[WINDOW];
    uint64_t ack, sent, end;
    size_t pending;
    int ready, fin;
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
    enum { HANDSHAKE, AUTH, READY } state;
    uint64_t deadline;
    int udp;
    uint8_t request[HY2_AUTH_CAP], response[16384];
    size_t ctrl_sent, req_len, req_sent, resp_len;
    unsigned cursor;
} session;

struct nk_hy2 {
    const nk_outbound *ob;
    const char *ca_file;
    int control[2];
    pthread_t thread;
    session s;
    uint32_t next_udp;
    flow slots[FLOW_COUNT];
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
    ngtcp2_conn_extend_max_stream_offset(conn, id, n);
    ngtcp2_conn_extend_max_offset(conn, n);
}

static int receive_stream(ngtcp2_conn *conn, uint32_t flags, int64_t id, uint64_t offset,
                          const uint8_t *data, size_t len, void *ctx, void *user)
{
    session *s = &((nk_hy2 *)ctx)->s;
    int fin = flags & NGTCP2_STREAM_DATA_FLAG_FIN;
    if (id == 0 && s->state == AUTH) {
        if (len > sizeof(s->response) - s->resp_len)
            return NGTCP2_ERR_CALLBACK_FAILURE;
        if (len)
            memcpy(s->response + s->resp_len, data, len);
        s->resp_len += len;
        int rc = hy2_auth_reply(s->response, s->resp_len, &s->udp);
        if (rc < 0 || (!rc && fin)) {
            NK_LOGW("hy2: authentication rejected");
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        if (rc > 0) {
            s->udp &= ngtcp2_conn_get_remote_transport_params2(conn)->max_datagram_frame_size
                      >= DGRAM_SIZE + 3;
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
    if (len > WINDOW - b->pending)
        return NGTCP2_ERR_CALLBACK_FAILURE;
    if (len)
        memcpy(b->rx + b->pending, data, len);
    b->pending += len;
    if (!b->ready) {
        int n = hy2_tcp_reply(b->rx, b->pending);
        if (n < 0 || (!n && fin)) {
            f->dead = 1;
            return 0;
        }
        if (n) {
            b->ready = 1;
            b->pending -= n;
            memmove(b->rx, b->rx + n, b->pending);
            grant(conn, id, (size_t)n);
        }
    }
    b->fin = fin;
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
    flow *f = user;
    if (f)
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
    for (unsigned i = 0; i < FLOW_COUNT; ++i) {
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

static int start(nk_hy2 *c)
{
    session *s = &c->s;
    const nk_outbound *ob = c->ob;
    s->fd = nk_udp_connect(ob->addr, ob->port);
    if (s->fd < 0 || !nk_mbed_rng())
        return -1;
    socklen_t local = sizeof(s->local), remote = sizeof(s->remote);
    if (getsockname(s->fd, (struct sockaddr *)&s->local, &local) ||
        getpeername(s->fd, (struct sockaddr *)&s->remote, &remote))
        return -1;
    s->path.local.addr = (struct sockaddr *)&s->local;
    s->path.local.addrlen = local;
    s->path.remote.addr = (struct sockaddr *)&s->remote;
    s->path.remote.addrlen = remote;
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
    settings.cc_algo = NGTCP2_CC_ALGO_BBR;
    settings.max_tx_udp_payload_size = QUIC_MTU;
    settings.no_pmtud = 1;
    s->deadline = settings.initial_ts + 12 * NGTCP2_SECONDS;
    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_streams_uni = 3;
    params.initial_max_stream_data_uni = 16384;
    params.initial_max_stream_data_bidi_local = WINDOW;
    params.initial_max_data = 512 * 1024;
    params.max_udp_payload_size = 1500;
    params.max_datagram_frame_size = 16384;
    params.max_idle_timeout = 45 * NGTCP2_SECONDS;
    if (ngtcp2_conn_client_new(&s->conn, &dcid, &scid, &s->path, NGTCP2_PROTO_VER_V1,
                               &callbacks, &settings, &params, NULL, c))
        return -1;
    return hy2_tls_start(&s->tls, s->conn, ob->sni && *ob->sni ? ob->sni : ob->addr,
                         c->ca_file);
}

static void release_flow(session *s, flow *f)
{
    if (f->req.fd < 0)
        return;
    if (s->conn && f->stream >= 0) {
        ngtcp2_conn_set_stream_user_data(s->conn, f->stream, NULL);
        ngtcp2_conn_shutdown_stream(s->conn, 0, f->stream, 0);
    }
    close(f->req.fd);
    free(f->tcp);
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
    for (unsigned i = 0; i < FLOW_COUNT; ++i)
        release_flow(s, &c->slots[i]);
    memset(s, 0, sizeof(*s));
    s->fd = -1;
}

static int accept_flow(nk_hy2 *c, const request *req)
{
    for (unsigned i = 0; i < FLOW_COUNT; i++) {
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
            if (f->tcp)
                f->tcp->end = hy2_tcp_request(f->tcp->tx, req->address);
        }
        if (!f->tcp && !f->udp)
            release_flow(&c->s, f);
        return 0;
    }
    close(req->fd);
    return 0;
}

static int receive_packets(session *s)
{
    for (int i = 0; i < 32; ++i) {
        uint8_t pkt[1500];
        ssize_t n = recv(s->fd, pkt, sizeof(pkt), 0);
        if (n < 0) {
            /* An asynchronous ICMP Packet Too Big can refer to an older
             * packet. Let QUIC's loss timer retry within the handshake limit. */
            if (errno == EMSGSIZE)
                continue;
            return errno == EAGAIN || errno == EINTR ? 0 : -1;
        }
        ngtcp2_pkt_info pi = { 0 };
        int rc = ngtcp2_conn_read_pkt(s->conn, &s->path, &pi, pkt, (size_t)n, now());
        if (rc) {
            NK_LOGW("hy2: QUIC receive %s (TLS alert %u)", ngtcp2_strerror(rc),
                    (unsigned)ngtcp2_conn_get_tls_alert(s->conn));
            return -1;
        }
    }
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
        s->req_len = hy2_auth_request(s->request, c->ob->auth);
        if (!s->req_len)
            return -1;
        s->state = AUTH;
    }
    if (s->state != READY)
        return 0;
    for (unsigned i = 0; i < FLOW_COUNT; ++i) {
        flow *f = &c->slots[i];
        if (f->udp && !s->udp)
            f->dead = 1;
        if (!f->dead && f->tcp && f->stream < 0) {
            int rc = ngtcp2_conn_open_bidi_stream(s->conn, &f->stream, f);
            if (rc != 0 && rc != NGTCP2_ERR_STREAM_ID_BLOCKED)
                return -1;
        }
    }
    return 0;
}

static ngtcp2_ssize send_udp(session *s, flow *f, uint8_t *pkt, uint64_t ts)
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
    ngtcp2_ssize bytes = ngtcp2_conn_write_datagram(s->conn, NULL, NULL, pkt, QUIC_MTU,
                                                   &accepted, 0, 0, d, off + n, ts);
    if (accepted && ++u->index == count)
        u->len = u->index = 0;
    return bytes;
}

static ngtcp2_ssize next_packet(nk_hy2 *c, uint8_t *pkt, uint64_t ts)
{
    /* Empty HTTP/3 SETTINGS. Hysteria uses QUIC DATAGRAM directly. */
    static const uint8_t control[] = { 0, 4, 0 };
    session *s = &c->s;
    ngtcp2_conn *conn = s->conn;
    ngtcp2_ssize used = 0, n;
    if (s->state == AUTH && s->ctrl_sent < sizeof(control)) {
        n = ngtcp2_conn_write_stream(conn, NULL, NULL, pkt, QUIC_MTU, &used, 0, 2,
                                     control + s->ctrl_sent, sizeof(control) - s->ctrl_sent, ts);
        if (used > 0)
            s->ctrl_sent += used;
        return n;
    }
    if (s->state == AUTH && s->req_sent < s->req_len) {
        n = ngtcp2_conn_write_stream(conn, NULL, NULL, pkt, QUIC_MTU, &used,
                                     NGTCP2_WRITE_STREAM_FLAG_FIN, 0, s->request + s->req_sent,
                                     s->req_len - s->req_sent, ts);
        if (used > 0)
            s->req_sent += used;
        return n;
    }
    if (s->state == READY) {
        for (unsigned i = 0; i < FLOW_COUNT; ++i) {
            flow *f = &c->slots[s->cursor++ % FLOW_COUNT];
            if (f->dead)
                continue;
            if (f->udp && f->udp->len)
                return send_udp(s, f, pkt, ts);
            tcp_buf *b = f->tcp;
            if (!b || f->stream < 0 || b->sent == b->end ||
                !ngtcp2_conn_get_max_stream_data_left2(conn, f->stream) ||
                !ngtcp2_conn_get_max_data_left2(conn))
                continue;
            size_t pos = b->sent % WINDOW;
            size_t len = b->end - b->sent;
            if (len > WINDOW - pos)
                len = WINDOW - pos;
            n = ngtcp2_conn_write_stream(conn, NULL, NULL, pkt, QUIC_MTU, &used, 0,
                                         f->stream, b->tx + pos, len, ts);
            if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED)
                continue;
            if (n == NGTCP2_ERR_STREAM_NOT_FOUND || n == NGTCP2_ERR_STREAM_SHUT_WR) {
                f->dead = 1;
                continue;
            }
            if (used > 0)
                b->sent += used;
            return n;
        }
    }
    return ngtcp2_conn_write_pkt(conn, NULL, NULL, pkt, QUIC_MTU, ts);
}

static int transmit(nk_hy2 *c)
{
    uint64_t ts = now();
    for (int i = 0; i < 32; ++i) {
        uint8_t pkt[QUIC_MTU];
        ngtcp2_ssize n = next_packet(c, pkt, ts);
        if (n < 0) {
            NK_LOGW("hy2: QUIC send %s", ngtcp2_strerror((int)n));
            return -1;
        }
        if (!n)
            break;
        if (send(c->s.fd, pkt, n, NK_MSG_NOSIGNAL) != n && errno != EAGAIN && errno != EINTR)
            return -1;
    }
    ngtcp2_conn_update_pkt_tx_time(c->s.conn, ts);
    return 0;
}

static void service_flow(session *s, flow *f, int events)
{
    tcp_buf *b = f->tcp;
    if (events & (POLLERR | POLLHUP | POLLNVAL))
        f->dead = 1;
    if (!f->dead && b && b->ready && b->pending) {
        ssize_t n = send(f->req.fd, b->rx, b->pending, NK_MSG_NOSIGNAL);
        if (n > 0) {
            b->pending -= n;
            memmove(b->rx, b->rx + n, b->pending);
            grant(s->conn, f->stream, n);
        } else if (errno != EAGAIN && errno != EINTR) {
            f->dead = 1;
        }
    }
    if (b && b->fin && !b->pending)
        f->dead = 1;
    if (!f->dead && (events & POLLIN)) {
        ssize_t n;
        if (b) {
            size_t pos = b->end % WINDOW;
            size_t len = WINDOW - (b->end - b->ack);
            if (len > WINDOW - pos)
                len = WINDOW - pos;
            n = recv(f->req.fd, b->tx + pos, len, 0);
            if (n > 0)
                b->end += n;
        } else {
            udp_buf *u = f->udp;
            n = recv(f->req.fd, u->tx, MAX_UDP, 0);
            if (n > 0) {
                u->len = n;
                if (!++u->packet)
                    ++u->packet;
            }
        }
        if (!n || (n < 0 && errno != EAGAIN && errno != EINTR))
            f->dead = 1;
    }
    if (f->dead)
        release_flow(s, f);
}

static int tick(nk_hy2 *c)
{
    session *s = &c->s;
    struct pollfd p[FLOW_COUNT + 2] = {
        { c->control[1], POLLIN, 0 }, { s->fd, POLLIN, 0 }
    };
    int wait = -1;
    if (s->conn) {
        uint64_t ts = now(), due = ngtcp2_conn_get_expiry2(s->conn);
        if (s->state != READY && s->deadline < due)
            due = s->deadline;
        wait = due <= ts ? 0 : due - ts > NGTCP2_SECONDS ? 1000 :
               (int)((due - ts + NGTCP2_MILLISECONDS - 1) / NGTCP2_MILLISECONDS);
    }
    for (unsigned i = 0; i < FLOW_COUNT; ++i) {
        flow *f = &c->slots[i];
        p[i + 2].fd = f->req.fd;
        if ((f->udp && !f->udp->len) || (f->tcp && f->tcp->end - f->tcp->ack < WINDOW))
            p[i + 2].events |= POLLIN;
        if (f->tcp && f->tcp->ready && f->tcp->pending)
            p[i + 2].events |= POLLOUT;
    }
    if (poll(p, FLOW_COUNT + 2, wait) < 0)
        return errno == EINTR ? 0 : -1;
    if (p[0].revents) {
        request req;
        if (recv(c->control[1], &req, sizeof(req), 0) != sizeof(req) || req.fd < 0)
            return 1;
        if (accept_flow(c, &req))
            return -1;
    }
    if (!s->conn)
        return 0;
    if (p[1].revents && receive_packets(s))
        return -1;
    uint64_t ts = now();
    if ((s->state != READY && ts >= s->deadline) ||
        (ts >= ngtcp2_conn_get_expiry2(s->conn) && ngtcp2_conn_handle_expiry(s->conn, ts)))
        return -1;
    if (prepare_streams(c))
        return -1;
    for (unsigned i = 0; i < FLOW_COUNT; i++)
        if (c->slots[i].req.fd >= 0)
            service_flow(s, &c->slots[i], p[i + 2].revents);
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

nk_hy2 *nk_hy2_new(const nk_outbound *ob, const char *ca_file)
{
    nk_hy2 *c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    c->ob = ob;
    c->ca_file = ca_file;
    c->s.fd = -1;
    for (unsigned i = 0; i < FLOW_COUNT; ++i)
        c->slots[i].req.fd = -1;
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, c->control)) {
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
        free(c);
        return NULL;
    }
    return c;
}

void nk_hy2_stop(nk_hy2 *c)
{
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
    int capacity = udp ? 16384 : WINDOW;
    setsockopt(pair[0], SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
    for (int i = 0; i < 2; ++i)
        setsockopt(pair[i], SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity));
    if (nk_set_nonblock(req.fd, 1) ||
        send(c->control[0], &req, sizeof(req), NK_MSG_NOSIGNAL | MSG_DONTWAIT) != sizeof(req)) {
        close(pair[0]);
        close(pair[1]);
        return -1;
    }
    return pair[0];
}
#endif
