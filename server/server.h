/* SPDX-License-Identifier: MPL-2.0 */
#ifndef NK_SERVER_H
#define NK_SERVER_H

#include "nk_internal.h"

#include <pthread.h>
#include <stdint.h>
#include <stddef.h>

/* Routing action bases for named server outbounds and balancers
 * (returned verbatim by nk_router_match). */
#define NK_SRV_ACT_OB_BASE  100
#define NK_SRV_ACT_BAL_BASE 10000

/* ------------------------------------------------------------------ */
/* Configuration model (parsed from Xray-compatible server JSON)       */
/* ------------------------------------------------------------------ */

enum {
    NK_SRV_PROTO_VLESS = 0,
    NK_SRV_PROTO_HY2 = 1,
    NK_SRV_PROTO_ANYTLS = 2
};

typedef struct {
    uint8_t uuid[16];
    char *auth;  /* heap-allocated auth secret (Hysteria 2), optional */
    char *email; /* heap-allocated, owned by inbound client table */
} nk_srv_client;

typedef struct {
    uint8_t bytes[8];
    size_t len;
} nk_srv_shortid;

typedef struct nk_srv_tls_ctx nk_srv_tls_ctx;
typedef struct nk_srv_ech_ctx nk_srv_ech_ctx;
typedef struct nk_srv_reality_ctx nk_srv_reality_ctx;
typedef struct nk_srv_xhttp_hub nk_srv_xhttp_hub;
typedef struct nk_srv_hy2_ctx nk_srv_hy2_ctx;
typedef struct nk_srv_stats nk_srv_stats;

enum {
    NK_SRV_OB_FREEDOM = 0,
    NK_SRV_OB_BLOCK = 1,
    NK_SRV_OB_VLESS = 2
};

typedef struct {
    char *tag;
    int kind;     /* NK_SRV_OB_FREEDOM | NK_SRV_OB_BLOCK | NK_SRV_OB_VLESS */
    int is_block; /* 1 when kind == NK_SRV_OB_BLOCK */
    int disabled; /* removed dynamically via API */
    char bind_iface[32];
    char send_through[64];
    char tcp_cc[16];
    uint32_t fwmark;
    uint64_t uplink;
    uint64_t downlink;

    /* Chained VLESS client outbound state (when kind == NK_SRV_OB_VLESS) */
    nk_outbound *vless;
    nk_tls_cfg vless_tls;
    uint8_t reality_pub[32];
    uint8_t reality_sid[8];
    size_t reality_sid_len;
    int vless_h2;
    nk_h2mux *h2mux;
} nk_srv_outbound;

typedef struct {
    char *tag;
    int *ob_indices;
    size_t nob;
    int fallback_idx;
    int strategy; /* 0=leastPing, 1=roundRobin, 2=random */
    int *rtt_ms;  /* heap-allocated probe RTT per member (-1 = down/unprobed) */
    uint32_t rr_cursor;
    pthread_mutex_t lock;
    int lock_init;
} nk_srv_balancer;

typedef struct {
    char *tag;
    char *listen;
    int port;

    int protocol; /* NK_SRV_PROTO_VLESS | NK_SRV_PROTO_HY2 */
    int network;  /* NK_NET_TCP | NK_NET_XHTTP | NK_NET_WS | NK_NET_HTTPUPGRADE | NK_NET_GRPC */
    int security; /* NK_SEC_NONE | NK_SEC_TLS | NK_SEC_REALITY */
    int accept_proxy_protocol;
    int smux_require_padding;
    char *tcp_cc;

    /* Dynamic client table (protected by clients_lock for live add/remove) */
    pthread_rwlock_t clients_lock;
    int clients_lock_init;
    nk_srv_client *clients;
    size_t nclients;
    size_t clients_cap;

    /* Per-inbound traffic counters (atomic) */
    uint64_t uplink;
    uint64_t downlink;

    /* Transport settings */
    char *path;
    char *host;
    char *grpc_service;

    /* Standard TLS settings */
    char *cert_file;
    char *key_file;
    char *alpn;
    char *ech_keys; /* optional ECHServerKeys (base64 or PEM) */

    /* REALITY settings */
    char *dest_host;
    int dest_port;
    int xver; /* PROXY protocol version: 0, 1, or 2 */
    char **server_names;
    size_t nserver_names;
    uint8_t reality_priv[32];
    int has_reality_priv;
    nk_srv_shortid *short_ids;
    size_t nshort_ids;
    int64_t max_time_diff_ms; /* 0 = disabled */

    /* Hysteria 2 settings */
    char *hy2_congestion;
    uint64_t hy2_up_bps;
    uint64_t hy2_down_bps;
    int hy2_brutal_no_loss_comp;
    int hy2_ignore_client_bw;
    nk_udp_mask_spec *udp_masks;
    size_t nudp_masks;

    /* VLESS Encryption (mlkem768x25519plus) */
    char *vless_decryption;

    /* AnyTLS settings */
    char *anytls_padding;

    /* Runtime state (initialized on server start) */
    int listen_fd;
    nk_srv_tls_ctx *tls_ctx;
    nk_srv_ech_ctx *ech_ctx;
    nk_srv_reality_ctx *reality_ctx;
    nk_srv_xhttp_hub *xhttp_hub;
    nk_srv_hy2_ctx *hy2_ctx;
    nk_venc_server *venc;
} nk_srv_inbound;

typedef struct {
    nk_arena *arena;
    nk_srv_inbound *inbounds;
    size_t ninbounds;

    nk_srv_outbound *outbounds;
    size_t noutbounds;
    int default_ob_idx; /* index of default freedom outbound */

    nk_srv_balancer *balancers;
    size_t nbalancers;
    int probe_interval_ms;
    pthread_t probe_tid;
    int probe_started;
    volatile int probe_stop;

    /* Optional routing rules (reuses src/geo.c via nk_profile fields) */
    nk_profile route_prof;
    nk_router *router;

    /* Runtime stats, active connections, and control API */
    nk_srv_stats *stats;
    int64_t start_time_s;
    int *active_conns_ptr;

    int max_conns;
    int idle_timeout_ms;
    int handshake_timeout_ms;
} nk_srv_cfg;

/* ------------------------------------------------------------------ */
/* Active connection node (for instant drop-user / drop-ip)            */
/* ------------------------------------------------------------------ */

typedef struct nk_srv_active_conn {
    char email[128];
    char client_ip[48];
    int client_fd;
    int remote_fd;
    int *drop_flag; /* optional atomic flag for multiplexed QUIC sessions */
    struct nk_srv_active_conn *prev;
    struct nk_srv_active_conn *next;
} nk_srv_active_conn;

/* ------------------------------------------------------------------ */
/* Encrypted / plain transport stream (socket + optional TLS/REALITY)  */
/* ------------------------------------------------------------------ */

enum {
    NK_SRV_STREAM_PLAIN = 0,
    NK_SRV_STREAM_TLS,
    NK_SRV_STREAM_REALITY,
    NK_SRV_STREAM_ECH
};

typedef struct nk_srv_stream nk_srv_stream;

struct nk_srv_stream {
    int fd;
    int kind;
    char alpn[32];
    char client_ip[48];
    void *impl;
    pthread_mutex_t wlock;
    int wlock_init;
    /* Optional unread prefix bytes (e.g. from protocol peeking) */
    uint8_t *peek;
    size_t peek_pos;
    size_t peek_len;
};

ssize_t nk_srv_stream_read(nk_srv_stream *s, void *buf, size_t len);
int nk_srv_stream_write_all(nk_srv_stream *s, const void *buf, size_t len);
int nk_srv_stream_pending(const nk_srv_stream *s);
size_t nk_srv_stream_drain_raw(nk_srv_stream *s, void *buf, size_t len);
void nk_srv_stream_shutdown(nk_srv_stream *s);
void nk_srv_stream_close(nk_srv_stream *s);

/* ------------------------------------------------------------------ */
/* Abstract byte stream for VLESS over any transport                   */
/* ------------------------------------------------------------------ */

typedef struct nk_srv_vstream nk_srv_vstream;

struct nk_srv_vstream {
    void *ctx;
    ssize_t (*read)(void *ctx, void *buf, size_t len);
    int (*write)(void *ctx, const void *buf, size_t len);
    void (*close)(void *ctx);
    int (*fd_hint)(void *ctx); /* optional raw fd for fast poll/shutdown, or -1 */
    int (*pending)(void *ctx); /* optional buffered-bytes check before polling fd_hint */
    nk_srv_stream *raw_stream; /* non-NULL only for raw TCP/TLS/REALITY vstreams (Vision) */
    char client_ip[48];
};

/* ------------------------------------------------------------------ */
/* Ed25519 + X.509 certificate (server_ed25519.c)                      */
/* ------------------------------------------------------------------ */

int nk_srv_sha512(const void *data, size_t len, uint8_t out[64]);
void nk_srv_ed25519_pubkey(uint8_t pub[32], const uint8_t seed[32]);
void nk_srv_ed25519_sign(uint8_t sig[64], const uint8_t *msg, size_t msglen,
                         const uint8_t seed[32], const uint8_t pub[32]);

size_t nk_srv_build_reality_cert(uint8_t *out, size_t cap, const uint8_t pub[32],
                                 const uint8_t sig64[64], const char *cn);

/* ------------------------------------------------------------------ */
/* TLS server backend (server_tls.c)                                   */
/* ------------------------------------------------------------------ */

nk_srv_tls_ctx *nk_srv_tls_ctx_new(const nk_srv_inbound *inb, char *err, size_t errlen);
void nk_srv_tls_ctx_free(nk_srv_tls_ctx *ctx);
nk_srv_stream *nk_srv_tls_accept(nk_srv_tls_ctx *ctx, int fd, int timeout_ms,
                                 char *err, size_t errlen);
nk_srv_stream *nk_srv_plain_wrap(int fd);

/* TLS 1.3 ECH server (server_ech.c) */
nk_srv_ech_ctx *nk_srv_ech_ctx_new(const nk_srv_inbound *inb, char *err, size_t errlen);
void nk_srv_ech_ctx_free(nk_srv_ech_ctx *ctx);
nk_srv_stream *nk_srv_ech_accept(nk_srv_ech_ctx *ctx, int fd, int timeout_ms,
                                 char *err, size_t errlen);

/* ------------------------------------------------------------------ */
/* REALITY TLS 1.3 server (server_reality.c)                           */
/* ------------------------------------------------------------------ */

nk_srv_reality_ctx *nk_srv_reality_ctx_new(const nk_srv_inbound *inb, char *err, size_t errlen);
void nk_srv_reality_ctx_free(nk_srv_reality_ctx *ctx);

int nk_srv_reality_accept(nk_srv_reality_ctx *ctx, int fd, int timeout_ms,
                          nk_srv_stream **out_stream, char *err, size_t errlen);

int nk_srv_reality_open_session_id(const uint8_t priv[32], const uint8_t client_pub[32],
                                   const uint8_t client_random[32],
                                   const uint8_t *client_hello, size_t ch_len,
                                   uint8_t auth_key[32], uint8_t plain_out[16]);

/* ------------------------------------------------------------------ */
/* Server-side HTTP/2 engine (server_h2.c)                             */
/* ------------------------------------------------------------------ */

typedef struct {
    char key[64];
    char val[4608];
} nk_srv_hdr;

typedef struct {
    char method[16];
    char path[4096];
    char authority[256];
    char scheme[16];
    nk_srv_hdr *headers;
    size_t nheaders;
} nk_srv_http_req;

typedef struct nk_srv_h2_stream nk_srv_h2_stream;

typedef void (*nk_srv_h2_handler)(nk_srv_h2_stream *st, const nk_srv_http_req *req, void *user);

int nk_srv_h2_serve(nk_srv_stream *s, nk_srv_h2_handler handler, void *user,
                    volatile int *stop);
int nk_srv_h2_send_response(nk_srv_h2_stream *st, int status, const char *content_type,
                            int end_stream);
ssize_t nk_srv_h2_read(nk_srv_h2_stream *st, void *buf, size_t len);
int nk_srv_h2_write(nk_srv_h2_stream *st, const void *buf, size_t len);
void nk_srv_h2_finish(nk_srv_h2_stream *st, int send_grpc_trailers);

int nk_srv_hpack_decode_block(const uint8_t *buf, size_t len, nk_srv_http_req *req);

/* ------------------------------------------------------------------ */
/* Transport dispatch & XHTTP session hub (server_transport.c)         */
/* ------------------------------------------------------------------ */

typedef struct {
    int (*send_response)(void *st, int status, const char *content_type, int end_stream);
    ssize_t (*read)(void *st, void *buf, size_t len);
    int (*write)(void *st, const void *buf, size_t len);
    void (*finish)(void *st, int send_grpc_trailers);
} nk_srv_http_stream_ops;

nk_srv_xhttp_hub *nk_srv_xhttp_hub_new(void);
void nk_srv_xhttp_hub_free(nk_srv_xhttp_hub *hub);
void nk_srv_xhttp_hub_reap(nk_srv_xhttp_hub *hub, int max_idle_ms);

void nk_srv_xhttp_handle_mux_req(nk_srv_cfg *cfg, nk_srv_inbound *inb,
                                 const nk_srv_http_req *req, const char *peer_ip,
                                 void *st, const nk_srv_http_stream_ops *ops,
                                 volatile int *stop);

void nk_srv_handle_stream(nk_srv_cfg *cfg, nk_srv_inbound *inb,
                          nk_srv_stream *s, volatile int *stop);
void nk_srv_anytls_serve(nk_srv_cfg *cfg, nk_srv_inbound *inb, nk_srv_stream *s,
                         volatile int *stop);

/* ------------------------------------------------------------------ */
/* VLESS protocol & relay (server_vless.c)                             */
/* ------------------------------------------------------------------ */

typedef struct {
    int cmd; /* 1=TCP, 2=UDP, 3=MUX(XUDP) */
    char host[256];
    int port;
    char email[128];
    uint8_t uuid[16];
    int is_vision;
} nk_srv_vless_req;

int nk_srv_vless_auth_uuid(nk_srv_inbound *inb, const uint8_t uuid[16],
                           char email_out[128]);
int nk_srv_vless_parse_header(nk_srv_inbound *inb, const uint8_t *buf, size_t len,
                              nk_srv_vless_req *req, size_t *consumed, char *err, size_t errlen);
int nk_srv_xudp_parse_addr(const uint8_t *buf, size_t len, char host[256], int *port);
size_t nk_srv_xudp_encode_reply_hdr(uint8_t out[32], uint16_t sid,
                                    const struct sockaddr_storage *src);
void nk_srv_vless_serve(nk_srv_cfg *cfg, nk_srv_inbound *inb,
                        nk_srv_vstream *vs, volatile int *stop);

nk_srv_outbound *nk_srv_route_outbound(nk_srv_cfg *cfg, nk_srv_inbound *inb, int is_udp,
                                       const char *host, int port, int *blocked_out);
int nk_srv_dial_outbound(const nk_srv_outbound *ob, const char *host, int port, int is_udp,
                         int timeout_ms, char *err, size_t errlen);
int nk_srv_route_and_dial(nk_srv_cfg *cfg, nk_srv_inbound *inb, int is_udp,
                          const char *host, int port, int timeout_ms,
                          nk_srv_outbound **ob_out, int *blocked_out,
                          char *err, size_t errlen);
int nk_srv_check_resolved_block(nk_srv_cfg *cfg, nk_srv_inbound *inb, int is_udp,
                                const char *host, int port, int remote_fd);

/* Chained VLESS outbounds & balancers (server_chain.c) */
int nk_srv_chain_prepare_outbound(nk_srv_outbound *ob, char *err, size_t errlen);
void nk_srv_chain_free_outbound(nk_srv_outbound *ob);
int nk_srv_chain_dial(const nk_srv_outbound *ob, const char *host, int port, int is_udp,
                      int timeout_ms, char *err, size_t errlen);
void nk_srv_chain_start_probes(nk_srv_cfg *cfg);
void nk_srv_chain_stop_probes(nk_srv_cfg *cfg);
size_t nk_srv_balancer_pick(nk_srv_cfg *cfg, int bal_idx, int *out_indices, size_t max_n);

/* ------------------------------------------------------------------ */
/* Hysteria 2 QUIC server (server_hy2.c, enabled with QUIC=1)          */
/* ------------------------------------------------------------------ */

int nk_srv_hy2_auth(nk_srv_inbound *inb, const char *auth, char email_out[128]);
nk_srv_hy2_ctx *nk_srv_hy2_ctx_new(const nk_srv_inbound *inb, char *err, size_t errlen);
void nk_srv_hy2_ctx_free(nk_srv_hy2_ctx *ctx);
void nk_srv_hy2_serve(nk_srv_cfg *cfg, nk_srv_inbound *inb, int *active_conns, volatile int *stop);

/* Shared QUIC TLS attachment helpers (implemented in server_hy2.c when QUIC=1) */
int nk_srv_quic_cc_algo(const nk_srv_hy2_ctx *ctx);
int nk_srv_quic_attach_tls(nk_srv_hy2_ctx *ctx, void *qconn, void **tls_state_out);
void nk_srv_quic_detach_tls(void *tls_state);
int nk_srv_quic_ticket_seal(const uint8_t key[32], uint32_t quic_ver, const uint8_t *in,
                            size_t inlen, uint8_t *out, size_t outcap, size_t *outlen);
int nk_srv_quic_ticket_open(const uint8_t key[32], uint32_t expected_ver, const uint8_t *in,
                            size_t inlen, uint8_t *out, size_t outcap, size_t *outlen);

/* HTTP/3 XHTTP server (server_h3.c, enabled with QUIC=1) */
void nk_srv_h3_serve(nk_srv_cfg *cfg, nk_srv_inbound *inb, int *active_conns, volatile int *stop);

/* ------------------------------------------------------------------ */
/* Dynamic clients, stats, and Unix-socket control API (server_api.c)  */
/* ------------------------------------------------------------------ */

nk_srv_stats *nk_srv_stats_new(void);
void nk_srv_stats_free(nk_srv_stats *st);

int nk_srv_inbound_add_client(nk_srv_inbound *inb, const uint8_t uuid[16], const char *email);
int nk_srv_inbound_add_auth_client(nk_srv_inbound *inb, const char *auth, const char *email);
int nk_srv_inbound_remove_client(nk_srv_inbound *inb, const char *email);
void nk_srv_inbound_free_clients(nk_srv_inbound *inb);

void nk_srv_stats_add_traffic(nk_srv_stats *st, nk_srv_inbound *inb, nk_srv_outbound *ob,
                              const char *email, uint64_t up, uint64_t down);
void nk_srv_conn_register(nk_srv_stats *st, nk_srv_active_conn *node, const char *email,
                          const char *client_ip, int client_fd, int remote_fd);
void nk_srv_conn_unregister(nk_srv_stats *st, nk_srv_active_conn *node);
int nk_srv_drop_user(nk_srv_stats *st, const char *email);
int nk_srv_drop_ip(nk_srv_stats *st, const char *ip);

int nk_srv_api_start(nk_srv_cfg *cfg, const char *socket_path, volatile int *stop,
                     pthread_t *tid_out, char *err, size_t errlen);

/* ------------------------------------------------------------------ */
/* Config parser (server_config.c)                                     */
/* ------------------------------------------------------------------ */

nk_srv_cfg *nk_srv_config_load_file(const char *path, const char *asset_dir,
                                    nk_error *err);
nk_srv_cfg *nk_srv_config_parse(const char *json, size_t len, const char *config_dir,
                                const char *asset_dir, nk_error *err);
void nk_srv_config_free(nk_srv_cfg *cfg);

#endif /* NK_SERVER_H */
