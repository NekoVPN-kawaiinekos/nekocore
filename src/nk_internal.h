/* SPDX-License-Identifier: MPL-2.0 */
#ifndef NK_INTERNAL_H
#define NK_INTERNAL_H

#include "nk.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/socket.h>
#include <stdlib.h>
#include <string.h>

/* ---------- logging ---------- */

enum {
    NK_LOG_ERROR = 0,
    NK_LOG_WARN = 1,
    NK_LOG_INFO = 2,
    NK_LOG_DEBUG = 3
};

void nk_log_set_level(int level);
int nk_log_level(void);
void nk_log(int level, const char *fmt, ...);

#define NK_LOGE(...) nk_log(NK_LOG_ERROR, __VA_ARGS__)
#define NK_LOGW(...) nk_log(NK_LOG_WARN, __VA_ARGS__)
#define NK_LOGI(...) nk_log(NK_LOG_INFO, __VA_ARGS__)
#define NK_LOGD(...) nk_log(NK_LOG_DEBUG, __VA_ARGS__)

/* ---------- errors ---------- */

void nk_err_set(nk_error *err, const char *fmt, ...);

/* ---------- arena ---------- */

typedef struct nk_arena nk_arena;

nk_arena *nk_arena_new(size_t block_size);
void nk_arena_free(nk_arena *a);
void *nk_arena_alloc(nk_arena *a, size_t size);
void *nk_arena_calloc(nk_arena *a, size_t size);
char *nk_arena_strndup(nk_arena *a, const char *s, size_t n);
char *nk_arena_strdup(nk_arena *a, const char *s);
char *nk_arena_printf(nk_arena *a, const char *fmt, ...);

/* ---------- JSON ---------- */

typedef enum {
    NK_JSON_NULL = 0,
    NK_JSON_BOOL,
    NK_JSON_NUMBER,
    NK_JSON_STRING,
    NK_JSON_ARRAY,
    NK_JSON_OBJECT
} nk_json_type;

typedef struct nk_json nk_json;

struct nk_json {
    nk_json_type type;
    union {
        int boolean;
        double number;
        struct {
            const char *ptr;
            size_t len;
        } string;
        struct {
            nk_json **items;
            size_t count;
        } array;
        struct {
            nk_json **keys; /* string nodes */
            nk_json **values;
            size_t count;
        } object;
    } u;
};

nk_json *nk_json_parse(nk_arena *a, const char *data, size_t len, size_t *consumed, nk_error *err);
const nk_json *nk_json_get(const nk_json *obj, const char *key);
const nk_json *nk_json_at(const nk_json *arr, size_t idx);
const char *nk_json_string(const nk_json *v, size_t *len);
int nk_json_int(const nk_json *v, int def);
int nk_json_bool(const nk_json *v, int def);

/* ---------- misc utils ---------- */

int nk_base64_decode(nk_arena *a, const char *in, size_t inlen, char **out, size_t *outlen);
int nk_base64_url_decode(const char *in, size_t inlen, uint8_t *out, size_t cap, size_t *outlen);
int nk_base64_encode_std(const void *in, size_t len, char *out, size_t cap);
char *nk_base64_url_encode(nk_arena *a, const uint8_t *data, size_t len);
int nk_url_decode(nk_arena *a, const char *in, size_t inlen, char **out, size_t *outlen);
char *nk_uri_userinfo(nk_arena *a, const char *raw);
char *nk_url_encode(nk_arena *a, const char *in, size_t inlen);
int nk_parse_hostport(const char *s, char host[256], int *port, int def_port);
int nk_uuid_generate(char out[37]);
int nk_uuid_parse(const char *text, uint8_t out[16]);
uint32_t nk_rand32(void);
int nk_rand_bytes(void *buf, size_t len);
int nk_range_rand(int from, int to);
void nk_memzero(void *buf, size_t len);
int nk_ct_memcmp(const void *a, const void *b, size_t len);
int nk_has_ctl(const char *s);
int nk_has_ctl_or_space(const char *s);

/* Shared by the inbound and download threads. GCC and Clang provide these
 * operations in the C99 mode used by the router and NDK builds. */
static inline int nk_is_stopped(const int *flag)
{
    return __atomic_load_n(flag, __ATOMIC_ACQUIRE);
}

static inline void nk_set_stopped(int *flag)
{
    __atomic_store_n(flag, 1, __ATOMIC_RELEASE);
}

/* ---------- net ---------- */

typedef struct {
    int fd;
} nk_sock;

int nk_tcp_listen(const char *host, int port, char *err, size_t errlen);
void nk_set_protect_socket(int fd);
int nk_protect_fd(int fd);
void nk_set_outbound_mark(uint32_t mark);
int nk_tcp_connect(const char *host, int port, int timeout_ms, char *err, size_t errlen);
int nk_tcp_connect_http(const char *host, int port, int timeout_ms, char *err, size_t errlen);
int nk_udp_connect(const char *host, int port);
int nk_set_nonblock(int fd, int on);
int nk_set_nodelay(int fd);
void nk_set_tcp_keepalive(int fd);
void nk_set_tcp_window_clamp(int fd, int clamp);
int nk_tcp_cc_valid(const char *algo);
void nk_set_default_tcp_cc(const char *algo);
int nk_set_tcp_congestion(int fd, const char *algo);
void nk_set_tcp_notsent_lowat(int fd, uint32_t bytes);
int nk_write_all(int fd, const void *buf, size_t len);
int nk_fd_write_all(int fd, const void *buf, size_t len);
int nk_read_full(int fd, void *buf, size_t len);

/* Optional shared proxy payload counters. Each aligned word is atomic even
 * on ARMv7. Readers compute unsigned deltas modulo 2^32 between samples. */
typedef struct {
    uint32_t ready, down, up;
} nk_traffic;

static inline void nk_count(nk_traffic *t, int down, size_t bytes)
{
    if (t)
        __atomic_fetch_add(down ? &t->down : &t->up, (uint32_t)bytes, __ATOMIC_RELAXED);
}

void nk_runtime_set_traffic(nk_runtime *rt, nk_traffic *traffic);

typedef struct nk_evloop nk_evloop;
nk_evloop *nk_evloop_new(int limit, void (*done)(void *), void *arg, nk_traffic *traffic);
/* On success the loop owns both descriptors and calls done once on close. */
int nk_evloop_submit(nk_evloop *loop, int client, int remote);
void nk_evloop_free(nk_evloop *loop);

/* ---------- TLS ---------- */

typedef struct nk_tls nk_tls;
typedef struct nk_tls_impl nk_tls_impl;
typedef struct nk_reality nk_reality;
typedef struct nk_hy2 nk_hy2;
typedef struct nk_h2mux nk_h2mux;
typedef struct nk_h2mux_stream nk_h2mux_stream;
typedef struct nk_udpmask nk_udpmask;
typedef struct nk_ws nk_ws;
typedef struct nk_grpc nk_grpc;
typedef struct nk_dnstt nk_dnstt;
typedef struct nk_kcp nk_kcp;
typedef struct nk_wg nk_wg;
typedef struct nk_vision_link nk_vision_link;
typedef struct nk_smux_session nk_smux_session;
typedef struct nk_smux_stream nk_smux_stream;
typedef struct nk_smux_pool nk_smux_pool;
typedef struct nk_venc_client nk_venc_client;
typedef struct nk_venc_server nk_venc_server;
typedef struct nk_venc_conn nk_venc_conn;
typedef struct nk_anytls_session nk_anytls_session;
typedef struct nk_anytls_stream nk_anytls_stream;
typedef struct nk_anytls_pool nk_anytls_pool;

typedef struct {
    int enabled;
    int tlshello;
    int sni_split_packet;  /* sing-box tls_fragment: TCP-segment split across SNI + ACK wait */
    int sni_split_record;  /* sing-box tls_record_fragment: TLS record split across SNI */
    int fallback_delay_ms; /* default 500 ms */
    int packets_from, packets_to;
    int len_from, len_to;
    int delay_from, delay_to;
    int max_split_from, max_split_to;
} nk_tcp_frag_spec;

typedef struct {
    uint64_t writes;
    int first_ch_written;
    int dummy_ccs_written;
    int handshake_done;
} nk_tcp_frag_state;

typedef struct {
    const char *sni;
    const char *alpn; /* comma separated, may be NULL */
    int verify;
    int max_tls12;
    int no_pq;
    int exact_records;       /* read exact TLS record boundaries (for XTLS-Vision direct splice) */
    int tcp_window_clamp;
    const char *ca_file;
    const uint8_t *reality_pubkey; /* 32 bytes, enables REALITY when set */
    const uint8_t *reality_shortid;
    size_t reality_shortid_len;
    const char *ech_config;        /* ECHConfigList (base64/PEM) or "auto" / "domain[+https://...]" */
    const nk_tcp_frag_spec *tcp_frag;
    nk_hy2 *hy2;
    nk_h2mux *h2mux;
    nk_dnstt *dnstt;
    nk_wg *wg;
    nk_smux_pool *smux;
    nk_venc_client *venc;
    nk_anytls_pool *anytls;
} nk_tls_cfg;

nk_tls *nk_tls_connect(int fd, const nk_tls_cfg *cfg, char *err, size_t errlen);
ssize_t nk_tls_read(nk_tls *t, void *buf, size_t len);
ssize_t nk_tls_write(nk_tls *t, const void *buf, size_t len);
int nk_tls_pending(const nk_tls *t);
int nk_tls_is_tls13(const nk_tls *t);
void nk_tls_suppress_close_notify(nk_tls *t);
size_t nk_tls_drain_raw(nk_tls *t, void *buf, size_t len);
void nk_tls_close(nk_tls *t);
const char *nk_tls_backend(void);

/* backend (tls_openssl.c / tls_mbedtls.c) */
nk_tls_impl *nk_tls_lib_connect(int fd, const nk_tls_cfg *cfg, char *err, size_t errlen);
ssize_t nk_tls_lib_read(nk_tls_impl *t, void *buf, size_t len);
ssize_t nk_tls_lib_write(nk_tls_impl *t, const void *buf, size_t len);
int nk_tls_lib_pending(const nk_tls_impl *t);
int nk_tls_lib_is_tls13(const nk_tls_impl *t);
void nk_tls_lib_suppress_close_notify(nk_tls_impl *t);
void nk_tls_lib_close(nk_tls_impl *t);
const char *nk_tls_lib_backend(void);
int nk_x509_verify_chain_and_sig(const uint8_t **certs, const size_t *cert_lens, size_t ncerts,
                                 const char *sni, const char *ca_file, int verify,
                                 uint16_t sig_alg, const uint8_t *msg, size_t msg_len,
                                 const uint8_t *sig, size_t sig_len, char *err, size_t errlen);

/* REALITY & TLS 1.3 ECH client (tls13.c) */
nk_reality *nk_reality_connect(int fd, const nk_tls_cfg *cfg, char *err, size_t errlen);
nk_reality *nk_tls13_ech_connect(int fd, const nk_tls_cfg *cfg, int *ech_retry,
                                 char *err, size_t errlen);
ssize_t nk_reality_read(nk_reality *t, void *buf, size_t len);
ssize_t nk_reality_write(nk_reality *t, const void *buf, size_t len);
int nk_reality_pending(const nk_reality *t);
size_t nk_reality_drain_raw(nk_reality *t, void *buf, size_t len);
void nk_reality_close(nk_reality *t);
nk_tls *nk_tls_connect_ex(int fd, const nk_tls_cfg *cfg, int *ech_retry,
                          char *err, size_t errlen);

/* ---------- HTTP/1.1 client connection ---------- */

typedef struct {
    int fd;
    nk_tls *tls;
    const char *label;
    char host[256];
    char *head;
    size_t head_cap, head_len;
    int head_overflow;
    unsigned char *rbuf;
    size_t rcap, rpos, rlen;
    int chunked;
    long long body_left;
    long long chunk_left;
    int chunk_need_crlf;
    int chunk_done;
    int eof;
    int conn_close;
    int status;
    char location[512];
    char ws_accept[64];
    int hdr_upgrade_ws;
    int hdr_conn_upgrade;

    /* HTTP/2 state (one active stream per connection) */
    int h2;
    struct nk_h2_duplex *duplex;
    uint32_t h2_stream;
    uint32_t h2_next_stream;
    int32_t h2_peer_window;
    int32_t h2_peer_stream_window;
    int32_t h2_init_window;
    uint32_t h2_max_frame;
    int h2_headers_done;
    unsigned h2_interim;
    int h2_stream_done;
    unsigned char *h2_frame;
    uint32_t h2_frame_cap;
    uint32_t h2_frame_len;
    uint32_t h2_frame_off;
    uint32_t h2_frame_flow;
    uint8_t h2_frame_type;
    uint8_t h2_frame_flags;
    uint32_t h2_frame_sid;
    unsigned char *h2_hpack;
    size_t h2_hpack_cap;
    unsigned char *h2_wbuf;
    size_t h2_wbuf_cap;
    uint32_t h2_recv_conn_unacked;
    uint32_t h2_recv_stream_unacked;
} nk_hconn;

/* A raw or upgraded stream may have read ahead of the socket. */
static inline int nk_hconn_pending(const nk_hconn *c)
{
    return c->rpos < c->rlen || (c->tls && nk_tls_pending(c->tls));
}

int nk_hconn_open_raw(nk_hconn *c, const char *host, int port, const nk_tls_cfg *tls,
                      char *err, size_t errlen);
int nk_hconn_open(nk_hconn *c, const char *host, int port, const nk_tls_cfg *tls, int h2,
                  char *err, size_t errlen);
void nk_hconn_close(nk_hconn *c);
int nk_hconn_reusable(const nk_hconn *c);
int nk_hconn_write(nk_hconn *c, const void *buf, size_t len, char *err, size_t errlen);
int nk_hconn_printf(nk_hconn *c, char *err, size_t errlen, const char *fmt, ...);
/* Sends a prepared HTTP/1.1 request head. In HTTP/2 mode it is translated
 * into HPACK + HEADERS/CONTINUATION frames. has_body says whether DATA
 * frames will follow. */
int nk_hconn_send_head(nk_hconn *c, const char *head, size_t len, int has_body, char *err,
                       size_t errlen);
/* Marks the end of a request body (HTTP/2 END_STREAM). No-op for HTTP/1.1. */
int nk_hconn_end_request(nk_hconn *c, char *err, size_t errlen);
int nk_hconn_read_response(nk_hconn *c, char *err, size_t errlen);
int nk_http1_response(nk_hconn *c, FILE *headers, char *err, size_t errlen);
ssize_t nk_hconn_read_body(nk_hconn *c, void *buf, size_t len);
int nk_hconn_drain(nk_hconn *c);

/* HTTP/2 internals (h2.c) */
int nk_h2_init(nk_hconn *c, char *err, size_t errlen);
int nk_h2_indexed_status(const uint8_t *frame, size_t len, uint8_t flags);
int nk_h2_enable_duplex(nk_hconn *c);
void nk_h2_free_duplex(nk_hconn *c);
int nk_h2_encode_head(const char *head, size_t len, int is_tls, unsigned char **out, size_t *cap,
                      char *err, size_t errlen);
int nk_h2_send_head(nk_hconn *c, const char *head, size_t len, int has_body, char *err,
                    size_t errlen);
int nk_h2_send_data(nk_hconn *c, const void *data, size_t len, char *err, size_t errlen);
int nk_h2_end_stream(nk_hconn *c, char *err, size_t errlen);
int nk_h2_read_response(nk_hconn *c, char *err, size_t errlen);
ssize_t nk_h2_read_body(nk_hconn *c, void *buf, size_t len);
int nk_h2_drain(nk_hconn *c);

/* ---------- outbound / config model ---------- */

enum {
    NK_NET_TCP = 0,
    NK_NET_XHTTP,
    NK_NET_HY2,
    NK_NET_WS,
    NK_NET_HTTPUPGRADE,
    NK_NET_GRPC,
    NK_NET_DNSTT,
    NK_NET_WG,
    NK_NET_ANYTLS
};

typedef struct {
    uint32_t lo;
    uint32_t hi;
} nk_u32_range;

typedef struct {
    int jc, jmin, jmax;
    int s1, s2, s3, s4;
    nk_u32_range h1, h2, h3, h4;
    char *i_spec[5];
    char *header_protection_key;
    nk_u32_range content_pad;
    nk_u32_range rekey_after_s;
    nk_u32_range rekey_timeout_s;
    nk_u32_range reject_after_s;
    nk_u32_range keepalive_s;
    nk_u32_range max_hs_attempts;
    int random_trailers;
    int disable_cookies;
} nk_awg_opts;

enum {
    NK_DNSTT_ENC_BASE32 = 0,
    NK_DNSTT_ENC_BASE36,
    NK_DNSTT_ENC_HEX
};

enum {
    NK_UDP_MASK_NONE = 0,
    NK_UDP_MASK_SALAMANDER,
    NK_UDP_MASK_MKCP_ORIG,
    NK_UDP_MASK_MKCP_AES128GCM,
    NK_UDP_MASK_HEADER_DNS,
    NK_UDP_MASK_HEADER_DTLS,
    NK_UDP_MASK_HEADER_SRTP,
    NK_UDP_MASK_HEADER_UTP,
    NK_UDP_MASK_HEADER_WECHAT,
    NK_UDP_MASK_HEADER_WG,
    NK_UDP_MASK_NOISE
};

typedef struct {
    int rand_min, rand_max;
    int range_min, range_max;
    uint8_t *packet;
    size_t packet_len;
    int delay_min, delay_max;
} nk_noise_item;

typedef struct {
    uint16_t from;
    uint16_t to;
} nk_port_range;

typedef struct {
    int type;
    char *password;
    char *domain;
    nk_noise_item *noise;
    size_t nnoise;
    int reset_min, reset_max;
} nk_udp_mask_spec;

enum {
    NK_SEC_NONE = 0,
    NK_SEC_TLS,
    NK_SEC_REALITY
};

typedef struct {
    char *key;
    char *value;
} nk_kv;

typedef struct nk_outbound nk_outbound;
struct nk_outbound {
    char *tag;
    char *addr;
    int port;
    char *uuid;
    char *auth;
    char *flow;
    char *vless_encryption;

    int network;
    int security;
    char *sni;
    char *alpn;
    int allow_insecure;
    int tls_max12;
    char *fingerprint;
    char *ech_config; /* ECHConfigList (base64/PEM) or "auto" / "domain[+https://...]" */

    /* xhttp */
    char *xp_host;
    char *xp_path;
    char *xp_mode;
    char *up_method;
    char *down_method;
    char *up_placement;
    char *up_key;
    int up_chunk;
    int sc_max_post; /* 0 selects the placement-specific default */
    int sc_min_ms;
    int sc_min_ms_to;
    int no_grpc_header;
    int separate_download;
    nk_outbound *dl_ob;
    char *sess_placement, *sess_key;
    char *seq_placement, *seq_key;

    /* xmux */
    int xmux_keepalive_sec;
    int xmux_max_conns;
    int xmux_max_req_from, xmux_max_req_to;
    int xmux_max_sec_from, xmux_max_sec_to;

    /* sing-mux (smux v2) */
    int smux_enabled;
    int smux_padding;
    int smux_max_conns;
    int smux_max_streams;

    /* padding */
    int pad_obfs;
    char *pad_placement;
    char *pad_key;
    char *pad_header;
    char *pad_method;
    int pad_from, pad_to;

    nk_kv *headers;
    size_t nheaders;

    /* reality */
    char *r_pubkey;
    char *r_shortid;
    char *r_spiderx;
    int no_pq;

    /* ws / httpupgrade / grpc */
    int ws_ed;
    char *grpc_service;
    char *grpc_authority;
    int grpc_multi;

    /* finalmask */
    nk_udp_mask_spec *udp_masks;
    size_t nudp_masks;
    nk_tcp_frag_spec tcp_frag;

    /* dnstt / noizdns */
    char *dnstt_domain;
    char *dnstt_pubkey;
    char *dnstt_resolver;
    char *dnstt_doh;
    char *dnstt_doh_ip;
    int dnstt_enc;
    int dnstt_mtu;
    int dnstt_raw;
    uint32_t fwmark; /* streamSettings.sockopt.mark */
    int tcp_window_clamp; /* streamSettings.sockopt.tcpWindowClamp */
    char *tcp_cc; /* streamSettings.sockopt.tcpCongestion */
    char *hy2_congestion; /* streamSettings.finalmask.quicParams.congestion */
    uint64_t hy2_up_bps; /* Hysteria 2 Brutal upload bandwidth in bytes/sec */
    uint64_t hy2_down_bps; /* Hysteria 2 Brutal download bandwidth in bytes/sec */
    int hy2_brutal_no_loss_comp; /* brutalDisableLossCompensation */
    nk_port_range *hy2_ports; /* Hysteria 2 port hopping ranges (mport / ports) */
    size_t nhy2_ports;
    int hy2_hop_interval_s; /* seconds between port hops (0 = default 30s) */

    /* wireguard / amneziawg */
    char *wg_privkey;
    char *wg_pubkey;
    char *wg_psk;
    char *wg_local_v4;
    char *wg_local_v6;
    char *wg_dns;
    int wg_mtu;
    int wg_keepalive;
    uint8_t wg_reserved[3];
    int wg_has_reserved;
    nk_awg_opts awg;

    /* anytls */
    int anytls_idle_timeout_s;
    int anytls_min_idle;
    char *anytls_client_meta;
};

enum {
    NK_IN_SOCKS = 0,
    NK_IN_HTTP,
    NK_IN_TPROXY,
    NK_IN_DOKODEMO,
    NK_IN_REDIRECT
};

typedef struct {
    int type;
    char *tag;
    char *listen;
    int port;
    char *dest_host; /* dokodemo-door target */
    int dest_port;
    char *user; /* optional inbound auth */
    char *pass;
    int proto_mask; /* 1=tcp, 2=udp, 3=both */
} nk_inbound;

enum {
    NK_ROUTE_PROXY = 0,
    NK_ROUTE_DIRECT = 1,
    NK_ROUTE_BLOCK = 2
};

typedef struct {
    char *tag;
    char *path;
    char *format; /* "binary", "source", or NULL (auto by extension/magic) */
} nk_ruleset_spec;

typedef struct {
    char **domains; /* Xray prefixes (geosite:, ext:, domain:, full:, keyword:, regexp:) or bare */
    size_t ndomains;
    char **domain_suffix;
    size_t ndomain_suffix;
    char **domain_keyword;
    size_t ndomain_keyword;
    char **domain_regex;
    size_t ndomain_regex;
    char **ips; /* geoip:, ext:, or CIDR/IP */
    size_t nips;
    char **rule_sets; /* sing-box rule_set tags */
    size_t nrule_sets;
    char **inbound_tags;
    size_t ninbound_tags;
    char *port_spec; /* e.g. "53,80,443,1000-2000" */
    int proto_mask; /* 0=any, 1=tcp, 2=udp, 3=both */
    int ip_is_private;
    int invert;
    int action; /* NK_ROUTE_PROXY | NK_ROUTE_DIRECT | NK_ROUTE_BLOCK */
} nk_route_rule_spec;

typedef struct {
    char *remark;
    nk_outbound *outbounds;
    size_t nout;
    nk_inbound *inbounds;
    size_t ninbounds;
    char *socks_listen;
    char *tun_name; /* optional Xray JSON protocol:"tun" inbound */
    char *tun_tag;
    int tun_mtu;
    nk_ruleset_spec *rule_sets;
    size_t nrule_sets;
    nk_route_rule_spec *route_rules;
    size_t nroute_rules;
    int default_action; /* NK_ROUTE_PROXY | NK_ROUTE_DIRECT | NK_ROUTE_BLOCK */
    char *config_dir; /* directory containing the loaded config file, if any */
    nk_tcp_frag_spec direct_frag; /* optional TLS fragmentation on direct/freedom outbound */
} nk_profile;

struct nk_config {
    nk_arena *arena;
    nk_profile *profiles;
    size_t nprofiles;
};

/* Resolved XHTTP behaviour used by the runtime. */
enum {
    NK_MODE_PACKET_UP = 0,
    NK_MODE_STREAM_ONE,
    NK_MODE_STREAM_UP
};

typedef struct {
    int mode;
    const char *path;
    const char *host;
    const char *method;
    const char *down_method;
    int data_in_header;
    int data_in_cookie;
    int data_in_query;
    const char *data_key;
    int post_size;
    int min_interval_ms;
    int min_interval_to;
    int pad_obfs;
    const char *pad_placement;
    const char *pad_key;
    const char *pad_header;
    const char *pad_method;
    int pad_from, pad_to;
    const char *sess_placement;
    const char *sess_key;
    const char *seq_placement;
    const char *seq_key;
} nk_xhttp_opts;

void nk_xhttp_resolve(const nk_outbound *ob, nk_xhttp_opts *out);
int nk_xhttp_build_stream_one_head(const nk_outbound *ob, const nk_xhttp_opts *o, const char *host,
                                   char *buf, size_t cap, size_t *out_len, char *err,
                                   size_t errlen);

typedef struct nk_xhttp nk_xhttp;

nk_xhttp *nk_xhttp_new(const nk_outbound *ob, const nk_tls_cfg *tls, int h2);
void nk_xhttp_abort(nk_xhttp *x);
void nk_xhttp_free(nk_xhttp *x);
int nk_xhttp_open_down(nk_xhttp *x, char *err, size_t errlen);
int nk_xhttp_wait_headers(nk_xhttp *x, char *err, size_t errlen);
int nk_xhttp_begin_down(nk_xhttp *x, char *err, size_t errlen);
int nk_xhttp_down_fd(const nk_xhttp *x);
ssize_t nk_xhttp_read(nk_xhttp *x, void *buf, size_t len);
int nk_xhttp_post(nk_xhttp *x, const void *data, size_t len, char *err, size_t errlen);
int nk_xhttp_packet_size(const nk_xhttp *x);

/* Multiplexed HTTP/2 pool for XHTTP stream-one and packet-up (h2mux.c) */
typedef int (*nk_h2mux_dial_fn)(void *ctx, int *fd, nk_tls **tls, char *err, size_t errlen);
nk_h2mux *nk_h2mux_new(const nk_outbound *ob, const nk_tls_cfg *tls, int max_conns);
nk_h2mux *nk_h2mux_new_custom(const nk_outbound *ob, const nk_tls_cfg *tls, int max_conns,
                              nk_h2mux_dial_fn dial, void *dial_ctx);
int nk_h2mux_is_stream_one(const nk_h2mux *m);
int nk_h2mux_has_pump(const nk_h2mux *m);
int nk_h2mux_socket(nk_h2mux *m, const char *host, int port, char *err, size_t errlen);
void nk_h2mux_stop(nk_h2mux *m);
void nk_h2mux_free(nk_h2mux *m);
int nk_h2mux_packet_size(const nk_h2mux *m);
nk_h2mux_stream *nk_h2mux_open(nk_h2mux *m, char *err, size_t errlen);
nk_h2mux_stream *nk_h2mux_open_head(nk_h2mux *m, const char *head, size_t head_len, int has_body,
                                    int discard_body, char *err, size_t errlen);
int nk_h2mux_wait_headers(nk_h2mux_stream *s, char *err, size_t errlen);
int nk_h2mux_stream_retryable(const nk_h2mux_stream *s);
int nk_h2mux_poll_done(nk_h2mux_stream *s, int wait, char *err, size_t errlen);
int nk_h2mux_begin_down(nk_h2mux_stream *s, char *err, size_t errlen);
ssize_t nk_h2mux_read(nk_h2mux_stream *s, void *buf, size_t len);
int nk_h2mux_write(nk_h2mux_stream *s, const void *data, size_t len, char *err, size_t errlen);
int nk_h2mux_write_end(nk_h2mux_stream *s, const void *data, size_t len, int end_stream,
                       char *err, size_t errlen);
void nk_h2mux_abort(nk_h2mux_stream *s);
void nk_h2mux_close(nk_h2mux_stream *s);

/* xtaci/smux v2 + sing-mux (sp.mux.sing-box.arpa:444) multiplexer (smux.c) */
#define NK_SINGMUX_HOST "sp.mux.sing-box.arpa"
#define NK_SINGMUX_PORT 444
#define NK_SINGMUX_PROTO_SMUX 0
#define NK_SINGMUX_FLAG_UDP 0x0001u
#define NK_SINGMUX_FLAG_ADDR 0x0002u
#define NK_SINGMUX_STATUS_OK 0
#define NK_SINGMUX_STATUS_ERR 1

typedef struct {
    void *ctx;
    ssize_t (*read)(void *ctx, void *buf, size_t len);
    int (*write_all)(void *ctx, const void *buf, size_t len);
    void (*shutdown)(void *ctx);
    void (*close)(void *ctx);
    int (*poll_read)(void *ctx, int timeout_ms);
} nk_smux_io;

typedef struct {
    int is_server;
    int version; /* 1 or 2 (default 2) */
    uint32_t max_stream_buf;
    uint32_t max_recv_buf;
    uint32_t keepalive_ms;
    uint32_t timeout_ms;
    uint32_t max_streams;
} nk_smux_cfg;

typedef struct {
    nk_smux_io inner;
    int owned;
    int rd_ops;
    size_t rd_rem;
    size_t rd_pad;
    int wr_ops;
    uint8_t *wbuf;
    size_t wcap;
} nk_singmux_pad;

void nk_singmux_pad_init(nk_singmux_pad *p, nk_smux_io inner, int owned);
nk_smux_io nk_singmux_pad_io(nk_singmux_pad *p);

size_t nk_singmux_encode_session_req(uint8_t *buf, size_t cap, int padding);
int nk_singmux_write_session_req(const nk_smux_io *io, int padding);
int nk_singmux_read_session_req(const nk_smux_io *io, int *proto_out, int *padding_out);
size_t nk_singmux_encode_stream_req(uint8_t *buf, size_t cap, int is_udp, const char *host,
                                    int port);
int nk_singmux_read_stream_req(nk_smux_stream *st, int *is_udp, int *packet_addr, char host[256],
                               int *port);
int nk_singmux_read_stream_resp(nk_smux_stream *st, char *err, size_t errlen);
int nk_singmux_write_stream_resp_err(nk_smux_stream *st, const char *msg);

/* On success the session owns io. On failure the caller must close it. */
nk_smux_session *nk_smux_session_new(nk_smux_io io, const nk_smux_cfg *cfg);
int nk_smux_session_dead(nk_smux_session *s);
uint32_t nk_smux_session_active(nk_smux_session *s);
/* The owner calls exactly one close. Wait for the reader when the transport
 * borrows caller-owned state or when shutting down the pool. */
void nk_smux_session_close(nk_smux_session *s);
void nk_smux_session_wait_close(nk_smux_session *s);
nk_smux_stream *nk_smux_session_open(nk_smux_session *s, char *err, size_t errlen);
nk_smux_stream *nk_smux_session_accept(nk_smux_session *s, int timeout_ms);
ssize_t nk_smux_stream_read(nk_smux_stream *st, void *buf, size_t len);
int nk_smux_stream_write(nk_smux_stream *st, const void *data, size_t len, char *err,
                         size_t errlen);
void nk_smux_stream_abort(nk_smux_stream *st);
void nk_smux_stream_close(nk_smux_stream *st);
uint32_t nk_smux_stream_id(const nk_smux_stream *st);

nk_smux_pool *nk_smux_pool_new(const nk_outbound *ob, const nk_tls_cfg *tls, int max_conns,
                               int padding);
nk_smux_stream *nk_smux_pool_open(nk_smux_pool *p, const char *host, int port, int is_udp,
                                  char *err, size_t errlen);
int nk_smux_stream_begin_down(nk_smux_stream *st, char *err, size_t errlen);
void nk_smux_pool_stop(nk_smux_pool *p);
void nk_smux_pool_free(nk_smux_pool *p);

nk_hy2 *nk_hy2_new(const nk_outbound *ob, const char *ca_file, int max_conns,
                   const char *cc_override);
void nk_hy2_stop(nk_hy2 *client);
void nk_hy2_free(nk_hy2 *client);
int nk_hy2_open(nk_hy2 *client, const char *host, int port, int udp);

/* Finalmask: BLAKE2b-256, UDP packet mask pipeline, TCP fragmenter (finalmask.c) */
void nk_blake2b256(const void *data, size_t len, uint8_t out[32]);
nk_udpmask *nk_udpmask_new(const nk_udp_mask_spec *specs, size_t count);
void nk_udpmask_free(nk_udpmask *m);
size_t nk_udpmask_overhead(const nk_udpmask *m);
void nk_udpmask_send_noise(nk_udpmask *m, int fd);
ssize_t nk_udpmask_encode(nk_udpmask *m, const uint8_t *in, size_t inlen, uint8_t *out,
                          size_t outcap);
ssize_t nk_udpmask_decode(nk_udpmask *m, const uint8_t *in, size_t inlen, uint8_t *out,
                          size_t outcap);
int nk_tls_find_sni(const uint8_t *buf, size_t len, size_t *sni_off, size_t *sni_len);
ssize_t nk_tcp_frag_write(int fd, nk_tcp_frag_state *st, const nk_tcp_frag_spec *spec,
                          const void *buf, size_t len);

/* WebSocket & HTTPUpgrade VLESS transport (ws.c) */
nk_ws *nk_ws_new(const nk_outbound *ob, const nk_tls_cfg *tls);
void nk_ws_free(nk_ws *w);
int nk_ws_open(nk_ws *w, char *err, size_t errlen);
int nk_ws_begin_down(nk_ws *w, char *err, size_t errlen);
int nk_ws_fd(const nk_ws *w);
int nk_ws_pending(const nk_ws *w);
ssize_t nk_ws_read(nk_ws *w, void *buf, size_t len);
int nk_ws_write(nk_ws *w, const void *data, size_t len, char *err, size_t errlen);

/* gRPC over HTTP/2 VLESS transport (grpc.c) */
nk_grpc *nk_grpc_new(const nk_outbound *ob, const nk_tls_cfg *tls);
void nk_grpc_free(nk_grpc *g);
int nk_grpc_open(nk_grpc *g, char *err, size_t errlen);
int nk_grpc_wait_headers(nk_grpc *g, char *err, size_t errlen);
int nk_grpc_begin_down(nk_grpc *g, char *err, size_t errlen);
int nk_grpc_fd(const nk_grpc *g);
ssize_t nk_grpc_read(nk_grpc *g, void *buf, size_t len);
int nk_grpc_write(nk_grpc *g, const void *data, size_t len, char *err, size_t errlen);

/* DNSTT / NoizDNS: BLAKE2s + Noise NK (dnstt_noise.c), KCP (dnstt_kcp.c), tunnel (dnstt.c) */
typedef struct {
    int is_initiator;
    int established;
    uint8_t h[32];
    uint8_t ck[32];
    uint8_t rs[32];
    uint8_t s_priv[32], s_pub[32];
    uint8_t e_priv[32], e_pub[32];
    struct nk_aead_ctx *tx_ctx;
    struct nk_aead_ctx *rx_ctx;
    uint64_t tx_nonce;
    uint64_t rx_nonce;
} nk_noise_nk;

void nk_blake2s256(const void *data, size_t len, uint8_t out[32]);
void nk_noise_nk_init_client(nk_noise_nk *st, const uint8_t server_pub[32]);
void nk_noise_nk_init_server(nk_noise_nk *st, const uint8_t server_priv[32]);
void nk_noise_nk_free(nk_noise_nk *st);
int nk_noise_nk_write_msg1(nk_noise_nk *st, uint8_t out[48]);
int nk_noise_nk_server_handshake(nk_noise_nk *st, const uint8_t msg1[48], uint8_t msg2[48]);
int nk_noise_nk_read_msg2(nk_noise_nk *st, const uint8_t msg2[48]);
int nk_noise_nk_encrypt(nk_noise_nk *st, const uint8_t *plain, size_t len, uint8_t *out,
                        size_t *outlen);
int nk_noise_nk_decrypt(nk_noise_nk *st, const uint8_t *cipher, size_t len, uint8_t *out,
                        size_t *outlen);

typedef int (*nk_kcp_output_fn)(const uint8_t *buf, size_t len, void *user);
nk_kcp *nk_kcp_new(uint32_t conv, int learn_conv, uint32_t mtu, nk_kcp_output_fn out, void *user);
void nk_kcp_free(nk_kcp *k);
int nk_kcp_send(nk_kcp *k, const uint8_t *data, size_t len);
ssize_t nk_kcp_recv(nk_kcp *k, uint8_t *buf, size_t len);
int nk_kcp_input(nk_kcp *k, const uint8_t *data, size_t size);
void nk_kcp_update(nk_kcp *k, uint32_t current);
void nk_kcp_flush(nk_kcp *k);
int nk_kcp_dead(const nk_kcp *k);
uint32_t nk_kcp_waitsnd(const nk_kcp *k);

size_t nk_dnstt_encode_base32(const uint8_t *in, size_t len, char *out, size_t cap);
ssize_t nk_dnstt_decode_base32(const char *in, uint8_t *out, size_t cap);
size_t nk_dnstt_encode_base36(const uint8_t *in, size_t len, char *out, size_t cap);
ssize_t nk_dnstt_decode_base36(const char *in, uint8_t *out, size_t cap);
size_t nk_dnstt_dns_capacity(const char *domain, int enc_mode);
size_t nk_dnstt_effective_mtu(const char *domain, int enc_mode, int custom_mtu);
ssize_t nk_dnstt_build_query(const uint8_t client_id[8], const uint8_t *kcp_pkt, size_t kcp_len,
                             int is_poll, int enc_mode, const char *domain, uint8_t *out,
                             size_t outcap);
int nk_dnstt_parse_response(const uint8_t *resp, size_t len,
                            void (*on_pkt)(const uint8_t *pkt, size_t plen, void *ctx), void *ctx);

nk_dnstt *nk_dnstt_new(const nk_outbound *ob, const char *ca_file, int insecure);
void nk_dnstt_stop(nk_dnstt *d);
void nk_dnstt_free(nk_dnstt *d);
int nk_dnstt_open(nk_dnstt *d, const char *host, int port);

/* XTLS-Vision (xtls-rprx-vision / xtls-rprx-vision-udp443) + XUDP (vision.c) */
typedef struct {
    int raw_fd;
    ssize_t (*tls_read)(void *ctx, void *buf, size_t len);
    ssize_t (*tls_write)(void *ctx, const void *buf, size_t len);
    void (*suppress_close_notify)(void *ctx);
    size_t (*drain_raw)(void *ctx, void *buf, size_t len);
    void *ctx;
} nk_vision_io;

typedef struct {
    pthread_mutex_t lock;
    int lock_init;
    uint8_t uuid[16];
    int is_server;

    int filter_left;
    int is_tls;
    int is_tls12_or_above;
    int enable_xtls;
    uint16_t cipher;
    int32_t rem_server_hello;
    uint8_t sh_tail[5];
    size_t sh_tail_len;

    int write_uuid_sent;
    int writer_direct;
    int writer_plain;
    int write_filter_tls;
    size_t wr_app_rem;

    int read_uuid_seen;
    int reader_direct;
    int reader_plain;
    int read_filter_tls;
    int unpad_mode;
    uint8_t unpad_cmd;
    size_t unpad_content_rem;
    size_t unpad_pad_rem;
    uint8_t dec_buf[16384];
    size_t dec_pos, dec_len;
    uint8_t raw_buf[16384 + 256];
    size_t raw_pos, raw_len;
} nk_vision_state;

int nk_vision_is_flow(const char *flow);
void nk_vision_init(nk_vision_state *st, const uint8_t uuid[16], int is_server);
void nk_vision_destroy(nk_vision_state *st);
void nk_vision_filter_tls(nk_vision_state *st, const uint8_t *buf, size_t len);
int nk_vision_write(nk_vision_state *st, const nk_vision_io *io,
                    const uint8_t *prefix, size_t prefix_len,
                    const uint8_t *data, size_t len, char *err, size_t errlen);
ssize_t nk_vision_read(nk_vision_state *st, const nk_vision_io *io, uint8_t *buf, size_t len);
size_t nk_xudp_encode_packet(uint8_t *out, size_t cap, int is_first,
                             const uint8_t global_id[8], const char *host, int port,
                             const uint8_t *payload, size_t plen);

nk_vision_link *nk_vision_link_new(const nk_outbound *ob, const nk_tls_cfg *tls);
int nk_vision_link_open(nk_vision_link *v, const nk_outbound *ob, const uint8_t uuid[16],
                        const char *host, int port, int udp, char *err, size_t errlen);
int nk_vision_link_fd(const nk_vision_link *v);
void nk_vision_link_abort(nk_vision_link *v);
void nk_vision_link_free(nk_vision_link *v);
int nk_vision_link_begin_down(nk_vision_link *v, char *err, size_t errlen);
ssize_t nk_vision_link_read(nk_vision_link *v, void *buf, size_t len);
int nk_vision_link_write(nk_vision_link *v, const void *data, size_t len, char *err, size_t errlen);
int nk_vision_link_post_udp(nk_vision_link *v, const uint8_t *data, size_t len, char *err,
                            size_t errlen);

size_t nk_vless_build_request_flow(unsigned char *buf, size_t cap, const uint8_t uuid[16],
                                   int command, const char *host, int port, const char *flow);

/* Destination stream shared by local listeners and the TUN adapter. */
typedef struct nk_link nk_link;
nk_link *nk_link_new(const nk_outbound *ob, const nk_tls_cfg *tls, int h2);
int nk_link_open(nk_link *x, const char *host, int port, int udp, uint8_t header[320],
                 size_t *hlen, char *err, size_t errlen);
void nk_link_abort(nk_link *x);
void nk_link_free(nk_link *x);
int nk_link_down_fd(const nk_link *x);
int nk_link_begin_down(nk_link *x, char *err, size_t errlen);
ssize_t nk_link_read(nk_link *x, void *buf, size_t len);
int nk_link_post(nk_link *x, const void *data, size_t len, char *err, size_t errlen);
int nk_link_packet_size(const nk_link *x);
int nk_link_post_udp(nk_link *x, uint8_t *scratch, const uint8_t *header, size_t hlen,
                     const uint8_t *data, size_t len);

typedef struct {
    char hwid[64], version[128], model[256], connect_host[256];
} nk_sub_device;

int nk_fetch_url(const char *url, const char *ua, int insecure, const char *ca_file,
                 const nk_sub_device *device, FILE *out, char *err, size_t errlen);
int nk_fetch_api(const char *path, const char *connect_host, const char *bearer,
                 const char *method, const void *body, size_t body_len, FILE *out,
                 char *err, size_t errlen);

void nk_probe_tunnel(nk_runtime *rt, int fd);

typedef struct nk_router nk_router;

int nk_zlib_inflate(const uint8_t *in, size_t in_len, size_t max_out,
                    uint8_t **out_ptr, size_t *out_len);

nk_router *nk_router_build(const nk_profile *prof, const char *asset_dir,
                           char *err, size_t errlen);
void nk_router_free(nk_router *r);
int nk_router_has_rules(const nk_router *r);
int nk_router_needs_sniff(const nk_router *r);
int nk_router_match(const nk_router *r, const char *inbound_tag, int is_udp,
                    const char *host, const char *ip_str, int port);
int nk_sniff_host(const uint8_t *data, size_t len, char out[256]);
int nk_ip_is_literal(const char *host);

#define NK_VNET_HEADER 10
int nk_tun_run(int tun_fd, int mtu, int vnet, int control, int max_conns, const nk_outbound *ob, const nk_tls_cfg *tls, int h2,
               const nk_router *router, const char *tun_tag, volatile int *stop, char *err, size_t errlen);
int nk_control_notify_ready(int control);

/* ---------- SOCKS5 inbound ---------- */

int nk_socks5_greeting(int fd, const char *user, const char *pass, char *err, size_t errlen);
int nk_socks5_request(int fd, int *cmd, char host[256], int *port, char *err, size_t errlen);
int nk_socks5_reply(int fd, int rep, const char *bind_host, int bind_port, char *err,
                    size_t errlen);

/* SOCKS5 UDP ASSOCIATE relay. tcp_fd is the control connection, already past
 * the greeting/request; this binds the relay socket, answers the request and
 * pumps datagrams until the control connection closes. */
typedef enum {
    NK_UDP_SOCKS = 0, /* tcp_fd is the SOCKS control connection; udp_fd ignored */
    NK_UDP_DNS        /* udp_fd is an already-bound socket; fixed target */
} nk_udp_kind;

int nk_udp_relay(nk_udp_kind kind, int tcp_fd, int udp_fd, const char *fixed_host,
                 int fixed_port, const nk_outbound *ob, const nk_tls_cfg *tls, int h2,
                 const nk_router *router, const char *in_tag, volatile int *stop, nk_traffic *traffic,
                 char *err, size_t errlen);

/* ---------- crypto primitives (crypto.c) ---------- */

enum {
    NK_AEAD_AES128GCM = 0,
    NK_AEAD_AES256GCM,
    NK_AEAD_CHACHA20POLY1305
};

int nk_sha1(const void *data, size_t len, uint8_t out[20]);
int nk_sha256(const void *data, size_t len, uint8_t out[32]);
int nk_sha512(const void *data, size_t len, uint8_t out[64]);
int nk_ed25519_verify(const uint8_t sig[64], const uint8_t *msg, size_t msglen,
                      const uint8_t pub[32]);
int nk_hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *data, size_t datalen,
                   uint8_t out[32]);
int nk_hmac_sha512(const uint8_t *key, size_t keylen, const uint8_t *data, size_t datalen,
                   uint8_t out[64]);
int nk_hkdf_extract_sha256(const uint8_t *salt, size_t saltlen, const uint8_t *ikm,
                          size_t ikmlen, uint8_t out[32]);
int nk_hkdf_expand_sha256(const uint8_t *prk, const uint8_t *info, size_t infolen,
                         uint8_t *out, size_t outlen);
int nk_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
int nk_x25519_base(uint8_t out[32], const uint8_t scalar[32]);
int nk_x25519_keypair(uint8_t pub[32], uint8_t priv[32]);
int nk_x25519_shared(uint8_t out[32], const uint8_t priv[32], const uint8_t peer[32]);
int nk_aead_seal(int alg, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad,
                 size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                 size_t *outlen);
int nk_aead_open(int alg, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad,
                 size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                 size_t *outlen);

int nk_cpu_has_aes_hw(void);
int nk_cpu_has_avx2(void);
int nk_cpu_has_neon(void);
int nk_prefer_aes(void);
typedef struct nk_aead_ctx nk_aead_ctx;
/* Output capacity must be n + 17 bytes. */
int nk_aead_ctx_seal_tls13(nk_aead_ctx *c, const uint8_t nonce[12], const uint8_t hdr[5],
                           const uint8_t *data, size_t n, uint8_t type, uint8_t *out,
                           size_t *outlen);
nk_aead_ctx *nk_aead_ctx_new(int alg, const uint8_t *key);
void nk_aead_ctx_free(nk_aead_ctx *ctx);
int nk_aead_ctx_seal(nk_aead_ctx *ctx, const uint8_t *nonce, const uint8_t *aad,
                     size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                     size_t *outlen);
int nk_aead_ctx_open(nk_aead_ctx *ctx, const uint8_t *nonce, const uint8_t *aad,
                     size_t aadlen, const uint8_t *in, size_t inlen, uint8_t *out,
                     size_t *outlen);

typedef struct nk_aes256_ctr nk_aes256_ctr;
nk_aes256_ctr *nk_aes256_ctr_new(const uint8_t key[32], const uint8_t iv[16]);
int nk_aes256_ctr_xor(nk_aes256_ctr *c, const uint8_t *in, uint8_t *out, size_t len);
void nk_aes256_ctr_free(nk_aes256_ctr *c);

/* ---------- ML-KEM-768 (third_party/mlkem) ---------- */

#define NK_MLKEM768_EK 1184
#define NK_MLKEM768_DK 2400
#define NK_MLKEM768_CT 1088

int nk_mlkem768_keypair(uint8_t ek[NK_MLKEM768_EK], uint8_t dk[NK_MLKEM768_DK]);
int nk_mlkem768_keypair_derand(uint8_t ek[NK_MLKEM768_EK], uint8_t dk[NK_MLKEM768_DK],
                               const uint8_t seed[64]);
int nk_mlkem768_encaps(uint8_t ct[NK_MLKEM768_CT], uint8_t ss[32],
                      const uint8_t ek[NK_MLKEM768_EK]);
int nk_mlkem768_decaps(uint8_t ss[32], const uint8_t ct[NK_MLKEM768_CT],
                       const uint8_t dk[NK_MLKEM768_DK]);

/* ---------- VLESS Encryption (vless_enc.c) ---------- */

void nk_blake3_hash(const uint8_t *in, size_t inlen, uint8_t out[32]);
void nk_blake3_derive_key(uint8_t out[32], const uint8_t *ctx, size_t ctxlen,
                          const uint8_t *key, size_t keylen);

typedef struct {
    void *ctx;
    ssize_t (*read)(void *ctx, void *buf, size_t len);
    int (*write_all)(void *ctx, const void *buf, size_t len);
} nk_venc_io;

int nk_venc_validate_client(const char *spec);
int nk_venc_validate_server(const char *spec);
nk_venc_client *nk_venc_client_new(const char *spec, char *err, size_t errlen);
void nk_venc_client_free(nk_venc_client *cl);
nk_venc_conn *nk_venc_client_handshake(nk_venc_client *cl, nk_venc_io io,
                                       char *err, size_t errlen);
nk_venc_server *nk_venc_server_new(const char *spec, char *err, size_t errlen);
void nk_venc_server_free(nk_venc_server *sv);
nk_venc_conn *nk_venc_server_handshake(nk_venc_server *sv, nk_venc_io io,
                                       char *err, size_t errlen);
ssize_t nk_venc_conn_read(nk_venc_conn *c, void *buf, size_t len);
int nk_venc_conn_write(nk_venc_conn *c, const void *buf, size_t len,
                       char *err, size_t errlen);
int nk_venc_conn_pending(const nk_venc_conn *c);
void nk_venc_conn_free(nk_venc_conn *c);
int nk_venc_keygen(char *x25519_dec, size_t x25519_dec_cap,
                   char *x25519_enc, size_t x25519_enc_cap,
                   char *mlkem_dec, size_t mlkem_dec_cap,
                   char *mlkem_enc, size_t mlkem_enc_cap);

/* ---------- VLESS ---------- */
size_t nk_vless_build_request(unsigned char *buf, size_t cap, const uint8_t uuid[16],
                              int command, const char *host, int port);
int nk_vless_post_udp(nk_xhttp *xh, uint8_t *scratch, const uint8_t *header, size_t hlen,
                      const uint8_t *data, size_t len);
int nk_vless_read_response(nk_hconn *c, char *err, size_t errlen);

/* ---------- WireGuard / AmneziaWG (wg.c) ---------- */
void nk_lwip_init_once(void);
void nk_blake2s(uint8_t *out, size_t outlen, const void *in, size_t inlen,
                const void *key, size_t keylen);
void nk_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                     const uint8_t *in, uint8_t *out, size_t len);
int nk_wg_parse_key(const char *str, uint8_t out[32]);

typedef void (*nk_wg_raw_rx_fn)(void *user, const uint8_t *pkt, size_t len);

int nk_wg_validate(const nk_outbound *ob, char *err, size_t errlen);
nk_wg *nk_wg_new(const nk_outbound *ob, int max_conns, char *err, size_t errlen);
int nk_wg_open(nk_wg *wg, const char *host, int port, int udp);
int nk_wg_set_raw_rx(nk_wg *wg, nk_wg_raw_rx_fn cb, void *user);
int nk_wg_send_ip(nk_wg *wg, const uint8_t *pkt, size_t len);
int nk_wg_local_ipv4(const nk_wg *wg, uint8_t out[4]);
int nk_wg_local_ipv6(const nk_wg *wg, uint8_t out[16]);
int nk_wg_mtu(const nk_wg *wg);
void nk_wg_stop(nk_wg *wg);
void nk_wg_free(nk_wg *wg);
int nk_wg_test_self_check(void);

/* ---------- ECH (RFC 9849) & HPKE (RFC 9180) (ech.c) ---------- */

#define NK_ECH_EXT_TYPE       0xfe0du
#define NK_ECH_OUTER_EXT_TYPE 0xfd00u
#define NK_HPKE_KEM_X25519    0x0020u
#define NK_HPKE_KDF_SHA256    0x0001u
#define NK_HPKE_AEAD_AES128   0x0001u
#define NK_HPKE_AEAD_AES256   0x0002u
#define NK_HPKE_AEAD_CHACHA20 0x0003u

typedef struct {
    uint16_t aead_id;
    int aead_alg;
    size_t key_len;
    uint8_t key[32];
    uint8_t base_nonce[12];
    uint64_t seq;
} nk_hpke_ctx;

typedef struct {
    uint8_t raw[1024];
    size_t raw_len;
    uint8_t config_id;
    uint16_t kem_id;
    uint8_t pub[32];
    uint16_t kdf_id;
    uint16_t aead_id;
    uint8_t max_name_len;
    char public_name[256];
} nk_ech_config;

typedef struct {
    uint8_t priv[32];
    nk_ech_config cfg;
} nk_ech_server_key;

int nk_hpke_setup_base_s_derand(nk_hpke_ctx *ctx, uint16_t aead_id, const uint8_t pk_r[32],
                                const uint8_t *info, size_t info_len, const uint8_t sk_e[32],
                                uint8_t enc[32]);
int nk_hpke_setup_base_s(nk_hpke_ctx *ctx, uint16_t aead_id, const uint8_t pk_r[32],
                         const uint8_t *info, size_t info_len, uint8_t enc[32]);
int nk_hpke_setup_base_r(nk_hpke_ctx *ctx, uint16_t aead_id, const uint8_t enc[32],
                         const uint8_t sk_r[32], const uint8_t pk_r[32],
                         const uint8_t *info, size_t info_len);
int nk_hpke_seal(nk_hpke_ctx *ctx, const uint8_t *aad, size_t aad_len,
                 const uint8_t *pt, size_t pt_len, uint8_t *ct, size_t *ct_len);
int nk_hpke_open(nk_hpke_ctx *ctx, const uint8_t *aad, size_t aad_len,
                 const uint8_t *ct, size_t ct_len, uint8_t *pt, size_t *pt_len);

int nk_ech_decode_config_list(const char *text, size_t text_len, uint8_t *out, size_t cap,
                              size_t *out_len);
int nk_ech_select_config(const uint8_t *list, size_t list_len, nk_ech_config *out);
int nk_ech_decode_server_keys(const char *text, size_t text_len,
                              nk_ech_server_key *out, size_t max_keys, size_t *nkeys,
                              uint8_t *retry_list, size_t retry_cap, size_t *retry_len);
int nk_ech_keygen(const char *public_name, uint8_t config_id,
                  char *config_b64, size_t config_b64_cap,
                  char *keys_b64, size_t keys_b64_cap);
int nk_ech_parse_dns_https(const uint8_t *pkt, size_t pkt_len,
                           uint8_t *ech_out, size_t ech_cap, size_t *ech_len,
                           uint32_t *ttl_out);
int nk_ech_build_dns_https_query(const char *domain, uint16_t txid,
                                 uint8_t *out, size_t cap, size_t *out_len);
int nk_ech_resolve(const char *spec, const char *sni, const char *ca_file, int verify,
                   uint8_t *out, size_t cap, size_t *out_len, char *err, size_t errlen);
void nk_ech_cache_update(const char *spec, const char *sni,
                         const uint8_t *retry_list, size_t retry_len);
void nk_ech_cache_clear(void);

/* ---------- AnyTLS v2 + UoT v2 (anytls.c) ---------- */

#define NK_ANYTLS_CMD_WASTE          0
#define NK_ANYTLS_CMD_SYN            1
#define NK_ANYTLS_CMD_PSH            2
#define NK_ANYTLS_CMD_FIN            3
#define NK_ANYTLS_CMD_SETTINGS       4
#define NK_ANYTLS_CMD_ALERT          5
#define NK_ANYTLS_CMD_UPDATE_PADDING 6
#define NK_ANYTLS_CMD_SYNACK         7
#define NK_ANYTLS_CMD_HEART_REQ      8
#define NK_ANYTLS_CMD_HEART_RESP     9
#define NK_ANYTLS_CMD_SERVER_SETTINGS 10

#define NK_UOT_MAGIC_V2 "sp.v2.udp-over-tcp.arpa"
#define NK_UOT_MAGIC_V1 "sp.udp-over-tcp.arpa"

#define NK_ANYTLS_PAD_MAX_PKTS  32
#define NK_ANYTLS_PAD_MAX_ITEMS 16

typedef struct {
    int is_check;
    uint32_t min;
    uint32_t max;
} nk_anytls_pad_item;

typedef struct {
    nk_anytls_pad_item items[NK_ANYTLS_PAD_MAX_ITEMS];
    size_t count;
} nk_anytls_pad_rule;

typedef struct {
    int stop;
    nk_anytls_pad_rule rules[NK_ANYTLS_PAD_MAX_PKTS];
    char raw[2048];
    size_t raw_len;
    char md5_hex[33];
} nk_anytls_padding;

typedef struct {
    void *ctx;
    ssize_t (*read)(void *ctx, void *buf, size_t len);
    int (*write_all)(void *ctx, const void *buf, size_t len);
    void (*shutdown)(void *ctx);
    void (*close)(void *ctx);
} nk_anytls_io;

typedef void (*nk_anytls_padding_cb)(void *user, const char *scheme, size_t len);

typedef struct {
    int is_server;
    uint8_t pw_hash[32];
    const nk_anytls_padding *padding;
    const char *client_meta;
    nk_anytls_padding_cb on_padding_update;
    void *cb_user;
} nk_anytls_sess_cfg;

void nk_md5(const void *data, size_t len, uint8_t out[16]);
void nk_md5_hex(const void *data, size_t len, char out[33]);
void nk_anytls_padding_default(nk_anytls_padding *p);
int nk_anytls_padding_parse(nk_anytls_padding *p, const char *scheme, size_t len);

size_t nk_anytls_encode_socksaddr(uint8_t *out, size_t cap, const char *host, int port);
int nk_anytls_read_socksaddr(nk_anytls_stream *st, char host[256], int *port);
size_t nk_uot_encode_addr(uint8_t *out, size_t cap, const char *host, int port);
int nk_uot_read_addr(nk_anytls_stream *st, char host[256], int *port);
size_t nk_uot_encode_req(uint8_t *out, size_t cap, int is_connect, const char *host, int port);
int nk_uot_read_req(nk_anytls_stream *st, int *is_connect, char host[256], int *port);

nk_anytls_session *nk_anytls_session_new(nk_anytls_io io, const nk_anytls_sess_cfg *cfg);
int nk_anytls_session_dead(nk_anytls_session *s);
uint32_t nk_anytls_session_active(nk_anytls_session *s);
int nk_anytls_session_peer_version(nk_anytls_session *s);
void nk_anytls_session_wait_close(nk_anytls_session *s);
void nk_anytls_session_close(nk_anytls_session *s);

nk_anytls_stream *nk_anytls_session_open(nk_anytls_session *s, char *err, size_t errlen);
nk_anytls_stream *nk_anytls_session_accept(nk_anytls_session *s, int timeout_ms);
int nk_anytls_stream_send_synack(nk_anytls_stream *st, const char *err_msg);
int nk_anytls_stream_wait_synack(nk_anytls_stream *st, char *err, size_t errlen);
ssize_t nk_anytls_stream_read(nk_anytls_stream *st, void *buf, size_t len);
int nk_anytls_stream_write(nk_anytls_stream *st, const void *data, size_t len,
                           char *err, size_t errlen);
void nk_anytls_stream_abort(nk_anytls_stream *st);
void nk_anytls_stream_close(nk_anytls_stream *st);
uint32_t nk_anytls_stream_id(const nk_anytls_stream *st);

nk_anytls_pool *nk_anytls_pool_new(const nk_outbound *ob, const nk_tls_cfg *tls, int max_conns);
nk_anytls_stream *nk_anytls_pool_open(nk_anytls_pool *p, const char *host, int port, int is_udp,
                                      char *err, size_t errlen);
int nk_anytls_stream_begin_down(nk_anytls_stream *st, char *err, size_t errlen);
void nk_anytls_pool_stop(nk_anytls_pool *p);
void nk_anytls_pool_free(nk_anytls_pool *p);

#ifdef MSG_NOSIGNAL
#define NK_MSG_NOSIGNAL MSG_NOSIGNAL
#else
#define NK_MSG_NOSIGNAL 0
#endif

#endif /* NK_INTERNAL_H */
