/* SPDX-License-Identifier: MPL-2.0 */
#ifndef NK_H
#define NK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NK_VERSION "0.1.0"

/* Opaque parsed configuration (subscription JSON or share links). */
typedef struct nk_config nk_config;

/* Opaque running proxy instance. */
typedef struct nk_runtime nk_runtime;

typedef enum {
    NK_OK = 0,
    NK_ERR = -1,
    NK_ERR_PARSE = -2,
    NK_ERR_IO = -3,
    NK_ERR_MEM = -4,
    NK_ERR_TLS = -5,
    NK_ERR_PROTO = -6,
    NK_ERR_NOTFOUND = -7,
    NK_ERR_AGAIN = -8
} nk_status;

typedef struct {
    char message[256];
} nk_error;

typedef struct {
    int profile;         /* -1 = first profile */
    const char *tag;     /* NULL = first usable outbound */
    const char *listen;  /* "host:port"; NULL = from config or 127.0.0.1:10808 */
    int insecure;        /* skip TLS certificate verification */
    const char *ca_file; /* extra CA bundle (PEM), may be NULL */
    int max_conns;       /* concurrent client limit, 0 = default */
    int http1;           /* force HTTP/1.1 instead of HTTP/2 */
    int gid;             /* switch to this group after start (root mode), 0 = none */
    int tun_fd;          /* TUN file descriptor to serve, -1/0 = none (non-root VPN) */
    int tun_mtu;         /* Dual-stack TUN MTU, 1280-1500, 0 = 1500 */
    int tun_control;     /* optional connected supervisor socket, 0 = none */
    uint32_t fwmark;     /* Linux SO_MARK for outbound sockets, 0 = none */
    const char *asset_dir; /* directory for geosite.dat/geoip.dat/.srs/.db; NULL = env/config dir */
    int tls_fragment;        /* SNI-aware TCP packet fragmentation (sing-box tls_fragment) */
    int tls_record_fragment; /* SNI-aware TLS record fragmentation (sing-box tls_record_fragment) */
    int no_pq;               /* disable ML-KEM-768 in REALITY ClientHello (compact X25519) */
    int tcp_window_clamp;    /* optional TCP_WINDOW_CLAMP bytes on outbound TCP, 0 = default */
    int smux;                /* enable sing-mux (smux v2) multiplexing over VLESS */
    int smux_padding;        /* enable sing-mux v1 16-op padding layer */
    const char *tcp_cc;      /* TCP congestion control: "auto" (default), "bbr", "bbr2", "cubic", "reno", "default" */
    const char *quic_cc;     /* QUIC/HY2 congestion control: "bbr" (default), "cubic", "reno" */
    const char *ech;         /* optional ECH override: base64/PEM config, "auto", or "domain[+https://...]" */
    int test_only;           /* validate config & geofiles without opening sockets or spawning threads */
} nk_run_opts;

/* ---- configuration ---- */

nk_config *nk_config_load_file(const char *path, nk_error *err);
nk_config *nk_config_load_string(const char *data, size_t len, nk_error *err);
void nk_config_free(nk_config *cfg);

int nk_config_profile_count(const nk_config *cfg);
const char *nk_config_profile_remark(const nk_config *cfg, int profile);
int nk_config_outbound_count(const nk_config *cfg, int profile);
const char *nk_config_outbound_tag(const nk_config *cfg, int profile, int index);
const char *nk_config_socks_listen(const nk_config *cfg, int profile);

/* ---- runtime ---- */

nk_runtime *nk_runtime_new(nk_config *cfg, const nk_run_opts *opts, nk_error *err);
int nk_runtime_run(nk_runtime *rt); /* blocks until stop */
void nk_runtime_stop(nk_runtime *rt);
void nk_runtime_free(nk_runtime *rt);

/* Utility: fill a UUID from its textual form. Returns 0 on success. */
int nk_uuid_parse(const char *text, uint8_t out[16]);

#ifdef __cplusplus
}
#endif

#endif /* NK_H */
