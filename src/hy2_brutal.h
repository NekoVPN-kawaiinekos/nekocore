/* SPDX-License-Identifier: MPL-2.0 */
#ifndef NK_HY2_BRUTAL_H
#define NK_HY2_BRUTAL_H

#include <stddef.h>
#include <stdint.h>

#define NK_HY2_BRUTAL_MIN_BPS      65536ULL /* 64 KiB/s (~524 kbps), matches Hysteria 2 / Xray */
#define NK_HY2_BRUTAL_MAX_BPS      100000000000ULL /* 100 GB/s (800 Gbps) sanity cap */
#define NK_HY2_BRUTAL_SLOTS        5
#define NK_HY2_BRUTAL_MIN_SAMPLES  50ULL
#define NK_HY2_BRUTAL_MIN_ACK_PPM  800000ULL /* 0.80 -> max 1.25x loss compensation */
#define NK_HY2_BRUTAL_PPM_SCALE    1000000ULL
#define NK_HY2_BRUTAL_MIN_CWND     10240ULL
#define NK_HY2_BRUTAL_MAX_CWND     (64ULL * 1024ULL * 1024ULL)
#define NK_HY2_BRUTAL_MAX_QUANTUM  (64U * 1024U)

typedef struct {
    int64_t ts_sec;
    uint64_t ack_count;
    uint64_t loss_count;
} nk_brutal_slot;

typedef struct {
    uint64_t bps; /* target send rate in bytes/sec */
    int disable_loss_comp;
    uint64_t ack_rate_ppm; /* [NK_HY2_BRUTAL_MIN_ACK_PPM, NK_HY2_BRUTAL_PPM_SCALE] */
    nk_brutal_slot slots[NK_HY2_BRUTAL_SLOTS];
} nk_brutal_state;

/* Parse an Xray/Hysteria bandwidth string ("100 mbps", "500 kbps", "1 gbps",
 * "1000000 bps", bare bits/s) into bytes/sec.
 * Empty/whitespace yields 0 with *bps_out = 0.
 * Returns 0 on success, -1 on syntax error or non-zero rate < NK_HY2_BRUTAL_MIN_BPS. */
int nk_hy2_parse_bandwidth(const char *s, uint64_t *bps_out);

/* Validate a QUIC congestion control name:
 * bbr, bbr2, cubic, reno, brutal, force-brutal, auto. */
int nk_quic_cc_valid(const char *algo);

/* Pure Brutal CC math (testable without ngtcp2). */
void nk_brutal_init(nk_brutal_state *st, uint64_t bps, int disable_loss_comp);
void nk_brutal_record_ack(nk_brutal_state *st, uint64_t ts_ns);
void nk_brutal_record_loss(nk_brutal_state *st, uint64_t ts_ns);
uint64_t nk_brutal_update_ack_rate(nk_brutal_state *st, uint64_t ts_ns);
uint64_t nk_brutal_effective_bps(const nk_brutal_state *st);
void nk_brutal_compute_params(const nk_brutal_state *st, uint64_t smoothed_rtt_ns,
                              size_t max_udp_payload, uint64_t *cwnd_out,
                              uint64_t *pacing_interval_m_out, size_t *send_quantum_out);

/* Negotiate effective Brutal TX rate (bytes/sec) after the Hysteria 2 /auth exchange.
 * Returns >0 to attach Brutal at that rate, or 0 to keep the base ngtcp2 CC. */
uint64_t nk_hy2_negotiate_brutal_tx(const char *cc_name, uint64_t local_up_bps,
                                    uint64_t remote_rx_bps, int remote_auto,
                                    int is_server, int ignore_client_bw);

#ifdef NK_HY2
typedef struct ngtcp2_conn ngtcp2_conn;
int nk_hy2_brutal_attach(ngtcp2_conn *conn, uint64_t bps, int disable_loss_comp);
#endif

#endif /* NK_HY2_BRUTAL_H */
