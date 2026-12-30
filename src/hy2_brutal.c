/* SPDX-License-Identifier: MPL-2.0 */
#include "hy2_brutal.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#ifdef NK_HY2
#include "ngtcp2_conn.h"
#endif

static int is_ascii_space(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

int nk_quic_cc_valid(const char *algo)
{
    if (!algo || !*algo)
        return 0;
    return !strcasecmp(algo, "bbr") || !strcasecmp(algo, "bbr2") ||
           !strcasecmp(algo, "cubic") || !strcasecmp(algo, "reno") ||
           !strcasecmp(algo, "brutal") || !strcasecmp(algo, "force-brutal") ||
           !strcasecmp(algo, "auto");
}

int nk_hy2_parse_bandwidth(const char *s, uint64_t *bps_out)
{
    if (!bps_out)
        return -1;
    *bps_out = 0;
    if (!s)
        return 0;

    while (*s && is_ascii_space((unsigned char)*s))
        s++;
    if (!*s)
        return 0;

    /* Match Xray's Bandwidth.Bps(): leading digits/dot, optional whitespace, unit. */
    const char *p = s;
    int has_digit = 0, has_dot = 0;
    while (*p) {
        if (*p >= '0' && *p <= '9') {
            has_digit = 1;
            p++;
        } else if (*p == '.' && !has_dot) {
            has_dot = 1;
            p++;
        } else {
            break;
        }
    }
    if (!has_digit)
        return -1;

    size_t nlen = (size_t)(p - s);
    if (nlen >= 64)
        return -1;
    char numbuf[64];
    memcpy(numbuf, s, nlen);
    numbuf[nlen] = '\0';

    errno = 0;
    char *endp = NULL;
    double val = strtod(numbuf, &endp);
    if (errno == ERANGE || !endp || *endp != '\0' || !isfinite(val) || val < 0.0)
        return -1;

    while (*p && is_ascii_space((unsigned char)*p))
        p++;
    const char *uend = p + strlen(p);
    while (uend > p && is_ascii_space((unsigned char)uend[-1]))
        uend--;

    size_t ulen = (size_t)(uend - p);
    if (ulen >= 16)
        return -1;
    char unit[16];
    for (size_t i = 0; i < ulen; i++)
        unit[i] = (char)tolower((unsigned char)p[i]);
    unit[ulen] = '\0';

    double mul = 1.0;
    if (unit[0] == '\0' || !strcmp(unit, "b") || !strcmp(unit, "bps")) {
        mul = 1.0;
    } else if (!strcmp(unit, "k") || !strcmp(unit, "kb") || !strcmp(unit, "kbps")) {
        mul = 1e3;
    } else if (!strcmp(unit, "m") || !strcmp(unit, "mb") || !strcmp(unit, "mbps")) {
        mul = 1e6;
    } else if (!strcmp(unit, "g") || !strcmp(unit, "gb") || !strcmp(unit, "gbps")) {
        mul = 1e9;
    } else if (!strcmp(unit, "t") || !strcmp(unit, "tb") || !strcmp(unit, "tbps")) {
        mul = 1e12;
    } else {
        return -1;
    }

    double bytes_f = (val * mul) / 8.0;
    if (!isfinite(bytes_f) || bytes_f < 0.0 || bytes_f > (double)NK_HY2_BRUTAL_MAX_BPS)
        return -1;

    uint64_t bps = (uint64_t)bytes_f;
    if (bps > 0 && bps < NK_HY2_BRUTAL_MIN_BPS)
        return -1;
    *bps_out = bps;
    return 0;
}

static uint64_t clamp_bps(uint64_t bps)
{
    if (bps < NK_HY2_BRUTAL_MIN_BPS)
        return NK_HY2_BRUTAL_MIN_BPS;
    if (bps > NK_HY2_BRUTAL_MAX_BPS)
        return NK_HY2_BRUTAL_MAX_BPS;
    return bps;
}

void nk_brutal_init(nk_brutal_state *st, uint64_t bps, int disable_loss_comp)
{
    memset(st, 0, sizeof(*st));
    st->bps = clamp_bps(bps);
    st->disable_loss_comp = disable_loss_comp ? 1 : 0;
    st->ack_rate_ppm = NK_HY2_BRUTAL_PPM_SCALE;
    for (size_t i = 0; i < NK_HY2_BRUTAL_SLOTS; i++)
        st->slots[i].ts_sec = -1;
}

static nk_brutal_slot *brutal_slot_for(nk_brutal_state *st, uint64_t ts_ns)
{
    int64_t sec = (int64_t)(ts_ns / 1000000000ULL);
    size_t idx = (size_t)(sec % NK_HY2_BRUTAL_SLOTS);
    nk_brutal_slot *slot = &st->slots[idx];
    if (slot->ts_sec != sec) {
        slot->ts_sec = sec;
        slot->ack_count = 0;
        slot->loss_count = 0;
    }
    return slot;
}

void nk_brutal_record_ack(nk_brutal_state *st, uint64_t ts_ns)
{
    brutal_slot_for(st, ts_ns)->ack_count++;
}

void nk_brutal_record_loss(nk_brutal_state *st, uint64_t ts_ns)
{
    brutal_slot_for(st, ts_ns)->loss_count++;
}

uint64_t nk_brutal_update_ack_rate(nk_brutal_state *st, uint64_t ts_ns)
{
    if (st->disable_loss_comp) {
        st->ack_rate_ppm = NK_HY2_BRUTAL_PPM_SCALE;
        return st->ack_rate_ppm;
    }
    int64_t now_sec = (int64_t)(ts_ns / 1000000000ULL);
    uint64_t ack_sum = 0, loss_sum = 0;
    for (size_t i = 0; i < NK_HY2_BRUTAL_SLOTS; i++) {
        int64_t ts = st->slots[i].ts_sec;
        if (ts >= 0 && now_sec >= ts && (now_sec - ts) < NK_HY2_BRUTAL_SLOTS) {
            ack_sum += st->slots[i].ack_count;
            loss_sum += st->slots[i].loss_count;
        }
    }
    uint64_t total = ack_sum + loss_sum;
    if (total < NK_HY2_BRUTAL_MIN_SAMPLES) {
        st->ack_rate_ppm = NK_HY2_BRUTAL_PPM_SCALE;
        return st->ack_rate_ppm;
    }
    uint64_t a = ack_sum, t = total;
    if (a > UINT64_MAX / NK_HY2_BRUTAL_PPM_SCALE) {
        a /= 1000ULL;
        t /= 1000ULL;
        if (t == 0)
            t = 1;
    }
    uint64_t ppm = (a * NK_HY2_BRUTAL_PPM_SCALE) / t;
    if (ppm < NK_HY2_BRUTAL_MIN_ACK_PPM)
        ppm = NK_HY2_BRUTAL_MIN_ACK_PPM;
    if (ppm > NK_HY2_BRUTAL_PPM_SCALE)
        ppm = NK_HY2_BRUTAL_PPM_SCALE;
    st->ack_rate_ppm = ppm;
    return ppm;
}

uint64_t nk_brutal_effective_bps(const nk_brutal_state *st)
{
    uint64_t ppm = st->ack_rate_ppm;
    if (ppm < NK_HY2_BRUTAL_MIN_ACK_PPM || ppm > NK_HY2_BRUTAL_PPM_SCALE)
        ppm = NK_HY2_BRUTAL_PPM_SCALE;
    uint64_t q = st->bps / ppm;
    uint64_t r = st->bps % ppm;
    uint64_t eff = q * NK_HY2_BRUTAL_PPM_SCALE + (r * NK_HY2_BRUTAL_PPM_SCALE) / ppm;
    return clamp_bps(eff);
}

void nk_brutal_compute_params(const nk_brutal_state *st, uint64_t smoothed_rtt_ns,
                              size_t max_udp_payload, uint64_t *cwnd_out,
                              uint64_t *pacing_interval_m_out, size_t *send_quantum_out)
{
    if (max_udp_payload < 1200)
        max_udp_payload = 1200;
    uint64_t eff = nk_brutal_effective_bps(st);

    /* cwnd = 2 * effective_bps * smoothed_rtt, overflow-safe in 64-bit arithmetic. */
    uint64_t min_cwnd = 4ULL * (uint64_t)max_udp_payload;
    if (min_cwnd < NK_HY2_BRUTAL_MIN_CWND)
        min_cwnd = NK_HY2_BRUTAL_MIN_CWND;

    uint64_t cwnd = min_cwnd;
    if (smoothed_rtt_ns > 0) {
        uint64_t rtt_s = smoothed_rtt_ns / 1000000000ULL;
        uint64_t rtt_rem = smoothed_rtt_ns % 1000000000ULL;
        uint64_t bdp;
        if (rtt_s >= 60) {
            bdp = NK_HY2_BRUTAL_MAX_CWND;
        } else {
            uint64_t q = eff / 1000000ULL;
            uint64_t r = eff % 1000000ULL;
            uint64_t frac = (q * rtt_rem + (r * rtt_rem) / 1000000ULL) / 1000ULL;
            bdp = eff * rtt_s + frac;
        }
        cwnd = bdp > NK_HY2_BRUTAL_MAX_CWND / 2ULL ? NK_HY2_BRUTAL_MAX_CWND : bdp * 2ULL;
        if (cwnd < min_cwnd)
            cwnd = min_cwnd;
    }

    /* ngtcp2 pacer: wait_ns = (pktlen * pacing_interval_m) >> 10. */
    uint64_t interval_m = (1000000000ULL << 10) / eff;
    if (interval_m == 0)
        interval_m = 1;

    /* Burst quantum: ~1ms of traffic, clamped to [2*MSS, 64 KiB]. */
    uint64_t q_bytes = eff / 1000ULL;
    size_t min_q = 2U * max_udp_payload;
    size_t quantum = q_bytes > NK_HY2_BRUTAL_MAX_QUANTUM ? NK_HY2_BRUTAL_MAX_QUANTUM : (size_t)q_bytes;
    if (quantum < min_q)
        quantum = min_q;
    if (quantum > NK_HY2_BRUTAL_MAX_QUANTUM)
        quantum = NK_HY2_BRUTAL_MAX_QUANTUM;

    if (cwnd_out)
        *cwnd_out = cwnd;
    if (pacing_interval_m_out)
        *pacing_interval_m_out = interval_m;
    if (send_quantum_out)
        *send_quantum_out = quantum;
}

uint64_t nk_hy2_negotiate_brutal_tx(const char *cc_name, uint64_t local_up_bps,
                                    uint64_t remote_rx_bps, int remote_auto,
                                    int is_server, int ignore_client_bw)
{
    if (cc_name && *cc_name) {
        if (!strcasecmp(cc_name, "bbr") || !strcasecmp(cc_name, "bbr2") ||
            !strcasecmp(cc_name, "cubic") || !strcasecmp(cc_name, "reno"))
            return 0;
        if (!strcasecmp(cc_name, "force-brutal"))
            return local_up_bps >= NK_HY2_BRUTAL_MIN_BPS ? clamp_bps(local_up_bps) : 0;
        if (strcasecmp(cc_name, "brutal") != 0 && strcasecmp(cc_name, "auto") != 0)
            return 0;
    }

    if (is_server) {
        if (ignore_client_bw || remote_rx_bps == 0)
            return 0;
        uint64_t tx = remote_rx_bps;
        if (local_up_bps > 0 && local_up_bps < tx)
            tx = local_up_bps;
        return clamp_bps(tx);
    }

    if (remote_auto || local_up_bps == 0)
        return 0;
    uint64_t tx = local_up_bps;
    if (remote_rx_bps > 0 && remote_rx_bps < tx)
        tx = remote_rx_bps;
    return clamp_bps(tx);
}

#ifdef NK_HY2

typedef struct {
    ngtcp2_cc cc;
    nk_brutal_state st;
} nk_brutal_cc;

_Static_assert(sizeof(nk_brutal_cc) <= sizeof(((ngtcp2_conn *)0)->bbr),
               "nk_brutal_cc must fit inside ngtcp2_conn's CC union");

static void brutal_apply_cstat(nk_brutal_cc *bcc, ngtcp2_conn_stat *cstat)
{
    uint64_t cwnd = 0, interval_m = 1;
    size_t quantum = 0;
    nk_brutal_compute_params(&bcc->st, cstat->smoothed_rtt, cstat->max_tx_udp_payload_size,
                             &cwnd, &interval_m, &quantum);
    cstat->cwnd = cwnd;
    cstat->ssthresh = UINT64_MAX;
    cstat->pacing_interval_m = interval_m;
    cstat->send_quantum = quantum;
}

static void brutal_on_pkt_acked(ngtcp2_cc *cc, ngtcp2_conn_stat *cstat,
                                const ngtcp2_cc_pkt *pkt, ngtcp2_tstamp ts)
{
    (void)cstat;
    (void)pkt;
    nk_brutal_cc *bcc = (nk_brutal_cc *)cc;
    nk_brutal_record_ack(&bcc->st, ts);
}

static void brutal_on_pkt_lost(ngtcp2_cc *cc, ngtcp2_conn_stat *cstat,
                               const ngtcp2_cc_pkt *pkt, ngtcp2_tstamp ts)
{
    (void)pkt;
    nk_brutal_cc *bcc = (nk_brutal_cc *)cc;
    nk_brutal_record_loss(&bcc->st, ts);
    nk_brutal_update_ack_rate(&bcc->st, ts);
    brutal_apply_cstat(bcc, cstat);
}

static void brutal_on_ack_recv(ngtcp2_cc *cc, ngtcp2_conn_stat *cstat,
                               const ngtcp2_cc_ack *ack, ngtcp2_tstamp ts)
{
    (void)ack;
    nk_brutal_cc *bcc = (nk_brutal_cc *)cc;
    nk_brutal_update_ack_rate(&bcc->st, ts);
    brutal_apply_cstat(bcc, cstat);
}

static void brutal_reset(ngtcp2_cc *cc, ngtcp2_conn_stat *cstat, ngtcp2_tstamp ts)
{
    (void)ts;
    nk_brutal_cc *bcc = (nk_brutal_cc *)cc;
    nk_brutal_init(&bcc->st, bcc->st.bps, bcc->st.disable_loss_comp);
    brutal_apply_cstat(bcc, cstat);
}

int nk_hy2_brutal_attach(ngtcp2_conn *conn, uint64_t bps, int disable_loss_comp)
{
    if (!conn || bps < NK_HY2_BRUTAL_MIN_BPS)
        return -1;

    ngtcp2_log *log = &conn->log;
    memset(&conn->bbr, 0, sizeof(conn->bbr));

    nk_brutal_cc *bcc = (nk_brutal_cc *)&conn->cc;
    bcc->cc.log = log;
    bcc->cc.on_pkt_acked = brutal_on_pkt_acked;
    bcc->cc.on_pkt_lost = brutal_on_pkt_lost;
    bcc->cc.on_ack_recv = brutal_on_ack_recv;
    bcc->cc.reset = brutal_reset;
    /* Leave congestion_event, on_ecn_ce, on_persistent_congestion,
     * on_loss_recovery_start, on_spurious_congestion NULL so packet loss
     * never shrinks cwnd. */

    nk_brutal_init(&bcc->st, bps, disable_loss_comp);
    brutal_apply_cstat(bcc, &conn->cstat);

    conn->tx.pacing.next_ts = UINT64_MAX;
    conn->tx.pacing.compensation = 0;
    conn->tx.pacing.pktlen = 0;
    return 0;
}

#endif /* NK_HY2 */
