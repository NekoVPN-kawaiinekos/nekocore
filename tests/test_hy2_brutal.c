/* SPDX-License-Identifier: MPL-2.0 */
#include "hy2_brutal.h"
#include "h3mux.h"
#include "quic_0rtt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failed = 0;

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            failed++;                                                          \
        }                                                                      \
    } while (0)

static void test_bandwidth_parser(void)
{
    uint64_t bps = 12345;

    CHECK(nk_hy2_parse_bandwidth("", &bps) == 0 && bps == 0);
    CHECK(nk_hy2_parse_bandwidth("   ", &bps) == 0 && bps == 0);
    CHECK(nk_hy2_parse_bandwidth("0", &bps) == 0 && bps == 0);
    CHECK(nk_hy2_parse_bandwidth("0 mbps", &bps) == 0 && bps == 0);

    CHECK(nk_hy2_parse_bandwidth("100 mbps", &bps) == 0 && bps == 12500000ULL);
    CHECK(nk_hy2_parse_bandwidth("100Mbps", &bps) == 0 && bps == 12500000ULL);
    CHECK(nk_hy2_parse_bandwidth(" 2.5 m ", &bps) == 0 && bps == 312500ULL);
    CHECK(nk_hy2_parse_bandwidth("1 gbps", &bps) == 0 && bps == 125000000ULL);
    CHECK(nk_hy2_parse_bandwidth("1000 kbps", &bps) == 0 && bps == 125000ULL);
    CHECK(nk_hy2_parse_bandwidth("1000000 bps", &bps) == 0 && bps == 125000ULL);
    CHECK(nk_hy2_parse_bandwidth("1000000", &bps) == 0 && bps == 125000ULL);
    CHECK(nk_hy2_parse_bandwidth("524288 bps", &bps) == 0 && bps == 65536ULL);

    /* Below minimum (65536 B/s = 524288 bps) */
    CHECK(nk_hy2_parse_bandwidth("500 kbps", &bps) < 0);
    CHECK(nk_hy2_parse_bandwidth("100", &bps) < 0);
    /* Invalid syntax / units / negative */
    CHECK(nk_hy2_parse_bandwidth("-10 mbps", &bps) < 0);
    CHECK(nk_hy2_parse_bandwidth("abc", &bps) < 0);
    CHECK(nk_hy2_parse_bandwidth("100 xbps", &bps) < 0);
    CHECK(nk_hy2_parse_bandwidth("100 mbps extra", &bps) < 0);
    CHECK(nk_hy2_parse_bandwidth("1.2.3 mbps", &bps) < 0);
}

static void test_quic_cc_valid(void)
{
    CHECK(nk_quic_cc_valid("bbr"));
    CHECK(nk_quic_cc_valid("BBR"));
    CHECK(nk_quic_cc_valid("bbr2"));
    CHECK(nk_quic_cc_valid("cubic"));
    CHECK(nk_quic_cc_valid("reno"));
    CHECK(nk_quic_cc_valid("brutal"));
    CHECK(nk_quic_cc_valid("force-brutal"));
    CHECK(nk_quic_cc_valid("auto"));
    CHECK(!nk_quic_cc_valid(""));
    CHECK(!nk_quic_cc_valid(NULL));
    CHECK(!nk_quic_cc_valid("westwood"));

    CHECK(nk_alpn_is_h3("h3"));
    CHECK(nk_alpn_is_h3(" H3 "));
    CHECK(!nk_alpn_is_h3("h3,h2"));
    CHECK(!nk_alpn_is_h3("h2"));
    CHECK(!nk_alpn_is_h3(NULL));
    CHECK(nk_alpn_has_h3("h3"));
    CHECK(nk_alpn_has_h3("h2, h3"));
    CHECK(nk_alpn_has_h3("h3,http/1.1"));
    CHECK(!nk_alpn_has_h3("h2,http/1.1"));
    CHECK(!nk_alpn_has_h3("h30"));
}

static void test_brutal_math_and_window(void)
{
    nk_brutal_state st;
    const uint64_t rate = 10000000ULL; /* 80 Mbps = 10 MB/s */
    nk_brutal_init(&st, rate, 0);

    CHECK(st.ack_rate_ppm == 1000000ULL);
    CHECK(nk_brutal_effective_bps(&st) == rate);

    /* Under 50 samples -> ack rate stays 1.0 even with heavy loss */
    uint64_t t = 10ULL * 1000000000ULL;
    for (int i = 0; i < 20; i++)
        nk_brutal_record_ack(&st, t);
    for (int i = 0; i < 20; i++)
        nk_brutal_record_loss(&st, t);
    CHECK(nk_brutal_update_ack_rate(&st, t) == 1000000ULL);

    /* Reach 100 samples with 10% loss across 2 seconds (90 ack, 10 loss) -> ackRate = 0.9 */
    nk_brutal_init(&st, rate, 0);
    for (int i = 0; i < 45; i++)
        nk_brutal_record_ack(&st, 10ULL * 1000000000ULL);
    for (int i = 0; i < 5; i++)
        nk_brutal_record_loss(&st, 10ULL * 1000000000ULL);
    for (int i = 0; i < 45; i++)
        nk_brutal_record_ack(&st, 11ULL * 1000000000ULL);
    for (int i = 0; i < 5; i++)
        nk_brutal_record_loss(&st, 11ULL * 1000000000ULL);

    CHECK(nk_brutal_update_ack_rate(&st, 11ULL * 1000000000ULL) == 900000ULL);
    uint64_t eff = nk_brutal_effective_bps(&st);
    CHECK(eff == 11111111ULL); /* 10,000,000 / 0.9 */

    /* Heavy 50% loss -> clamped to minAckRate = 0.8 (max 1.25x compensation) */
    for (int i = 0; i < 100; i++)
        nk_brutal_record_loss(&st, 12ULL * 1000000000ULL);
    CHECK(nk_brutal_update_ack_rate(&st, 12ULL * 1000000000ULL) == 800000ULL);
    CHECK(nk_brutal_effective_bps(&st) == 12500000ULL);

    /* After 5+ seconds, old loss slots expire and clean traffic restores 1.0 */
    for (int i = 0; i < 60; i++)
        nk_brutal_record_ack(&st, 18ULL * 1000000000ULL);
    CHECK(nk_brutal_update_ack_rate(&st, 18ULL * 1000000000ULL) == 1000000ULL);
    CHECK(nk_brutal_effective_bps(&st) == rate);

    /* disable_loss_comp forces 1.0 even with 50% loss */
    nk_brutal_init(&st, rate, 1);
    for (int i = 0; i < 50; i++) {
        nk_brutal_record_ack(&st, 20ULL * 1000000000ULL);
        nk_brutal_record_loss(&st, 20ULL * 1000000000ULL);
    }
    CHECK(nk_brutal_update_ack_rate(&st, 20ULL * 1000000000ULL) == 1000000ULL);
    CHECK(nk_brutal_effective_bps(&st) == rate);

    /* cwnd & pacing_interval_m & send_quantum calculation */
    uint64_t cwnd = 0, interval_m = 0;
    size_t quantum = 0;
    /* 2 Mbps = 250,000 B/s, 50ms RTT -> cwnd = 2 * 250000 * 0.05 = 25,000 B */
    nk_brutal_init(&st, 250000ULL, 0);
    nk_brutal_compute_params(&st, 50ULL * 1000000ULL, 1200, &cwnd, &interval_m, &quantum);
    CHECK(cwnd == 25000ULL);
    CHECK(interval_m == (1000000000ULL << 10) / 250000ULL);
    CHECK(quantum == 2400U); /* 2 * max_udp_payload */

    /* Zero RTT falls back to min cwnd (10240) */
    nk_brutal_compute_params(&st, 0, 1200, &cwnd, &interval_m, &quantum);
    CHECK(cwnd == NK_HY2_BRUTAL_MIN_CWND);

    /* High rate (100 MB/s = 800 Mbps), 100ms RTT -> cwnd = 20 MB, quantum = 64 KiB */
    nk_brutal_init(&st, 100000000ULL, 0);
    nk_brutal_compute_params(&st, 100ULL * 1000000ULL, 1350, &cwnd, &interval_m, &quantum);
    CHECK(cwnd == 20000000ULL);
    CHECK(quantum == NK_HY2_BRUTAL_MAX_QUANTUM);
}

static void test_negotiation(void)
{
    /* Client negotiation */
    CHECK(nk_hy2_negotiate_brutal_tx(NULL, 0, 0, 0, 0, 0) == 0);
    CHECK(nk_hy2_negotiate_brutal_tx(NULL, 5000000ULL, 0, 0, 0, 0) == 5000000ULL);
    CHECK(nk_hy2_negotiate_brutal_tx("brutal", 5000000ULL, 2000000ULL, 0, 0, 0) == 2000000ULL);
    CHECK(nk_hy2_negotiate_brutal_tx("brutal", 2000000ULL, 5000000ULL, 0, 0, 0) == 2000000ULL);
    CHECK(nk_hy2_negotiate_brutal_tx("brutal", 5000000ULL, 0, 1, 0, 0) == 0); /* server sent auto */
    CHECK(nk_hy2_negotiate_brutal_tx("force-brutal", 5000000ULL, 1000000ULL, 1, 0, 0) == 5000000ULL);
    CHECK(nk_hy2_negotiate_brutal_tx("bbr", 5000000ULL, 5000000ULL, 0, 0, 0) == 0);
    CHECK(nk_hy2_negotiate_brutal_tx("cubic", 5000000ULL, 5000000ULL, 0, 0, 0) == 0);
    CHECK(nk_hy2_negotiate_brutal_tx("reno", 5000000ULL, 5000000ULL, 0, 0, 0) == 0);

    /* Server negotiation */
    CHECK(nk_hy2_negotiate_brutal_tx(NULL, 5000000ULL, 0, 0, 1, 0) == 0);
    CHECK(nk_hy2_negotiate_brutal_tx(NULL, 0, 4000000ULL, 0, 1, 0) == 4000000ULL);
    CHECK(nk_hy2_negotiate_brutal_tx("brutal", 2000000ULL, 4000000ULL, 0, 1, 0) == 2000000ULL);
    CHECK(nk_hy2_negotiate_brutal_tx("brutal", 8000000ULL, 4000000ULL, 0, 1, 0) == 4000000ULL);
    CHECK(nk_hy2_negotiate_brutal_tx("brutal", 8000000ULL, 4000000ULL, 0, 1, 1) == 0); /* ignoreClientBandwidth */
    CHECK(nk_hy2_negotiate_brutal_tx("force-brutal", 3000000ULL, 0, 0, 1, 1) == 3000000ULL);
    CHECK(nk_hy2_negotiate_brutal_tx("bbr", 8000000ULL, 4000000ULL, 0, 1, 0) == 0);
}

static void test_quic_0rtt_cache(void)
{
    nk_quic_0rtt z;
    memset(&z, 0, sizeof(z));
    CHECK(!nk_quic_0rtt_ready(&z));
    CHECK(!nk_quic_0rtt_ready(NULL));

    /* Needs ticket + transport params + allow_early_data */
    memcpy(z.ticket, "tkt", 3);
    z.ticket_len = 3;
    CHECK(!nk_quic_0rtt_ready(&z));

    memcpy(z.tp, "tp", 2);
    z.tp_len = 2;
    CHECK(!nk_quic_0rtt_ready(&z));

    z.allow_early_data = 1;
    CHECK(nk_quic_0rtt_ready(&z));

    nk_quic_0rtt_clear(&z);
    CHECK(!nk_quic_0rtt_ready(&z));
    CHECK(z.ticket_len == 0 && z.tp_len == 0 && z.allow_early_data == 0);
    CHECK(z.ticket[0] == 0 && z.tp[0] == 0);
}

int main(void)
{
    test_bandwidth_parser();
    test_quic_cc_valid();
    test_brutal_math_and_window();
    test_negotiation();
    test_quic_0rtt_cache();

    if (failed) {
        fprintf(stderr, "test_hy2_brutal: %d checks failed\n", failed);
        return 1;
    }
    printf("test_hy2_brutal: all checks passed\n");
    return 0;
}
