/* SPDX-License-Identifier: MPL-2.0 */
#ifndef NK_QUIC_0RTT_H
#define NK_QUIC_0RTT_H

#include "nk_internal.h"
#include <stddef.h>
#include <stdint.h>

#define NK_QUIC_0RTT_TICKET_MAX 8192
#define NK_QUIC_0RTT_TP_MAX     512

/* In-memory TLS 1.3 session ticket + QUIC 0-RTT transport parameter cache.
 * Owned exclusively by the single QUIC connection worker thread. */
typedef struct {
    uint8_t ticket[NK_QUIC_0RTT_TICKET_MAX];
    size_t ticket_len;
    uint8_t tp[NK_QUIC_0RTT_TP_MAX];
    size_t tp_len;
    int allow_early_data;
} nk_quic_0rtt;

static inline void nk_quic_0rtt_clear(nk_quic_0rtt *z)
{
    if (!z)
        return;
    nk_memzero(z, sizeof(*z));
}

static inline int nk_quic_0rtt_ready(const nk_quic_0rtt *z)
{
    return z && z->ticket_len > 0 && z->tp_len > 0 && z->allow_early_data;
}

#endif
