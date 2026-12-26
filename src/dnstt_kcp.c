/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

/* Compact KCP (stream mode) implementation matching the standard 24-byte
 * little-endian wire format used by dnstt (xtaci/kcp-go) and shoes-neko. */

#define KCP_OVERHEAD 24u
#define KCP_CMD_PUSH 81u
#define KCP_CMD_ACK 82u
#define KCP_CMD_WASK 83u
#define KCP_CMD_WINS 84u
#define KCP_RTO_DEF 200u
#define KCP_RTO_MIN 100u
#define KCP_RTO_MAX 60000u
#define KCP_PROBE_INIT 7000u
#define KCP_PROBE_LIMIT 120000u
#define KCP_MAX_SND_QUE 2048u
#define KCP_MAX_ACKCAP 4096u
#define KCP_DEAD_LINK 20u

typedef struct kcp_seg {
    struct kcp_seg *next;
    uint32_t conv;
    uint8_t cmd;
    uint8_t frg;
    uint16_t wnd;
    uint32_t ts;
    uint32_t sn;
    uint32_t una;
    uint32_t resendts;
    uint32_t rto;
    uint32_t xmit;
    uint32_t len;
    uint32_t cap;
    uint8_t data[];
} kcp_seg;

struct nk_kcp {
    uint32_t conv;
    int input_conv;
    uint32_t mtu, mss;
    uint32_t snd_una, snd_nxt, rcv_nxt;
    uint32_t rx_srtt, rx_rttval, rx_rto, rx_minrto;
    uint32_t snd_wnd, rcv_wnd, rmt_wnd;
    uint32_t current, interval, ts_flush;
    uint32_t probe, ts_probe, probe_wait;
    int updated;
    int dead_link;

    kcp_seg *snd_queue_head, *snd_queue_tail;
    uint32_t nsnd_que;
    kcp_seg *snd_buf_head, *snd_buf_tail;
    uint32_t nsnd_buf;
    kcp_seg *rcv_buf_head, *rcv_buf_tail;
    uint32_t nrcv_buf;
    kcp_seg *rcv_queue_head, *rcv_queue_tail;
    uint32_t nrcv_que;

    uint32_t *acklist;
    uint32_t ackcount, ackcap;

    nk_kcp_output_fn output;
    void *user;
    uint8_t *outbuf;
    size_t outcap;
};

static int32_t time_diff(uint32_t later, uint32_t earlier)
{
    return (int32_t)(later - earlier);
}

static void put_u16_le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void put_u32_le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint16_t get_u16_le(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t get_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static kcp_seg *seg_new(size_t cap, size_t len)
{
    if (cap < len)
        cap = len;
    kcp_seg *s = (kcp_seg *)calloc(1, sizeof(*s) + cap);
    if (s) {
        s->len = (uint32_t)len;
        s->cap = (uint32_t)cap;
    }
    return s;
}

static void list_free(kcp_seg *head)
{
    while (head) {
        kcp_seg *next = head->next;
        free(head);
        head = next;
    }
}

static void list_push(kcp_seg **head, kcp_seg **tail, kcp_seg *seg)
{
    seg->next = NULL;
    if (*tail)
        (*tail)->next = seg;
    else
        *head = seg;
    *tail = seg;
}

static kcp_seg *list_pop(kcp_seg **head, kcp_seg **tail)
{
    kcp_seg *s = *head;
    if (!s)
        return NULL;
    *head = s->next;
    if (!*head)
        *tail = NULL;
    s->next = NULL;
    return s;
}

nk_kcp *nk_kcp_new(uint32_t conv, int learn_conv, uint32_t mtu, nk_kcp_output_fn out, void *user)
{
    if (mtu < KCP_OVERHEAD + 8)
        mtu = KCP_OVERHEAD + 8;
    nk_kcp *k = (nk_kcp *)calloc(1, sizeof(*k));
    if (!k)
        return NULL;
    k->conv = conv;
    k->input_conv = learn_conv;
    k->mtu = mtu;
    k->mss = mtu - KCP_OVERHEAD;
    k->snd_wnd = 64;
    k->rcv_wnd = 64;
    k->rmt_wnd = 64;
    k->rx_rto = KCP_RTO_DEF;
    k->rx_minrto = KCP_RTO_MIN;
    k->interval = 20;
    k->output = out;
    k->user = user;
    k->outcap = (size_t)mtu * 3;
    k->outbuf = (uint8_t *)malloc(k->outcap);
    if (!k->outbuf) {
        free(k);
        return NULL;
    }
    return k;
}

void nk_kcp_free(nk_kcp *k)
{
    if (!k)
        return;
    list_free(k->snd_queue_head);
    list_free(k->snd_buf_head);
    list_free(k->rcv_buf_head);
    list_free(k->rcv_queue_head);
    free(k->acklist);
    free(k->outbuf);
    free(k);
}

int nk_kcp_dead(const nk_kcp *k)
{
    return k ? k->dead_link : 1;
}

uint32_t nk_kcp_waitsnd(const nk_kcp *k)
{
    return k ? k->nsnd_que + k->nsnd_buf : 0;
}

int nk_kcp_send(nk_kcp *k, const uint8_t *data, size_t len)
{
    if (!k || !data || !len)
        return 0;
    size_t tail_room = 0;
    if (k->snd_queue_tail && k->snd_queue_tail->len < k->snd_queue_tail->cap)
        tail_room = k->snd_queue_tail->cap - k->snd_queue_tail->len;
    size_t rem_after_tail = len > tail_room ? len - tail_room : 0;
    size_t need_segs = rem_after_tail ? (rem_after_tail + k->mss - 1) / k->mss : 0;
    if (k->nsnd_que > KCP_MAX_SND_QUE || need_segs > (size_t)(KCP_MAX_SND_QUE - k->nsnd_que))
        return -1;
    /* Stream mode: coalesce in O(1) into tail of snd_queue if space allows */
    if (tail_room > 0) {
        size_t take = len < tail_room ? len : tail_room;
        memcpy(k->snd_queue_tail->data + k->snd_queue_tail->len, data, take);
        k->snd_queue_tail->len += (uint32_t)take;
        data += take;
        len -= take;
    }
    while (len > 0) {
        size_t take = len > k->mss ? k->mss : len;
        kcp_seg *s = seg_new(k->mss, take);
        if (!s)
            return -1;
        memcpy(s->data, data, take);
        list_push(&k->snd_queue_head, &k->snd_queue_tail, s);
        k->nsnd_que++;
        data += take;
        len -= take;
    }
    return 0;
}

ssize_t nk_kcp_recv(nk_kcp *k, uint8_t *buf, size_t len)
{
    if (!k || !k->rcv_queue_head || !len)
        return 0;
    size_t got = 0;
    while (k->rcv_queue_head && got < len) {
        kcp_seg *s = k->rcv_queue_head;
        size_t rem = len - got;
        if (s->len <= rem) {
            memcpy(buf + got, s->data, s->len);
            got += s->len;
            list_pop(&k->rcv_queue_head, &k->rcv_queue_tail);
            k->nrcv_que--;
            free(s);
        } else {
            memcpy(buf + got, s->data, rem);
            memmove(s->data, s->data + rem, s->len - rem);
            s->len -= (uint32_t)rem;
            got += rem;
        }
    }
    /* Move ready in-order segments from rcv_buf to rcv_queue */
    while (k->rcv_buf_head && k->rcv_buf_head->sn == k->rcv_nxt && k->nrcv_que < k->rcv_wnd) {
        kcp_seg *s = list_pop(&k->rcv_buf_head, &k->rcv_buf_tail);
        k->nrcv_buf--;
        list_push(&k->rcv_queue_head, &k->rcv_queue_tail, s);
        k->nrcv_que++;
        k->rcv_nxt++;
    }
    return (ssize_t)got;
}

static void ack_push(nk_kcp *k, uint32_t sn, uint32_t ts)
{
    if (k->ackcount >= KCP_MAX_ACKCAP)
        return;
    if (k->ackcount >= k->ackcap) {
        uint32_t ncap = k->ackcap ? k->ackcap * 2 : 32;
        if (ncap > KCP_MAX_ACKCAP || ncap < k->ackcap)
            ncap = KCP_MAX_ACKCAP;
        uint32_t *na = (uint32_t *)realloc(k->acklist, (size_t)ncap * 2 * sizeof(uint32_t));
        if (!na)
            return;
        k->acklist = na;
        k->ackcap = ncap;
    }
    k->acklist[k->ackcount * 2] = sn;
    k->acklist[k->ackcount * 2 + 1] = ts;
    k->ackcount++;
}

static void update_ack(nk_kcp *k, int32_t rtt)
{
    if (rtt < 0)
        return;
    uint32_t urtt = (uint32_t)rtt;
    if (urtt > KCP_RTO_MAX)
        urtt = KCP_RTO_MAX;
    if (k->rx_srtt == 0) {
        k->rx_srtt = urtt;
        k->rx_rttval = urtt / 2;
    } else {
        uint32_t delta = urtt >= k->rx_srtt ? urtt - k->rx_srtt : k->rx_srtt - urtt;
        k->rx_rttval = (uint32_t)((3ULL * k->rx_rttval + delta) / 4ULL);
        k->rx_srtt = (uint32_t)((7ULL * k->rx_srtt + urtt) / 8ULL);
        if (k->rx_srtt < 1)
            k->rx_srtt = 1;
    }
    uint64_t rtt4 = 4ULL * k->rx_rttval;
    uint64_t rto = (uint64_t)k->rx_srtt + (k->interval > rtt4 ? k->interval : rtt4);
    if (rto < k->rx_minrto)
        rto = k->rx_minrto;
    if (rto > KCP_RTO_MAX)
        rto = KCP_RTO_MAX;
    k->rx_rto = (uint32_t)rto;
}

static void parse_una(nk_kcp *k, uint32_t una)
{
    while (k->snd_buf_head && time_diff(una, k->snd_buf_head->sn) > 0) {
        kcp_seg *s = list_pop(&k->snd_buf_head, &k->snd_buf_tail);
        k->nsnd_buf--;
        free(s);
    }
    k->snd_una = k->snd_buf_head ? k->snd_buf_head->sn : k->snd_nxt;
}

static int parse_ack(nk_kcp *k, uint32_t sn)
{
    if (time_diff(sn, k->snd_una) < 0 || time_diff(sn, k->snd_nxt) >= 0)
        return 0;
    int matched = 0;
    kcp_seg *prev = NULL, *cur = k->snd_buf_head;
    while (cur) {
        if (cur->sn == sn) {
            if (prev)
                prev->next = cur->next;
            else
                k->snd_buf_head = cur->next;
            if (k->snd_buf_tail == cur)
                k->snd_buf_tail = prev;
            k->nsnd_buf--;
            free(cur);
            matched = 1;
            break;
        }
        if (time_diff(sn, cur->sn) < 0)
            break;
        prev = cur;
        cur = cur->next;
    }
    k->snd_una = k->snd_buf_head ? k->snd_buf_head->sn : k->snd_nxt;
    return matched;
}

static void parse_data(nk_kcp *k, kcp_seg *seg)
{
    uint32_t sn = seg->sn;
    if (time_diff(sn, k->rcv_nxt + k->rcv_wnd) >= 0 || time_diff(sn, k->rcv_nxt) < 0) {
        free(seg);
        return;
    }
    kcp_seg *prev = NULL, *cur = k->rcv_buf_head;
    while (cur) {
        if (cur->sn == sn) {
            free(seg);
            return;
        }
        if (time_diff(sn, cur->sn) < 0)
            break;
        prev = cur;
        cur = cur->next;
    }
    seg->next = cur;
    if (prev)
        prev->next = seg;
    else
        k->rcv_buf_head = seg;
    if (!cur)
        k->rcv_buf_tail = seg;
    k->nrcv_buf++;

    while (k->rcv_buf_head && k->rcv_buf_head->sn == k->rcv_nxt && k->nrcv_que < k->rcv_wnd) {
        kcp_seg *s = list_pop(&k->rcv_buf_head, &k->rcv_buf_tail);
        k->nrcv_buf--;
        list_push(&k->rcv_queue_head, &k->rcv_queue_tail, s);
        k->nrcv_que++;
        k->rcv_nxt++;
    }
}

int nk_kcp_input(nk_kcp *k, const uint8_t *data, size_t size)
{
    if (!k || !data || size < KCP_OVERHEAD)
        return -1;
    while (size >= KCP_OVERHEAD) {
        uint32_t conv = get_u32_le(data);
        if (k->input_conv && k->conv == 0 && conv != 0)
            k->conv = conv;
        else if (conv != k->conv && !(k->input_conv && k->conv == 0))
            return -1;
        uint8_t cmd = data[4];
        uint8_t frg = data[5];
        uint16_t wnd = get_u16_le(data + 6);
        uint32_t ts = get_u32_le(data + 8);
        uint32_t sn = get_u32_le(data + 12);
        uint32_t una = get_u32_le(data + 16);
        uint32_t len = get_u32_le(data + 20);
        data += KCP_OVERHEAD;
        size -= KCP_OVERHEAD;
        if (size < len)
            return -1;
        if (cmd != KCP_CMD_PUSH && cmd != KCP_CMD_ACK && cmd != KCP_CMD_WASK &&
            cmd != KCP_CMD_WINS)
            return -1;

        k->rmt_wnd = wnd;
        parse_una(k, una);

        if (cmd == KCP_CMD_ACK) {
            if (parse_ack(k, sn) && time_diff(k->current, ts) >= 0)
                update_ack(k, time_diff(k->current, ts));
        } else if (cmd == KCP_CMD_PUSH) {
            if (time_diff(sn, k->rcv_nxt + k->rcv_wnd) < 0) {
                ack_push(k, sn, ts);
                if (time_diff(sn, k->rcv_nxt) >= 0) {
                    kcp_seg *seg = seg_new(len, len);
                    if (!seg)
                        return -1;
                    seg->conv = conv;
                    seg->cmd = cmd;
                    seg->frg = frg;
                    seg->wnd = wnd;
                    seg->ts = ts;
                    seg->sn = sn;
                    seg->una = una;
                    if (len)
                        memcpy(seg->data, data, len);
                    parse_data(k, seg);
                }
            }
        } else if (cmd == KCP_CMD_WASK) {
            k->probe |= 2u;
        }
        data += len;
        size -= len;
    }
    return 0;
}

static size_t encode_seg(uint8_t *dst, uint32_t conv, uint8_t cmd, uint8_t frg, uint16_t wnd,
                         uint32_t ts, uint32_t sn, uint32_t una, uint32_t len)
{
    put_u32_le(dst, conv);
    dst[4] = cmd;
    dst[5] = frg;
    put_u16_le(dst + 6, wnd);
    put_u32_le(dst + 8, ts);
    put_u32_le(dst + 12, sn);
    put_u32_le(dst + 16, una);
    put_u32_le(dst + 20, len);
    return KCP_OVERHEAD;
}

static uint16_t wnd_unused(const nk_kcp *k)
{
    return k->nrcv_que < k->rcv_wnd ? (uint16_t)(k->rcv_wnd - k->nrcv_que) : 0;
}

void nk_kcp_flush(nk_kcp *k)
{
    if (!k || !k->updated)
        return;
    uint8_t *buf = k->outbuf;
    size_t pos = 0;
    uint16_t wnd = wnd_unused(k);

    /* 1. Flush ACKs */
    for (uint32_t i = 0; i < k->ackcount; i++) {
        if (pos + KCP_OVERHEAD > k->mtu) {
            k->output(buf, pos, k->user);
            pos = 0;
        }
        pos += encode_seg(buf + pos, k->conv, KCP_CMD_ACK, 0, wnd, k->acklist[i * 2 + 1],
                          k->acklist[i * 2], k->rcv_nxt, 0);
    }
    k->ackcount = 0;

    /* 2. Remote window probe */
    if (k->rmt_wnd == 0) {
        if (k->probe_wait == 0) {
            k->probe_wait = KCP_PROBE_INIT;
            k->ts_probe = k->current + k->probe_wait;
        } else if (time_diff(k->current, k->ts_probe) >= 0) {
            if (k->probe_wait < KCP_PROBE_INIT)
                k->probe_wait = KCP_PROBE_INIT;
            k->probe_wait += k->probe_wait / 2;
            if (k->probe_wait > KCP_PROBE_LIMIT)
                k->probe_wait = KCP_PROBE_LIMIT;
            k->ts_probe = k->current + k->probe_wait;
            k->probe |= 1u;
        }
    } else {
        k->ts_probe = 0;
        k->probe_wait = 0;
    }

    if (k->probe & 1u) {
        if (pos + KCP_OVERHEAD > k->mtu) {
            k->output(buf, pos, k->user);
            pos = 0;
        }
        pos += encode_seg(buf + pos, k->conv, KCP_CMD_WASK, 0, wnd, 0, 0, k->rcv_nxt, 0);
    }
    if (k->probe & 2u) {
        if (pos + KCP_OVERHEAD > k->mtu) {
            k->output(buf, pos, k->user);
            pos = 0;
        }
        pos += encode_seg(buf + pos, k->conv, KCP_CMD_WINS, 0, wnd, 0, 0, k->rcv_nxt, 0);
    }
    k->probe = 0;

    /* 3. Move segments from snd_queue to snd_buf within window (nc=1: no cwnd cap) */
    uint32_t cwnd = k->snd_wnd < k->rmt_wnd ? k->snd_wnd : k->rmt_wnd;
    while (time_diff(k->snd_nxt, k->snd_una + cwnd) < 0 && k->snd_queue_head) {
        kcp_seg *s = list_pop(&k->snd_queue_head, &k->snd_queue_tail);
        k->nsnd_que--;
        s->conv = k->conv;
        s->cmd = KCP_CMD_PUSH;
        s->frg = 0;
        s->wnd = wnd;
        s->ts = k->current;
        s->sn = k->snd_nxt++;
        s->una = k->rcv_nxt;
        s->resendts = k->current;
        s->rto = k->rx_rto;
        s->xmit = 0;
        list_push(&k->snd_buf_head, &k->snd_buf_tail, s);
        k->nsnd_buf++;
    }

    /* 4. Transmit new and timed-out data segments */
    for (kcp_seg *s = k->snd_buf_head; s; s = s->next) {
        int need = 0;
        if (s->xmit == 0) {
            need = 1;
            s->xmit = 1;
            s->rto = k->rx_rto;
            s->resendts = k->current + s->rto;
        } else if (time_diff(k->current, s->resendts) >= 0) {
            need = 1;
            s->xmit++;
            if (s->xmit >= KCP_DEAD_LINK)
                k->dead_link = 1;
            s->rto += k->rx_rto;
            if (s->rto > KCP_RTO_MAX)
                s->rto = KCP_RTO_MAX;
            s->resendts = k->current + s->rto;
        }
        if (need) {
            s->conv = k->conv;
            s->ts = k->current;
            s->wnd = wnd;
            s->una = k->rcv_nxt;
            size_t seg_sz = KCP_OVERHEAD + s->len;
            if (pos + seg_sz > k->mtu && pos > 0) {
                k->output(buf, pos, k->user);
                pos = 0;
            }
            pos += encode_seg(buf + pos, k->conv, s->cmd, s->frg, s->wnd, s->ts, s->sn, s->una,
                              s->len);
            if (s->len) {
                memcpy(buf + pos, s->data, s->len);
                pos += s->len;
            }
        }
    }

    if (pos > 0)
        k->output(buf, pos, k->user);
}

void nk_kcp_update(nk_kcp *k, uint32_t current)
{
    if (!k)
        return;
    k->current = current;
    if (!k->updated) {
        k->updated = 1;
        k->ts_flush = k->current;
    }
    int32_t slap = time_diff(k->current, k->ts_flush);
    if (slap >= 10000 || slap < -10000) {
        k->ts_flush = k->current;
        slap = 0;
    }
    if (slap >= 0) {
        k->ts_flush += k->interval;
        if (time_diff(k->current, k->ts_flush) >= 0)
            k->ts_flush = k->current + k->interval;
        nk_kcp_flush(k);
    }
}
