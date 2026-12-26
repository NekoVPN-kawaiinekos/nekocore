/* SPDX-License-Identifier: MPL-2.0 */
/* Minimal self-contained RFC 1950 (zlib) + RFC 1951 (deflate) decompressor
 * for sing-box .srs binary rule-sets. Zero external dependencies. */
#include "nk_internal.h"

#include <limits.h>

#define MAX_BITS 15
#define MAX_LITLEN 288
#define MAX_DIST 32

typedef struct {
    const uint8_t *in;
    size_t in_len;
    size_t in_pos;
    uint32_t bitbuf;
    int bitcnt;
} bit_reader;

typedef struct {
    uint16_t count[MAX_BITS + 1];
    uint16_t symbol[MAX_LITLEN];
} huff_table;

static inline int need_bits(bit_reader *br, int n)
{
    while (br->bitcnt < n) {
        if (br->in_pos >= br->in_len)
            return -1;
        br->bitbuf |= (uint32_t)br->in[br->in_pos++] << br->bitcnt;
        br->bitcnt += 8;
    }
    return 0;
}

static inline int read_bits(bit_reader *br, int n, uint32_t *out)
{
    if (n == 0) {
        *out = 0;
        return 0;
    }
    if (need_bits(br, n) != 0)
        return -1;
    *out = br->bitbuf & ((1u << n) - 1u);
    br->bitbuf >>= n;
    br->bitcnt -= n;
    return 0;
}

static int huff_build(huff_table *t, const uint8_t *lengths, int nsyms)
{
    int offs[MAX_BITS + 1];
    memset(t->count, 0, sizeof(t->count));
    for (int i = 0; i < nsyms; i++) {
        if (lengths[i] > MAX_BITS)
            return -1;
        t->count[lengths[i]]++;
    }
    if (t->count[0] == nsyms)
        return 0; /* empty table allowed for distance-only cases */

    int left = 1;
    for (int len = 1; len <= MAX_BITS; len++) {
        left <<= 1;
        left -= t->count[len];
        if (left < 0)
            return -1; /* over-subscribed */
    }

    offs[1] = 0;
    for (int len = 1; len < MAX_BITS; len++)
        offs[len + 1] = offs[len] + t->count[len];

    for (int sym = 0; sym < nsyms; sym++) {
        if (lengths[sym] != 0)
            t->symbol[offs[lengths[sym]]++] = (uint16_t)sym;
    }
    return 0;
}

static int huff_decode(bit_reader *br, const huff_table *t)
{
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= MAX_BITS; len++) {
        uint32_t bit = 0;
        if (read_bits(br, 1, &bit) != 0)
            return -1;
        code |= (int)bit;
        int count = t->count[len];
        if (code - count < first)
            return t->symbol[index + (code - first)];
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    return -1;
}

typedef struct {
    uint8_t *buf;
    size_t len;
    size_t cap;
    size_t max_out;
} out_buf;

static int out_reserve(out_buf *o, size_t extra)
{
    if (extra > o->max_out || o->len > o->max_out - extra)
        return -1;
    if (o->len + extra <= o->cap)
        return 0;
    size_t ncap = o->cap ? (o->cap > o->max_out / 2 ? o->max_out : o->cap * 2)
                         : (o->max_out < 4096 ? o->max_out : 4096);
    while (ncap < o->len + extra) {
        if (ncap > o->max_out / 2) {
            ncap = o->max_out;
            break;
        }
        ncap *= 2;
    }
    uint8_t *nb = (uint8_t *)realloc(o->buf, ncap);
    if (!nb)
        return -1;
    o->buf = nb;
    o->cap = ncap;
    return 0;
}

static int inflate_codes(bit_reader *br, out_buf *o, const huff_table *litlen, const huff_table *dist)
{
    static const uint16_t len_base[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    };
    static const uint8_t len_extra[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const uint16_t dist_base[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
    };
    static const uint8_t dist_extra[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };

    for (;;) {
        int sym = huff_decode(br, litlen);
        if (sym < 0)
            return -1;
        if (sym < 256) {
            if (out_reserve(o, 1) != 0)
                return -1;
            o->buf[o->len++] = (uint8_t)sym;
        } else if (sym == 256) {
            return 0;
        } else {
            sym -= 257;
            if (sym >= 29)
                return -1;
            uint32_t eb = 0;
            if (read_bits(br, len_extra[sym], &eb) != 0)
                return -1;
            size_t match_len = (size_t)len_base[sym] + eb;

            int dsym = huff_decode(br, dist);
            if (dsym < 0 || dsym >= 30)
                return -1;
            uint32_t db = 0;
            if (read_bits(br, dist_extra[dsym], &db) != 0)
                return -1;
            size_t match_dist = (size_t)dist_base[dsym] + db;
            if (match_dist == 0 || match_dist > o->len)
                return -1;
            if (out_reserve(o, match_len) != 0)
                return -1;
            for (size_t i = 0; i < match_len; i++) {
                o->buf[o->len] = o->buf[o->len - match_dist];
                o->len++;
            }
        }
    }
}

static int inflate_fixed(bit_reader *br, out_buf *o)
{
    uint8_t lengths[MAX_LITLEN];
    int i = 0;
    for (; i < 144; i++) lengths[i] = 8;
    for (; i < 256; i++) lengths[i] = 9;
    for (; i < 280; i++) lengths[i] = 7;
    for (; i < 288; i++) lengths[i] = 8;
    huff_table litlen, dist;
    if (huff_build(&litlen, lengths, 288) != 0)
        return -1;
    for (i = 0; i < 30; i++) lengths[i] = 5;
    if (huff_build(&dist, lengths, 30) != 0)
        return -1;
    return inflate_codes(br, o, &litlen, &dist);
}

static int inflate_dynamic(bit_reader *br, out_buf *o)
{
    static const uint8_t order[19] = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    };
    uint32_t nlen = 0, ndist = 0, ncode = 0;
    if (read_bits(br, 5, &nlen) != 0 || read_bits(br, 5, &ndist) != 0 ||
        read_bits(br, 4, &ncode) != 0)
        return -1;
    nlen += 257;
    ndist += 1;
    ncode += 4;
    if (nlen > MAX_LITLEN || ndist > MAX_DIST)
        return -1;

    uint8_t lengths[MAX_LITLEN + MAX_DIST];
    memset(lengths, 0, sizeof(lengths));
    for (uint32_t i = 0; i < ncode; i++) {
        uint32_t v = 0;
        if (read_bits(br, 3, &v) != 0)
            return -1;
        lengths[order[i]] = (uint8_t)v;
    }
    huff_table code_tbl;
    if (huff_build(&code_tbl, lengths, 19) != 0)
        return -1;

    uint32_t idx = 0, total = nlen + ndist;
    while (idx < total) {
        int sym = huff_decode(br, &code_tbl);
        if (sym < 0)
            return -1;
        if (sym < 16) {
            lengths[idx++] = (uint8_t)sym;
        } else {
            uint8_t val = 0;
            uint32_t rep = 0;
            if (sym == 16) {
                if (idx == 0 || read_bits(br, 2, &rep) != 0)
                    return -1;
                val = lengths[idx - 1];
                rep += 3;
            } else if (sym == 17) {
                if (read_bits(br, 3, &rep) != 0)
                    return -1;
                rep += 3;
            } else if (sym == 18) {
                if (read_bits(br, 7, &rep) != 0)
                    return -1;
                rep += 11;
            } else {
                return -1;
            }
            if (idx + rep > total)
                return -1;
            while (rep--)
                lengths[idx++] = val;
        }
    }

    if (lengths[256] == 0)
        return -1;
    huff_table litlen, dist;
    if (huff_build(&litlen, lengths, (int)nlen) != 0)
        return -1;
    if (huff_build(&dist, lengths + nlen, (int)ndist) != 0)
        return -1;
    return inflate_codes(br, o, &litlen, &dist);
}

static uint32_t adler32_calc(const uint8_t *data, size_t len)
{
    uint32_t s1 = 1, s2 = 0;
    for (size_t i = 0; i < len; i++) {
        s1 = (s1 + data[i]) % 65521u;
        s2 = (s2 + s1) % 65521u;
    }
    return (s2 << 16) | s1;
}

int nk_zlib_inflate(const uint8_t *in, size_t in_len, size_t max_out,
                    uint8_t **out_ptr, size_t *out_len)
{
    if (!in || in_len < 6 || !out_ptr || !out_len)
        return -1;
    uint8_t cmf = in[0], flg = in[1];
    if ((cmf & 0x0f) != 8 || (cmf >> 4) > 7)
        return -1;
    if ((((uint32_t)cmf << 8) | flg) % 31 != 0)
        return -1;
    if (flg & 0x20)
        return -1; /* preset dict unsupported */

    bit_reader br = { in + 2, in_len - 2, 0, 0, 0 };
    out_buf o = { NULL, 0, 0, max_out ? max_out : (32u << 20) };

    uint32_t bfinal = 0;
    do {
        uint32_t btype = 0;
        if (read_bits(&br, 1, &bfinal) != 0 || read_bits(&br, 2, &btype) != 0)
            goto fail;
        if (btype == 0) {
            /* align to byte boundary */
            int drop = br.bitcnt & 7;
            br.bitbuf >>= drop;
            br.bitcnt -= drop;
            uint8_t hdr[4];
            for (int i = 0; i < 4; i++) {
                uint32_t b = 0;
                if (read_bits(&br, 8, &b) != 0)
                    goto fail;
                hdr[i] = (uint8_t)b;
            }
            uint16_t len = (uint16_t)(hdr[0] | ((uint16_t)hdr[1] << 8));
            uint16_t nlen = (uint16_t)(hdr[2] | ((uint16_t)hdr[3] << 8));
            if ((uint16_t)(len ^ nlen) != 0xffffu)
                goto fail;
            if (out_reserve(&o, len) != 0)
                goto fail;
            for (uint16_t i = 0; i < len; i++) {
                uint32_t b = 0;
                if (read_bits(&br, 8, &b) != 0)
                    goto fail;
                o.buf[o.len++] = (uint8_t)b;
            }
        } else if (btype == 1) {
            if (inflate_fixed(&br, &o) != 0)
                goto fail;
        } else if (btype == 2) {
            if (inflate_dynamic(&br, &o) != 0)
                goto fail;
        } else {
            goto fail;
        }
    } while (!bfinal);

    /* Align to byte boundary and verify Adler-32 trailer. */
    int drop = br.bitcnt & 7;
    br.bitbuf >>= drop;
    br.bitcnt -= drop;
    uint32_t want = 0;
    for (int i = 0; i < 4; i++) {
        uint32_t b = 0;
        if (read_bits(&br, 8, &b) != 0)
            goto fail;
        want = (want << 8) | b;
    }
    if (adler32_calc(o.buf ? o.buf : (const uint8_t *)"", o.len) != want)
        goto fail;

    if (!o.buf) {
        o.buf = (uint8_t *)malloc(1);
        if (!o.buf)
            goto fail;
    }
    *out_ptr = o.buf;
    *out_len = o.len;
    return 0;

fail:
    free(o.buf);
    return -1;
}
