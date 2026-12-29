/* SPDX-License-Identifier: MPL-2.0 */
/* Ultra-low-RAM geofile & routing engine for nekocore.
 *
 * Supported geofile formats:
 *   - Xray protobuf: geosite.dat (incl. @attr), geoip.dat (incl. inverse_match),
 *                    and ext:<file.dat>:<tag> (streamed: only referenced tags loaded)
 *   - sing-box rule-sets: *.srs (binary v1..v5, zero-unpack succinct domain trie +
 *                         sorted IP ranges) and *.json source rule-sets
 *   - sing-box legacy DBs: geosite.db (direct tag seek) and geoip.db (MaxMind MMDB)
 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <regex.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __unix__
#include <sys/mman.h>
#endif

/* ================================================================== */
/* Compact IP range set (IPv4 8 B/range, IPv6 32 B/range)             */
/* ================================================================== */

typedef struct {
    uint32_t from;
    uint32_t to;
} ip4_range;

typedef struct {
    uint8_t from[16];
    uint8_t to[16];
} ip6_range;

typedef struct {
    ip4_range *r4;
    size_t n4, cap4;
    ip6_range *r6;
    size_t n6, cap6;
    int finalized;
} nk_ipset;

static void ipset_free(nk_ipset *s)
{
    free(s->r4);
    free(s->r6);
    memset(s, 0, sizeof(*s));
}

static int ipset_add4_range(nk_ipset *s, uint32_t from, uint32_t to)
{
    if (from > to) {
        uint32_t t = from;
        from = to;
        to = t;
    }
    if (s->n4 == s->cap4) {
        size_t ncap = s->cap4 ? s->cap4 * 2 : 32;
        ip4_range *nr = (ip4_range *)realloc(s->r4, ncap * sizeof(*nr));
        if (!nr)
            return -1;
        s->r4 = nr;
        s->cap4 = ncap;
    }
    s->r4[s->n4].from = from;
    s->r4[s->n4].to = to;
    s->n4++;
    s->finalized = 0;
    return 0;
}

static int ipset_add6_range(nk_ipset *s, const uint8_t from[16], const uint8_t to[16])
{
    if (s->n6 == s->cap6) {
        size_t ncap = s->cap6 ? s->cap6 * 2 : 16;
        ip6_range *nr = (ip6_range *)realloc(s->r6, ncap * sizeof(*nr));
        if (!nr)
            return -1;
        s->r6 = nr;
        s->cap6 = ncap;
    }
    if (memcmp(from, to, 16) <= 0) {
        memcpy(s->r6[s->n6].from, from, 16);
        memcpy(s->r6[s->n6].to, to, 16);
    } else {
        memcpy(s->r6[s->n6].from, to, 16);
        memcpy(s->r6[s->n6].to, from, 16);
    }
    s->n6++;
    s->finalized = 0;
    return 0;
}

static int ipset_add_cidr_bytes(nk_ipset *s, const uint8_t *ip, size_t iplen, uint32_t prefix)
{
    if (iplen == 4) {
        if (prefix > 32)
            return -1;
        uint32_t v = ((uint32_t)ip[0] << 24) | ((uint32_t)ip[1] << 16) |
                     ((uint32_t)ip[2] << 8) | (uint32_t)ip[3];
        uint32_t mask = prefix == 0 ? 0u : (~0u << (32u - prefix));
        uint32_t lo = v & mask;
        uint32_t hi = lo | ~mask;
        return ipset_add4_range(s, lo, hi);
    }
    if (iplen == 16) {
        if (prefix > 128)
            return -1;
        uint8_t lo[16], hi[16];
        memcpy(lo, ip, 16);
        memcpy(hi, ip, 16);
        uint32_t full = prefix / 8;
        uint32_t rem = prefix % 8;
        if (full < 16) {
            uint8_t mask = rem ? (uint8_t)(0xffu << (8u - rem)) : 0u;
            lo[full] &= mask;
            hi[full] = (uint8_t)(lo[full] | ~mask);
            for (uint32_t i = full + 1; i < 16; i++) {
                lo[i] = 0x00;
                hi[i] = 0xff;
            }
        }
        return ipset_add6_range(s, lo, hi);
    }
    return -1;
}

static int ipset_add_cidr_str(nk_ipset *s, const char *cidr)
{
    char buf[128];
    const char *slash = strchr(cidr, '/');
    size_t alen = slash ? (size_t)(slash - cidr) : strlen(cidr);
    if (alen == 0 || alen >= sizeof(buf))
        return -1;
    memcpy(buf, cidr, alen);
    buf[alen] = '\0';

    uint8_t ip4[4], ip6[16];
    if (inet_pton(AF_INET, buf, ip4) == 1) {
        long pfx = 32;
        if (slash) {
            const char *ps = slash + 1;
            if (*ps < '0' || *ps > '9')
                return -1;
            char *end = NULL;
            errno = 0;
            pfx = strtol(ps, &end, 10);
            if (errno || !end || end == ps || *end != '\0' || pfx < 0 || pfx > 32)
                return -1;
        }
        return ipset_add_cidr_bytes(s, ip4, 4, (uint32_t)pfx);
    }
    if (inet_pton(AF_INET6, buf, ip6) == 1) {
        long pfx = 128;
        if (slash) {
            const char *ps = slash + 1;
            if (*ps < '0' || *ps > '9')
                return -1;
            char *end = NULL;
            errno = 0;
            pfx = strtol(ps, &end, 10);
            if (errno || !end || end == ps || *end != '\0' || pfx < 0 || pfx > 128)
                return -1;
        }
        return ipset_add_cidr_bytes(s, ip6, 16, (uint32_t)pfx);
    }
    return -1;
}

static int cmp_ip4_range(const void *a, const void *b)
{
    const ip4_range *x = (const ip4_range *)a;
    const ip4_range *y = (const ip4_range *)b;
    if (x->from != y->from)
        return x->from < y->from ? -1 : 1;
    if (x->to != y->to)
        return x->to < y->to ? -1 : 1;
    return 0;
}

static int cmp_ip6_range(const void *a, const void *b)
{
    const ip6_range *x = (const ip6_range *)a;
    const ip6_range *y = (const ip6_range *)b;
    int c = memcmp(x->from, y->from, 16);
    if (c != 0)
        return c;
    return memcmp(x->to, y->to, 16);
}

static int ip6_adjacent_or_overlap(const uint8_t prev_to[16], const uint8_t next_from[16])
{
    if (memcmp(next_from, prev_to, 16) <= 0)
        return 1;
    uint8_t plus1[16];
    memcpy(plus1, prev_to, 16);
    for (int i = 15; i >= 0; i--) {
        if (++plus1[i] != 0)
            return memcmp(next_from, plus1, 16) <= 0;
    }
    return 1; /* prev_to was all 0xff */
}

static void ipset_finalize(nk_ipset *s)
{
    if (s->finalized)
        return;
    if (s->n4 > 1) {
        qsort(s->r4, s->n4, sizeof(ip4_range), cmp_ip4_range);
        size_t w = 0;
        for (size_t i = 1; i < s->n4; i++) {
            if (s->r4[i].from <= s->r4[w].to ||
                (s->r4[w].to != 0xffffffffu && s->r4[i].from == s->r4[w].to + 1u)) {
                if (s->r4[i].to > s->r4[w].to)
                    s->r4[w].to = s->r4[i].to;
            } else {
                s->r4[++w] = s->r4[i];
            }
        }
        s->n4 = w + 1;
        ip4_range *shrunk = (ip4_range *)realloc(s->r4, s->n4 * sizeof(ip4_range));
        if (shrunk) {
            s->r4 = shrunk;
            s->cap4 = s->n4;
        }
    }
    if (s->n6 > 1) {
        qsort(s->r6, s->n6, sizeof(ip6_range), cmp_ip6_range);
        size_t w = 0;
        for (size_t i = 1; i < s->n6; i++) {
            if (ip6_adjacent_or_overlap(s->r6[w].to, s->r6[i].from)) {
                if (memcmp(s->r6[i].to, s->r6[w].to, 16) > 0)
                    memcpy(s->r6[w].to, s->r6[i].to, 16);
            } else {
                s->r6[++w] = s->r6[i];
            }
        }
        s->n6 = w + 1;
        ip6_range *shrunk = (ip6_range *)realloc(s->r6, s->n6 * sizeof(ip6_range));
        if (shrunk) {
            s->r6 = shrunk;
            s->cap6 = s->n6;
        }
    }
    s->finalized = 1;
}

static int ipset_match4(const nk_ipset *s, uint32_t v)
{
    size_t lo = 0, hi = s->n4;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (v < s->r4[mid].from)
            hi = mid;
        else if (v > s->r4[mid].to)
            lo = mid + 1;
        else
            return 1;
    }
    return 0;
}

static int ipset_match6(const nk_ipset *s, const uint8_t v[16])
{
    size_t lo = 0, hi = s->n6;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (memcmp(v, s->r6[mid].from, 16) < 0)
            hi = mid;
        else if (memcmp(v, s->r6[mid].to, 16) > 0)
            lo = mid + 1;
        else
            return 1;
    }
    return 0;
}

static int parse_ip_literal(const char *s, int *is_v6, uint32_t *v4, uint8_t v6[16])
{
    if (!s || !*s)
        return 0;
    uint8_t b4[4];
    if (inet_pton(AF_INET, s, b4) == 1) {
        *is_v6 = 0;
        *v4 = ((uint32_t)b4[0] << 24) | ((uint32_t)b4[1] << 16) |
              ((uint32_t)b4[2] << 8) | (uint32_t)b4[3];
        return 1;
    }
    if (inet_pton(AF_INET6, s, v6) == 1) {
        static const uint8_t v4map[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        if (memcmp(v6, v4map, 12) == 0) {
            *is_v6 = 0;
            *v4 = ((uint32_t)v6[12] << 24) | ((uint32_t)v6[13] << 16) |
                  ((uint32_t)v6[14] << 8) | (uint32_t)v6[15];
            return 1;
        }
        *is_v6 = 1;
        return 1;
    }
    return 0;
}

int nk_ip_is_literal(const char *host)
{
    int v6 = 0;
    uint32_t a4 = 0;
    uint8_t a6[16];
    return parse_ip_literal(host, &v6, &a4, a6);
}

static int ip4_is_private(uint32_t v)
{
    uint32_t o0 = v >> 24;
    uint32_t o1 = (v >> 16) & 0xffu;
    uint32_t o2 = (v >> 8) & 0xffu;
    if (o0 == 0 || o0 == 10 || o0 == 127)
        return 1;
    if (o0 == 100 && o1 >= 64 && o1 <= 127) /* 100.64.0.0/10 CGNAT */
        return 1;
    if (o0 == 169 && o1 == 254) /* link-local */
        return 1;
    if (o0 == 172 && o1 >= 16 && o1 <= 31) /* 172.16.0.0/12 */
        return 1;
    if (o0 == 192 && o1 == 0 && o2 == 0) /* 192.0.0.0/24 IETF protocol assignments */
        return 1;
    if (o0 == 192 && o1 == 168) /* 192.168.0.0/16 */
        return 1;
    if (o0 >= 224) /* multicast & reserved */
        return 1;
    return 0;
}

static int ip6_is_private(const uint8_t v[16])
{
    static const uint8_t unspec[16] = { 0 };
    static const uint8_t loop[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    static const uint8_t nat64_wk[12] = { 0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0 };
    static const uint8_t nat64_loc[6] = { 0x00, 0x64, 0xff, 0x9b, 0x00, 0x01 };
    static const uint8_t siit_pfx[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0 };
    static const uint8_t v4compat[12] = { 0 };
    if (memcmp(v, unspec, 16) == 0 || memcmp(v, loop, 16) == 0)
        return 1;
    if ((v[0] & 0xfe) == 0xfc) /* fc00::/7 ULA */
        return 1;
    if (v[0] == 0xfe && (v[1] & 0xc0) == 0x80) /* fe80::/10 link-local */
        return 1;
    if (v[0] == 0xfe && (v[1] & 0xc0) == 0xc0) /* fec0::/10 deprecated site-local */
        return 1;
    if (v[0] == 0xff) /* ff00::/8 multicast */
        return 1;
    if (v[0] == 0x01 && v[1] == 0x00 && v[2] == 0 && v[3] == 0 &&
        v[4] == 0 && v[5] == 0 && v[6] == 0 && v[7] == 0) /* 100::/64 discard */
        return 1;
    if (v[0] == 0x20 && v[1] == 0x01 && v[2] == 0x0d && v[3] == 0xb8) /* 2001:db8::/32 doc */
        return 1;
    if (memcmp(v, nat64_loc, 6) == 0) /* 64:ff9b:1::/48 local-use NAT64 */
        return 1;
    if (memcmp(v, nat64_wk, 12) == 0 || memcmp(v, siit_pfx, 12) == 0 ||
        memcmp(v, v4compat, 12) == 0) {
        uint32_t v4 = ((uint32_t)v[12] << 24) | ((uint32_t)v[13] << 16) |
                      ((uint32_t)v[14] << 8) | (uint32_t)v[15];
        return ip4_is_private(v4);
    }
    return 0;
}

/* ================================================================== */
/* sing-box Succinct Domain Trie (zero-unpack .srs matcher)           */
/* ================================================================== */

typedef struct {
    uint64_t *leaves;
    size_t nleaves;
    uint64_t *bitmap;
    size_t nbitmap;
    uint8_t *labels;
    size_t nlabels;
    int32_t *ranks;   /* nbitmap + 1 */
    int32_t *selects; /* (total_ones / 32) + 2 */
    int32_t total_ones;
} nk_succinct_set;

static void succinct_free(nk_succinct_set *ss)
{
    free(ss->leaves);
    free(ss->bitmap);
    free(ss->labels);
    free(ss->ranks);
    free(ss->selects);
    memset(ss, 0, sizeof(*ss));
}

static inline int popcnt64(uint64_t x)
{
    return __builtin_popcountll(x);
}

static inline int ctz64(uint64_t x)
{
    return __builtin_ctzll(x);
}

static inline int clz64(uint64_t x)
{
    return __builtin_clzll(x);
}

static inline int bm_get(const uint64_t *bm, size_t nwords, int32_t idx)
{
    if (idx < 0)
        return 1;
    size_t w = (size_t)idx >> 6;
    if (w >= nwords)
        return 1;
    return (bm[w] >> ((unsigned)idx & 63u)) & 1u;
}

static int succinct_build_index(nk_succinct_set *ss)
{
    ss->ranks = (int32_t *)malloc((ss->nbitmap + 1) * sizeof(int32_t));
    if (!ss->ranks)
        return -1;
    int32_t n = 0;
    for (size_t i = 0; i < ss->nbitmap; i++) {
        ss->ranks[i] = n;
        n += popcnt64(ss->bitmap[i]);
    }
    ss->ranks[ss->nbitmap] = n;
    ss->total_ones = n;

    size_t nsel = (size_t)(n / 32) + 2;
    ss->selects = (int32_t *)malloc(nsel * sizeof(int32_t));
    if (!ss->selects)
        return -1;
    int32_t ith = -1;
    size_t si = 0;
    for (size_t wi = 0; wi < ss->nbitmap; wi++) {
        uint64_t w = ss->bitmap[wi];
        while (w) {
            int bit = ctz64(w);
            ith++;
            if ((ith & 31) == 0 && si < nsel)
                ss->selects[si++] = (int32_t)((wi << 6) | (size_t)bit);
            w &= w - 1;
        }
    }
    while (si < nsel)
        ss->selects[si++] = (int32_t)(ss->nbitmap << 6);
    return 0;
}

static inline int32_t succinct_count_zeros(const nk_succinct_set *ss, int32_t i)
{
    size_t wi = (size_t)i >> 6;
    unsigned j = (unsigned)i & 63u;
    int32_t c1 = ss->ranks[wi];
    if (wi < ss->nbitmap && j > 0)
        c1 += popcnt64(ss->bitmap[wi] & ((1ULL << j) - 1ULL));
    return i - c1;
}

static int32_t succinct_select_one(const nk_succinct_set *ss, int32_t i)
{
    if (i < 0 || i >= ss->total_ones)
        return (int32_t)(ss->nbitmap << 6);
    size_t wi = (size_t)ss->selects[i >> 5] >> 6;
    while (wi + 1 < ss->nbitmap && ss->ranks[wi + 1] <= i)
        wi++;
    int32_t rem = i - ss->ranks[wi];
    uint64_t w = ss->bitmap[wi];
    while (rem > 0 && w) {
        w &= w - 1;
        rem--;
    }
    if (!w)
        return (int32_t)(ss->nbitmap << 6);
    return (int32_t)((wi << 6) | (size_t)ctz64(w));
}

/* Reverses a lowercased ASCII domain (strips optional trailing '.'). */
static size_t norm_reverse_domain(const char *dom, size_t dlen, char out[256])
{
    while (dlen > 0 && dom[dlen - 1] == '.')
        dlen--;
    if (dlen == 0 || dlen > 255)
        return 0;
    for (size_t i = 0; i < dlen; i++) {
        unsigned char c = (unsigned char)dom[dlen - 1 - i];
        out[i] = (char)(c >= 'A' && c <= 'Z' ? c + 32 : c);
    }
    out[dlen] = '\0';
    return dlen;
}

static int succinct_match(const nk_succinct_set *ss, const char *rev, size_t rlen)
{
    if (!ss->nbitmap)
        return 0;
    int32_t node_id = 0, bm_idx = 0;
    for (size_t i = 0; i < rlen; i++) {
        uint8_t ch = (uint8_t)rev[i];
        for (;; bm_idx++) {
            if (bm_get(ss->bitmap, ss->nbitmap, bm_idx))
                return 0;
            size_t li = (size_t)(bm_idx - node_id);
            if (li >= ss->nlabels)
                return 0;
            uint8_t next = ss->labels[li];
            if (next == '\r')
                return 1;
            if (next == '\n') {
                int32_t next_node = succinct_count_zeros(ss, bm_idx + 1);
                if (ch == '.' && bm_get(ss->leaves, ss->nleaves, next_node))
                    return 1;
            }
            if (next == ch)
                break;
        }
        node_id = succinct_count_zeros(ss, bm_idx + 1);
        bm_idx = succinct_select_one(ss, node_id - 1) + 1;
    }
    if (bm_get(ss->leaves, ss->nleaves, node_id))
        return 1;
    for (;; bm_idx++) {
        if (bm_get(ss->bitmap, ss->nbitmap, bm_idx))
            return 0;
        size_t li = (size_t)(bm_idx - node_id);
        if (li >= ss->nlabels)
            return 0;
        uint8_t next = ss->labels[li];
        if (next == '\r' || next == '\n')
            return 1;
    }
}

/* ================================================================== */
/* Compact Flat-Arena Domain Set (Xray .dat / sing-box .db / inline)  */
/* ================================================================== */

enum {
    DOM_FULL = 0,
    DOM_SUFFIX = 1
};

typedef struct {
    uint32_t off;
    uint16_t len;
    uint8_t kind;
    uint8_t pad;
} dom_entry;

typedef struct {
    uint32_t off;
    uint16_t len;
    uint16_t pad;
} kw_entry;

typedef struct {
    char *pool;
    size_t pool_len, pool_cap;
    dom_entry *entries;
    size_t nentries, cap_entries;
    int finalized;

    char *kw_pool;
    size_t kw_len, kw_cap;
    kw_entry *kws;
    size_t nkws, cap_kws;

    regex_t *regexes;
    size_t nregexes, cap_regexes;

    nk_succinct_set *succincts;
    size_t nsuccincts, cap_succincts;
} nk_domset;

static void domset_free(nk_domset *d)
{
    free(d->pool);
    free(d->entries);
    free(d->kw_pool);
    free(d->kws);
    for (size_t i = 0; i < d->nregexes; i++)
        regfree(&d->regexes[i]);
    free(d->regexes);
    for (size_t i = 0; i < d->nsuccincts; i++)
        succinct_free(&d->succincts[i]);
    free(d->succincts);
    memset(d, 0, sizeof(*d));
}

static int domset_is_empty(const nk_domset *d)
{
    return !d->nentries && !d->nkws && !d->nregexes && !d->nsuccincts;
}

static int domset_add_domain(nk_domset *d, const char *s, size_t len, uint8_t kind)
{
    while (len > 0 && s[0] == '.') {
        s++;
        len--;
        kind = DOM_SUFFIX;
    }
    char rev[256];
    size_t rlen = norm_reverse_domain(s, len, rev);
    if (!rlen)
        return 0;

    if (d->pool_len + rlen > d->pool_cap) {
        size_t ncap = d->pool_cap ? d->pool_cap * 2 : 4096;
        while (ncap < d->pool_len + rlen)
            ncap *= 2;
        char *np = (char *)realloc(d->pool, ncap);
        if (!np)
            return -1;
        d->pool = np;
        d->pool_cap = ncap;
    }
    if (d->nentries == d->cap_entries) {
        size_t ncap = d->cap_entries ? d->cap_entries * 2 : 64;
        dom_entry *ne = (dom_entry *)realloc(d->entries, ncap * sizeof(*ne));
        if (!ne)
            return -1;
        d->entries = ne;
        d->cap_entries = ncap;
    }
    uint32_t off = (uint32_t)d->pool_len;
    memcpy(d->pool + off, rev, rlen);
    d->pool_len += rlen;
    d->entries[d->nentries].off = off;
    d->entries[d->nentries].len = (uint16_t)rlen;
    d->entries[d->nentries].kind = kind;
    d->entries[d->nentries].pad = 0;
    d->nentries++;
    d->finalized = 0;
    return 0;
}

static int domset_add_keyword(nk_domset *d, const char *s, size_t len)
{
    if (!len || len > 512 || memchr(s, '\0', len) != NULL)
        return 0;
    if (d->kw_len + len + 1 > d->kw_cap) {
        size_t ncap = d->kw_cap ? d->kw_cap * 2 : 1024;
        while (ncap < d->kw_len + len + 1)
            ncap *= 2;
        char *np = (char *)realloc(d->kw_pool, ncap);
        if (!np)
            return -1;
        d->kw_pool = np;
        d->kw_cap = ncap;
    }
    if (d->nkws == d->cap_kws) {
        size_t ncap = d->cap_kws ? d->cap_kws * 2 : 16;
        kw_entry *ne = (kw_entry *)realloc(d->kws, ncap * sizeof(*ne));
        if (!ne)
            return -1;
        d->kws = ne;
        d->cap_kws = ncap;
    }
    uint32_t off = (uint32_t)d->kw_len;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        d->kw_pool[off + i] = (char)(c >= 'A' && c <= 'Z' ? c + 32 : c);
    }
    d->kw_pool[off + len] = '\0';
    d->kw_len += len + 1;
    d->kws[d->nkws].off = off;
    d->kws[d->nkws].len = (uint16_t)len;
    d->kws[d->nkws].pad = 0;
    d->nkws++;
    return 0;
}

static int domset_add_regex(nk_domset *d, const char *pat, size_t len)
{
    if (!len || len > 1024 || memchr(pat, '\0', len) != NULL)
        return 0;
    if (d->nregexes >= 256)
        return 0;
    char *z = (char *)malloc(len + 1);
    if (!z)
        return -1;
    memcpy(z, pat, len);
    z[len] = '\0';
    if (d->nregexes == d->cap_regexes) {
        size_t ncap = d->cap_regexes ? d->cap_regexes * 2 : 8;
        regex_t *nr = (regex_t *)realloc(d->regexes, ncap * sizeof(*nr));
        if (!nr) {
            free(z);
            return -1;
        }
        d->regexes = nr;
        d->cap_regexes = ncap;
    }
    int rc = regcomp(&d->regexes[d->nregexes], z, REG_EXTENDED | REG_ICASE | REG_NOSUB);
    if (rc == 0)
        d->nregexes++;
    else
        NK_LOGW("routing: ignoring invalid regex '%s'", z);
    free(z);
    return 0; /* ignore unsupported PCRE-only regexes gracefully */
}

static int domset_add_succinct(nk_domset *d, nk_succinct_set *ss)
{
    if (d->nsuccincts == d->cap_succincts) {
        size_t ncap = d->cap_succincts ? d->cap_succincts * 2 : 4;
        nk_succinct_set *ns = (nk_succinct_set *)realloc(d->succincts, ncap * sizeof(*ns));
        if (!ns)
            return -1;
        d->succincts = ns;
        d->cap_succincts = ncap;
    }
    d->succincts[d->nsuccincts++] = *ss;
    memset(ss, 0, sizeof(*ss));
    return 0;
}

static pthread_mutex_t g_sort_mu = PTHREAD_MUTEX_INITIALIZER;
static const char *g_sort_pool;

static int cmp_dom_entry(const void *a, const void *b)
{
    const dom_entry *x = (const dom_entry *)a;
    const dom_entry *y = (const dom_entry *)b;
    size_t ml = x->len < y->len ? x->len : y->len;
    int c = memcmp(g_sort_pool + x->off, g_sort_pool + y->off, ml);
    if (c != 0)
        return c;
    if (x->len != y->len)
        return x->len < y->len ? -1 : 1;
    return (int)y->kind - (int)x->kind; /* SUFFIX beats FULL on exact duplicate */
}

static void domset_finalize(nk_domset *d)
{
    if (d->finalized)
        return;
    if (d->nentries > 1) {
        pthread_mutex_lock(&g_sort_mu);
        g_sort_pool = d->pool;
        qsort(d->entries, d->nentries, sizeof(dom_entry), cmp_dom_entry);
        g_sort_pool = NULL;
        pthread_mutex_unlock(&g_sort_mu);
        size_t w = 0;
        for (size_t i = 1; i < d->nentries; i++) {
            if (d->entries[i].len == d->entries[w].len &&
                memcmp(d->pool + d->entries[i].off, d->pool + d->entries[w].off, d->entries[w].len) == 0) {
                if (d->entries[i].kind == DOM_SUFFIX)
                    d->entries[w].kind = DOM_SUFFIX;
            } else {
                d->entries[++w] = d->entries[i];
            }
        }
        d->nentries = w + 1;
    }
    if (d->pool && d->pool_len < d->pool_cap) {
        char *sp = (char *)realloc(d->pool, d->pool_len ? d->pool_len : 1);
        if (sp) {
            d->pool = sp;
            d->pool_cap = d->pool_len;
        }
    }
    if (d->entries && d->nentries < d->cap_entries) {
        dom_entry *se = (dom_entry *)realloc(d->entries, d->nentries * sizeof(dom_entry));
        if (se) {
            d->entries = se;
            d->cap_entries = d->nentries;
        }
    }
    d->finalized = 1;
}

static int domset_bsearch(const nk_domset *d, const char *rev, size_t rlen, int require_suffix)
{
    size_t lo = 0, hi = d->nentries;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const dom_entry *e = &d->entries[mid];
        size_t ml = rlen < e->len ? rlen : e->len;
        int c = memcmp(rev, d->pool + e->off, ml);
        if (c == 0) {
            if (rlen < e->len)
                c = -1;
            else if (rlen > e->len)
                c = 1;
        }
        if (c < 0)
            hi = mid;
        else if (c > 0)
            lo = mid + 1;
        else
            return (!require_suffix || e->kind == DOM_SUFFIX) ? 1 : 0;
    }
    return 0;
}

static int domset_match(const nk_domset *d, const char *host)
{
    if (!host || !*host || domset_is_empty(d))
        return 0;
    size_t hlen = strlen(host);
    while (hlen > 0 && host[hlen - 1] == '.')
        hlen--;
    if (!hlen || hlen > 255)
        return 0;

    char rev[256];
    size_t rlen = norm_reverse_domain(host, hlen, rev);
    if (!rlen)
        return 0;

    /* 1. sing-box succinct tries */
    for (size_t i = 0; i < d->nsuccincts; i++) {
        if (succinct_match(&d->succincts[i], rev, rlen))
            return 1;
    }

    /* 2. Flat-arena reversed full/suffix index */
    if (d->nentries > 0) {
        if (domset_bsearch(d, rev, rlen, 0))
            return 1;
        for (size_t i = 0; i < rlen; i++) {
            if (rev[i] == '.' && i > 0) {
                if (domset_bsearch(d, rev, i, 1))
                    return 1;
            }
        }
    }

    /* 3. Lowercased host for keyword / regex */
    if (d->nkws > 0 || d->nregexes > 0) {
        char low[256];
        for (size_t i = 0; i < hlen; i++) {
            unsigned char c = (unsigned char)host[i];
            low[i] = (char)(c >= 'A' && c <= 'Z' ? c + 32 : c);
        }
        low[hlen] = '\0';
        for (size_t i = 0; i < d->nkws; i++) {
            if (strstr(low, d->kw_pool + d->kws[i].off) != NULL)
                return 1;
        }
        for (size_t i = 0; i < d->nregexes; i++) {
            if (regexec(&d->regexes[i], low, 0, NULL, 0) == 0)
                return 1;
        }
    }
    return 0;
}

/* ================================================================== */
/* MaxMind MMDB Reader (sing-box legacy geoip.db)                     */
/* ================================================================== */

typedef struct {
    const uint8_t *data;
    size_t size;
    int mmapped;
    uint32_t node_count;
    uint32_t record_size; /* bits: 24, 28, or 32 */
    uint32_t ip_version;  /* 4 or 6 */
    size_t tree_size;
    size_t data_section;
    uint32_t v4_start_node;
} nk_mmdb;

static void mmdb_close(nk_mmdb *m)
{
    if (!m || !m->data)
        return;
#ifdef __unix__
    if (m->mmapped)
        munmap((void *)m->data, m->size);
    else
#endif
        free((void *)m->data);
    memset(m, 0, sizeof(*m));
}

static uint32_t mmdb_read_node(const nk_mmdb *m, uint32_t node, int bit)
{
    if (node >= m->node_count)
        return m->node_count;
    size_t node_bytes = (m->record_size * 2) / 8;
    size_t off = (size_t)node * node_bytes;
    if (off > m->tree_size || node_bytes > m->tree_size - off)
        return m->node_count;
    const uint8_t *p = m->data + off;
    if (m->record_size == 24) {
        const uint8_t *q = bit ? p + 3 : p;
        return ((uint32_t)q[0] << 16) | ((uint32_t)q[1] << 8) | q[2];
    }
    if (m->record_size == 28) {
        if (!bit)
            return ((uint32_t)(p[3] >> 4) << 24) | ((uint32_t)p[0] << 16) |
                   ((uint32_t)p[1] << 8) | p[2];
        return ((uint32_t)(p[3] & 0x0fu) << 24) | ((uint32_t)p[4] << 16) |
               ((uint32_t)p[5] << 8) | p[6];
    }
    const uint8_t *q = bit ? p + 4 : p;
    return ((uint32_t)q[0] << 24) | ((uint32_t)q[1] << 16) |
           ((uint32_t)q[2] << 8) | q[3];
}

static int mmdb_decode_hdr(const uint8_t *base, size_t len, size_t *pos,
                           uint8_t *type, uint32_t *size)
{
    if (*pos >= len)
        return -1;
    uint8_t ctrl = base[(*pos)++];
    uint8_t t = ctrl >> 5;
    if (t == 0) {
        if (*pos >= len)
            return -1;
        t = (uint8_t)(base[(*pos)++] + 7);
    }
    uint32_t sz = ctrl & 0x1fu;
    if (t != 1) { /* pointer uses size bits differently */
        if (sz == 29) {
            if (*pos >= len)
                return -1;
            sz = 29u + base[(*pos)++];
        } else if (sz == 30) {
            if (*pos + 2 > len)
                return -1;
            sz = 285u + (((uint32_t)base[*pos] << 8) | base[*pos + 1]);
            *pos += 2;
        } else if (sz == 31) {
            if (*pos + 3 > len)
                return -1;
            sz = 65821u + (((uint32_t)base[*pos] << 16) |
                           ((uint32_t)base[*pos + 1] << 8) | base[*pos + 2]);
            *pos += 3;
        }
    }
    *type = t;
    *size = sz;
    return 0;
}

static int mmdb_decode_ptr(const uint8_t *base, size_t len, size_t *pos,
                           uint32_t ctrl_sz, size_t *target)
{
    uint32_t psize = (ctrl_sz >> 3) & 3u;
    uint32_t pval = ctrl_sz & 7u;
    if (psize == 0) {
        if (*pos >= len)
            return -1;
        *target = ((size_t)pval << 8) | base[(*pos)++];
    } else if (psize == 1) {
        if (*pos + 2 > len)
            return -1;
        *target = (((size_t)pval << 16) | ((size_t)base[*pos] << 8) | base[*pos + 1]) + 2048;
        *pos += 2;
    } else if (psize == 2) {
        if (*pos + 3 > len)
            return -1;
        *target = (((size_t)pval << 24) | ((size_t)base[*pos] << 16) |
                   ((size_t)base[*pos + 1] << 8) | base[*pos + 2]) + 526336;
        *pos += 3;
    } else {
        if (*pos + 4 > len)
            return -1;
        *target = ((size_t)base[*pos] << 24) | ((size_t)base[*pos + 1] << 16) |
                  ((size_t)base[*pos + 2] << 8) | base[*pos + 3];
        *pos += 4;
    }
    return 0;
}

static int mmdb_skip_val(const uint8_t *base, size_t len, size_t *pos, int depth, int *steps)
{
    if (depth > 16 || ++(*steps) > 1024)
        return -1;
    uint8_t t = 0;
    uint32_t sz = 0;
    if (mmdb_decode_hdr(base, len, pos, &t, &sz) != 0)
        return -1;
    if (t == 1) {
        size_t dummy = 0;
        return mmdb_decode_ptr(base, len, pos, sz, &dummy);
    }
    if (t == 7) { /* map */
        for (uint32_t i = 0; i < sz; i++) {
            if (mmdb_skip_val(base, len, pos, depth + 1, steps) != 0 ||
                mmdb_skip_val(base, len, pos, depth + 1, steps) != 0)
                return -1;
        }
        return 0;
    }
    if (t == 11) { /* array */
        for (uint32_t i = 0; i < sz; i++) {
            if (mmdb_skip_val(base, len, pos, depth + 1, steps) != 0)
                return -1;
        }
        return 0;
    }
    if (t == 14) /* bool: stored in size */
        return 0;
    if (sz > len - *pos)
        return -1;
    *pos += sz;
    return 0;
}

static int mmdb_read_uint_d(const uint8_t *base, size_t len, size_t *pos, uint32_t *out, int depth)
{
    if (depth > 16)
        return -1;
    uint8_t t = 0;
    uint32_t sz = 0;
    if (mmdb_decode_hdr(base, len, pos, &t, &sz) != 0)
        return -1;
    if (t == 1) {
        size_t ptr = 0;
        if (mmdb_decode_ptr(base, len, pos, sz, &ptr) != 0)
            return -1;
        return mmdb_read_uint_d(base, len, &ptr, out, depth + 1);
    }
    if ((t != 5 && t != 6) || sz > 4 || sz > len - *pos)
        return -1;
    uint32_t v = 0;
    for (uint32_t i = 0; i < sz; i++)
        v = (v << 8) | base[(*pos)++];
    *out = v;
    return 0;
}

static int mmdb_read_uint(const uint8_t *base, size_t len, size_t *pos, uint32_t *out)
{
    return mmdb_read_uint_d(base, len, pos, out, 0);
}

static int mmdb_read_str_d(const uint8_t *base, size_t len, size_t *pos, char *out, size_t cap,
                           int depth)
{
    if (depth > 16 || !cap)
        return -1;
    uint8_t t = 0;
    uint32_t sz = 0;
    if (mmdb_decode_hdr(base, len, pos, &t, &sz) != 0)
        return -1;
    if (t == 1) {
        size_t ptr = 0;
        if (mmdb_decode_ptr(base, len, pos, sz, &ptr) != 0)
            return -1;
        return mmdb_read_str_d(base, len, &ptr, out, cap, depth + 1);
    }
    if (t != 2 || sz > len - *pos)
        return -1;
    size_t cp = sz < cap - 1 ? sz : cap - 1;
    memcpy(out, base + *pos, cp);
    out[cp] = '\0';
    *pos += sz;
    return 0;
}

static int mmdb_read_str(const uint8_t *base, size_t len, size_t *pos, char *out, size_t cap)
{
    return mmdb_read_str_d(base, len, pos, out, cap, 0);
}

static int mmdb_open(nk_mmdb *m, const char *path)
{
    memset(m, 0, sizeof(*m));
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 32 || st.st_size > (64 << 20)) {
        close(fd);
        return -1;
    }
    size_t fsz = (size_t)st.st_size;
#ifdef __unix__
    void *p = mmap(NULL, fsz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED)
        return -1;
    m->data = (const uint8_t *)p;
    m->size = fsz;
    m->mmapped = 1;
#else
    uint8_t *buf = (uint8_t *)malloc(fsz);
    if (!buf || read(fd, buf, fsz) != (ssize_t)fsz) {
        free(buf);
        close(fd);
        return -1;
    }
    close(fd);
    m->data = buf;
    m->size = fsz;
#endif

    static const uint8_t marker[14] = {
        0xab, 0xcd, 0xef, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'
    };
    size_t search_start = fsz > (128u << 10) ? fsz - (128u << 10) : 0;
    size_t meta_off = 0;
    for (size_t i = fsz - sizeof(marker); i >= search_start; i--) {
        if (memcmp(m->data + i, marker, sizeof(marker)) == 0) {
            meta_off = i + sizeof(marker);
            break;
        }
        if (i == 0)
            break;
    }
    if (!meta_off || meta_off >= fsz)
        goto fail;

    const uint8_t *mbase = m->data + meta_off;
    size_t mlen = fsz - meta_off;
    size_t pos = 0;
    uint8_t t = 0;
    uint32_t pairs = 0;
    if (mmdb_decode_hdr(mbase, mlen, &pos, &t, &pairs) != 0 || t != 7)
        goto fail;
    for (uint32_t i = 0; i < pairs; i++) {
        char key[64];
        if (mmdb_read_str(mbase, mlen, &pos, key, sizeof(key)) != 0)
            goto fail;
        if (!strcmp(key, "node_count")) {
            if (mmdb_read_uint(mbase, mlen, &pos, &m->node_count) != 0)
                goto fail;
        } else if (!strcmp(key, "record_size")) {
            if (mmdb_read_uint(mbase, mlen, &pos, &m->record_size) != 0)
                goto fail;
        } else if (!strcmp(key, "ip_version")) {
            if (mmdb_read_uint(mbase, mlen, &pos, &m->ip_version) != 0)
                goto fail;
        } else {
            int steps = 0;
            if (mmdb_skip_val(mbase, mlen, &pos, 0, &steps) != 0)
                goto fail;
        }
    }
    if (!m->node_count || (m->record_size != 24 && m->record_size != 28 && m->record_size != 32))
        goto fail;
    size_t node_bytes = (m->record_size * 2) / 8;
    if (fsz <= 16 || (size_t)m->node_count > (fsz - 16) / node_bytes)
        goto fail;
    m->tree_size = (size_t)m->node_count * node_bytes;
    m->data_section = m->tree_size + 16;
    if (m->data_section >= fsz)
        goto fail;

    if (m->ip_version == 6) {
        uint32_t node = 0;
        for (int i = 0; i < 96 && node < m->node_count; i++)
            node = mmdb_read_node(m, node, 0);
        m->v4_start_node = node;
    }
    return 0;

fail:
    mmdb_close(m);
    return -1;
}

static int mmdb_extract_code(const uint8_t *base, size_t len, size_t pos,
                             char out[32], int depth, int *steps)
{
    if (depth > 8 || pos >= len || ++(*steps) > 1024)
        return -1;
    uint8_t t = 0;
    uint32_t sz = 0;
    size_t saved = pos;
    if (mmdb_decode_hdr(base, len, &pos, &t, &sz) != 0)
        return -1;
    if (t == 1) {
        size_t ptr = 0;
        if (mmdb_decode_ptr(base, len, &pos, sz, &ptr) != 0)
            return -1;
        return mmdb_extract_code(base, len, ptr, out, depth + 1, steps);
    }
    if (t == 2) { /* sing-geoip stores bare ISO string */
        pos = saved;
        return mmdb_read_str(base, len, &pos, out, 32);
    }
    if (t == 7) { /* GeoLite2 map -> {"country": {"iso_code": "RU"}} */
        for (uint32_t i = 0; i < sz; i++) {
            char key[48];
            if (mmdb_read_str(base, len, &pos, key, sizeof(key)) != 0)
                return -1;
            if (!strcmp(key, "iso_code"))
                return mmdb_read_str(base, len, &pos, out, 32);
            if (!strcmp(key, "country") || !strcmp(key, "registered_country")) {
                if (mmdb_extract_code(base, len, pos, out, depth + 1, steps) == 0)
                    return 0;
            }
            if (mmdb_skip_val(base, len, &pos, depth + 1, steps) != 0)
                return -1;
        }
    }
    return -1;
}

static int mmdb_lookup(const nk_mmdb *m, int is_v6, uint32_t v4, const uint8_t v6[16],
                       char code[32])
{
    if (!m || !m->data)
        return 0;
    if (is_v6 && m->ip_version == 4)
        return 0;
    uint32_t node = (!is_v6 && m->ip_version == 6) ? m->v4_start_node : 0;
    int bits = is_v6 ? 128 : 32;
    for (int i = 0; i < bits && node < m->node_count; i++) {
        int bit;
        if (is_v6)
            bit = (v6[i >> 3] >> (7 - (i & 7))) & 1;
        else
            bit = (int)((v4 >> (31 - i)) & 1u);
        node = mmdb_read_node(m, node, bit);
    }
    if (node <= m->node_count || (uint64_t)(node - m->node_count) < 16u)
        return 0;
    size_t data_off = (size_t)(node - m->node_count) - 16u;
    if (data_off >= m->size - m->data_section)
        return 0;
    int steps = 0;
    return mmdb_extract_code(m->data + m->data_section, m->size - m->data_section,
                             data_off, code, 0, &steps) == 0;
}

/* ================================================================== */
/* Binary reader helpers (Protobuf varint + sing-box varbin)          */
/* ================================================================== */

typedef struct {
    const uint8_t *p;
    size_t len;
    size_t pos;
} bin_r;

static int br_u8(bin_r *r, uint8_t *out)
{
    if (r->pos >= r->len)
        return -1;
    *out = r->p[r->pos++];
    return 0;
}

static int br_u16be(bin_r *r, uint16_t *out)
{
    if (r->pos + 2 > r->len)
        return -1;
    *out = (uint16_t)(((uint16_t)r->p[r->pos] << 8) | r->p[r->pos + 1]);
    r->pos += 2;
    return 0;
}

static int br_u64be(bin_r *r, uint64_t *out)
{
    if (r->pos + 8 > r->len)
        return -1;
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | r->p[r->pos + i];
    r->pos += 8;
    *out = v;
    return 0;
}

static int br_uvarint(bin_r *r, uint64_t *out)
{
    uint64_t x = 0;
    unsigned s = 0;
    for (int i = 0; i < 10; i++) {
        if (r->pos >= r->len)
            return -1;
        uint8_t b = r->p[r->pos++];
        if (b < 0x80) {
            if (i == 9 && b > 1)
                return -1;
            *out = x | ((uint64_t)b << s);
            return 0;
        }
        x |= (uint64_t)(b & 0x7fu) << s;
        s += 7;
    }
    return -1;
}

static int br_bytes(bin_r *r, const uint8_t **ptr, size_t *outlen)
{
    uint64_t n = 0;
    if (br_uvarint(r, &n) != 0 || n > r->len - r->pos)
        return -1;
    *ptr = r->p + r->pos;
    *outlen = (size_t)n;
    r->pos += (size_t)n;
    return 0;
}

static int pb_skip_field(bin_r *r, uint32_t wtype)
{
    uint64_t v = 0;
    switch (wtype) {
    case 0:
        return br_uvarint(r, &v);
    case 1:
        if (r->pos + 8 > r->len)
            return -1;
        r->pos += 8;
        return 0;
    case 2:
        if (br_uvarint(r, &v) != 0 || v > r->len - r->pos)
            return -1;
        r->pos += (size_t)v;
        return 0;
    case 5:
        if (r->pos + 4 > r->len)
            return -1;
        r->pos += 4;
        return 0;
    default:
        return -1;
    }
}

/* ================================================================== */
/* File read helper (mmap on Unix to avoid copying huge .dat files)   */
/* ================================================================== */

typedef struct {
    const uint8_t *data;
    size_t len;
    int mmapped;
} mapped_file;

static int map_file_ro(const char *path, mapped_file *mf)
{
    memset(mf, 0, sizeof(*mf));
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > (64 << 20)) {
        close(fd);
        return -1;
    }
    size_t sz = (size_t)st.st_size;
#ifdef __unix__
    void *p = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (p == MAP_FAILED)
        return -1;
    mf->data = (const uint8_t *)p;
    mf->len = sz;
    mf->mmapped = 1;
    return 0;
#else
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf || read(fd, buf, sz) != (ssize_t)sz) {
        free(buf);
        close(fd);
        return -1;
    }
    close(fd);
    mf->data = buf;
    mf->len = sz;
    return 0;
#endif
}

static void unmap_file_ro(mapped_file *mf)
{
    if (!mf || !mf->data)
        return;
#ifdef __unix__
    if (mf->mmapped)
        munmap((void *)mf->data, mf->len);
    else
#endif
        free((void *)mf->data);
    memset(mf, 0, sizeof(*mf));
}

/* ================================================================== */
/* Xray geosite.dat & geoip.dat streaming loaders                     */
/* ================================================================== */

static int str_eq_ci_n(const uint8_t *a, size_t alen, const char *b)
{
    size_t blen = strlen(b);
    if (alen != blen)
        return 0;
    for (size_t i = 0; i < alen; i++) {
        unsigned char ca = a[i], cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb)
            return 0;
    }
    return 1;
}

static int parse_xray_domain_msg(const uint8_t *buf, size_t len, const char *want_attr,
                                 nk_domset *ds)
{
    bin_r r = { buf, len, 0 };
    uint64_t dtype = 0;
    const uint8_t *val = NULL;
    size_t vlen = 0;
    int attr_matched = (want_attr == NULL || !*want_attr);
    int attr_neg = (want_attr && want_attr[0] == '!');
    const char *attr_key = attr_neg ? want_attr + 1 : want_attr;
    if (attr_neg)
        attr_matched = 1;

    while (r.pos < r.len) {
        uint64_t tag = 0;
        if (br_uvarint(&r, &tag) != 0)
            return -1;
        uint32_t fnum = (uint32_t)(tag >> 3);
        uint32_t wt = (uint32_t)(tag & 7u);
        if (fnum == 1 && wt == 0) {
            if (br_uvarint(&r, &dtype) != 0)
                return -1;
        } else if (fnum == 2 && wt == 2) {
            if (br_bytes(&r, &val, &vlen) != 0)
                return -1;
        } else if (fnum == 3 && wt == 2 && attr_key && *attr_key) {
            const uint8_t *ab = NULL;
            size_t alen = 0;
            if (br_bytes(&r, &ab, &alen) != 0)
                return -1;
            bin_r ar = { ab, alen, 0 };
            const uint8_t *ak = NULL;
            size_t aklen = 0;
            while (ar.pos < ar.len) {
                uint64_t atag = 0;
                if (br_uvarint(&ar, &atag) != 0)
                    break;
                if ((atag >> 3) == 1 && (atag & 7u) == 2) {
                    if (br_bytes(&ar, &ak, &aklen) != 0)
                        break;
                } else if (pb_skip_field(&ar, (uint32_t)(atag & 7u)) != 0) {
                    break;
                }
            }
            if (ak && str_eq_ci_n(ak, aklen, attr_key))
                attr_matched = attr_neg ? 0 : 1;
        } else {
            if (pb_skip_field(&r, wt) != 0)
                return -1;
        }
    }
    if (!attr_matched || !val || !vlen)
        return 0;
    switch (dtype) {
    case 0:
        return domset_add_keyword(ds, (const char *)val, vlen);
    case 1:
        return domset_add_regex(ds, (const char *)val, vlen);
    case 2:
        return domset_add_domain(ds, (const char *)val, vlen, DOM_SUFFIX);
    case 3:
        return domset_add_domain(ds, (const char *)val, vlen, DOM_FULL);
    default:
        return 0;
    }
}

static int load_xray_geosite_tag(const char *path, const char *tag_with_attr, nk_domset *ds)
{
    char tag_buf[128];
    const char *at = strchr(tag_with_attr, '@');
    const char *attr = at ? at + 1 : NULL;
    size_t tlen = at ? (size_t)(at - tag_with_attr) : strlen(tag_with_attr);
    if (!tlen || tlen >= sizeof(tag_buf))
        return -1;
    memcpy(tag_buf, tag_with_attr, tlen);
    tag_buf[tlen] = '\0';

    mapped_file mf;
    if (map_file_ro(path, &mf) != 0)
        return -1;

    bin_r r = { mf.data, mf.len, 0 };
    int found = 0;
    while (r.pos < r.len) {
        uint64_t ftag = 0;
        if (br_uvarint(&r, &ftag) != 0)
            break;
        if ((ftag >> 3) == 1 && (ftag & 7u) == 2) {
            const uint8_t *eb = NULL;
            size_t elen = 0;
            if (br_bytes(&r, &eb, &elen) != 0)
                break;
            /* Fast peek of country_code (field 1) before decoding domains. */
            bin_r er = { eb, elen, 0 };
            int match = 0;
            while (er.pos < er.len) {
                uint64_t etag = 0;
                if (br_uvarint(&er, &etag) != 0)
                    break;
                if ((etag >> 3) == 1 && (etag & 7u) == 2) {
                    const uint8_t *cc = NULL;
                    size_t cclen = 0;
                    if (br_bytes(&er, &cc, &cclen) == 0 && str_eq_ci_n(cc, cclen, tag_buf))
                        match = 1;
                    break;
                }
                if (pb_skip_field(&er, (uint32_t)(etag & 7u)) != 0)
                    break;
            }
            if (!match)
                continue;
            found = 1;
            er.pos = 0;
            while (er.pos < er.len) {
                uint64_t etag = 0;
                if (br_uvarint(&er, &etag) != 0)
                    break;
                if ((etag >> 3) == 2 && (etag & 7u) == 2) {
                    const uint8_t *db = NULL;
                    size_t dlen = 0;
                    if (br_bytes(&er, &db, &dlen) != 0)
                        break;
                    if (parse_xray_domain_msg(db, dlen, attr, ds) != 0) {
                        unmap_file_ro(&mf);
                        return -1;
                    }
                } else if (pb_skip_field(&er, (uint32_t)(etag & 7u)) != 0) {
                    break;
                }
            }
        } else if (pb_skip_field(&r, (uint32_t)(ftag & 7u)) != 0) {
            break;
        }
    }
    unmap_file_ro(&mf);
    return found ? 0 : -1;
}

static int load_xray_geoip_code(const char *path, const char *code, nk_ipset *ips, int *inverse_out)
{
    mapped_file mf;
    if (map_file_ro(path, &mf) != 0)
        return -1;

    bin_r r = { mf.data, mf.len, 0 };
    int found = 0;
    while (r.pos < r.len) {
        uint64_t ftag = 0;
        if (br_uvarint(&r, &ftag) != 0)
            break;
        if ((ftag >> 3) == 1 && (ftag & 7u) == 2) {
            const uint8_t *eb = NULL;
            size_t elen = 0;
            if (br_bytes(&r, &eb, &elen) != 0)
                break;
            bin_r er = { eb, elen, 0 };
            int match = 0;
            while (er.pos < er.len) {
                uint64_t etag = 0;
                if (br_uvarint(&er, &etag) != 0)
                    break;
                if ((etag >> 3) == 1 && (etag & 7u) == 2) {
                    const uint8_t *cc = NULL;
                    size_t cclen = 0;
                    if (br_bytes(&er, &cc, &cclen) == 0 && str_eq_ci_n(cc, cclen, code))
                        match = 1;
                    break;
                }
                if (pb_skip_field(&er, (uint32_t)(etag & 7u)) != 0)
                    break;
            }
            if (!match)
                continue;
            found = 1;
            er.pos = 0;
            while (er.pos < er.len) {
                uint64_t etag = 0;
                if (br_uvarint(&er, &etag) != 0)
                    break;
                uint32_t fnum = (uint32_t)(etag >> 3);
                uint32_t wt = (uint32_t)(etag & 7u);
                if (fnum == 2 && wt == 2) {
                    const uint8_t *cb = NULL;
                    size_t clen = 0;
                    if (br_bytes(&er, &cb, &clen) != 0)
                        break;
                    bin_r cr = { cb, clen, 0 };
                    const uint8_t *ipb = NULL;
                    size_t iplen = 0;
                    uint64_t pfx = 0;
                    while (cr.pos < cr.len) {
                        uint64_t ctag = 0;
                        if (br_uvarint(&cr, &ctag) != 0)
                            break;
                        if ((ctag >> 3) == 1 && (ctag & 7u) == 2) {
                            if (br_bytes(&cr, &ipb, &iplen) != 0)
                                break;
                        } else if ((ctag >> 3) == 2 && (ctag & 7u) == 0) {
                            if (br_uvarint(&cr, &pfx) != 0)
                                break;
                        } else if (pb_skip_field(&cr, (uint32_t)(ctag & 7u)) != 0) {
                            break;
                        }
                    }
                    if (ipb && ((iplen == 4 && pfx <= 32) || (iplen == 16 && pfx <= 128)))
                        ipset_add_cidr_bytes(ips, ipb, iplen, (uint32_t)pfx);
                } else if (fnum == 3 && wt == 0) {
                    uint64_t inv = 0;
                    if (br_uvarint(&er, &inv) == 0 && inv && inverse_out)
                        *inverse_out = 1;
                } else if (pb_skip_field(&er, wt) != 0) {
                    break;
                }
            }
        } else if (pb_skip_field(&r, (uint32_t)(ftag & 7u)) != 0) {
            break;
        }
    }
    unmap_file_ro(&mf);
    return found ? 0 : -1;
}

/* ================================================================== */
/* sing-box legacy geosite.db loader (direct tag seek!)               */
/* ================================================================== */

static int load_singbox_geosite_db_tag(const char *path, const char *tag, nk_domset *ds)
{
    mapped_file mf;
    if (map_file_ro(path, &mf) != 0)
        return -1;
    bin_r r = { mf.data, mf.len, 0 };
    uint8_t ver = 0;
    uint64_t count = 0;
    if (br_u8(&r, &ver) != 0 || ver != 0 || br_uvarint(&r, &count) != 0) {
        unmap_file_ro(&mf);
        return -1;
    }
    int found = 0;
    uint64_t target_off = 0, target_len = 0;
    for (uint64_t i = 0; i < count; i++) {
        const uint8_t *cb = NULL;
        size_t clen = 0;
        uint64_t idx = 0, cnt = 0;
        if (br_bytes(&r, &cb, &clen) != 0 || br_uvarint(&r, &idx) != 0 ||
            br_uvarint(&r, &cnt) != 0) {
            unmap_file_ro(&mf);
            return -1;
        }
        if (str_eq_ci_n(cb, clen, tag)) {
            found = 1;
            target_off = idx;
            target_len = cnt;
        }
    }
    if (!found || target_off > r.len - r.pos) {
        unmap_file_ro(&mf);
        return -1;
    }
    r.pos += (size_t)target_off;
    for (uint64_t i = 0; i < target_len; i++) {
        uint8_t itype = 0;
        const uint8_t *vb = NULL;
        size_t vlen = 0;
        if (br_u8(&r, &itype) != 0 || br_bytes(&r, &vb, &vlen) != 0) {
            unmap_file_ro(&mf);
            return -1;
        }
        switch (itype) {
        case 0:
            domset_add_domain(ds, (const char *)vb, vlen, DOM_FULL);
            break;
        case 1:
            domset_add_domain(ds, (const char *)vb, vlen, DOM_SUFFIX);
            break;
        case 2:
            domset_add_keyword(ds, (const char *)vb, vlen);
            break;
        case 3:
            domset_add_regex(ds, (const char *)vb, vlen);
            break;
        default:
            break;
        }
    }
    unmap_file_ro(&mf);
    return 0;
}

/* ================================================================== */
/* sing-box .srs (binary v1..v5) & .json rule-set loader              */
/* ================================================================== */

typedef struct {
    uint16_t from;
    uint16_t to;
} port_range;

typedef struct srs_rule srs_rule;
struct srs_rule {
    int is_logical;
    int logical_and; /* 1=AND, 0=OR */
    int invert;
    srs_rule *sub;
    size_t nsub;

    nk_domset doms;
    nk_ipset ips;
    port_range *ports;
    size_t nports, cap_ports;
    int proto_mask; /* 0=any, 1=tcp, 2=udp, 3=both */
    int has_unsupported_only;
};

static void srs_rule_free(srs_rule *r)
{
    for (size_t i = 0; i < r->nsub; i++)
        srs_rule_free(&r->sub[i]);
    free(r->sub);
    domset_free(&r->doms);
    ipset_free(&r->ips);
    free(r->ports);
    memset(r, 0, sizeof(*r));
}

static int srs_add_port_range(srs_rule *r, uint16_t from, uint16_t to)
{
    if (from > to) {
        uint16_t t = from;
        from = to;
        to = t;
    }
    if (r->nports == r->cap_ports) {
        size_t ncap = r->cap_ports ? r->cap_ports * 2 : 8;
        port_range *np = (port_range *)realloc(r->ports, ncap * sizeof(*np));
        if (!np)
            return -1;
        r->ports = np;
        r->cap_ports = ncap;
    }
    r->ports[r->nports].from = from;
    r->ports[r->nports].to = to;
    r->nports++;
    return 0;
}

static int parse_u16_strict(const char *s, long *out)
{
    if (!s || *s < '0' || *s > '9')
        return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || !end || end == s || *end != '\0' || v < 0 || v > 65535)
        return -1;
    *out = v;
    return 0;
}

static void parse_port_range_str(const char *s, size_t len, port_range **out,
                                 size_t *nout, size_t *cap)
{
    char buf[64];
    while (len > 0 && (*s == ' ' || *s == '\t')) {
        s++;
        len--;
    }
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t'))
        len--;
    if (!len || len >= sizeof(buf))
        return;
    memcpy(buf, s, len);
    buf[len] = '\0';
    char *sep = strchr(buf, ':');
    if (!sep)
        sep = strchr(buf, '-');
    long a = 0, b = 0;
    if (sep) {
        *sep = '\0';
        if (buf[0]) {
            if (parse_u16_strict(buf, &a) != 0)
                return;
        } else {
            a = 0;
        }
        if (sep[1]) {
            if (parse_u16_strict(sep + 1, &b) != 0)
                return;
        } else {
            b = 65535;
        }
    } else {
        if (parse_u16_strict(buf, &a) != 0)
            return;
        b = a;
    }
    if (a > b) {
        long t = a;
        a = b;
        b = t;
    }
    if (*nout == *cap) {
        size_t ncap = *cap ? *cap * 2 : 8;
        port_range *np = (port_range *)realloc(*out, ncap * sizeof(*np));
        if (!np)
            return;
        *out = np;
        *cap = ncap;
    }
    (*out)[*nout].from = (uint16_t)a;
    (*out)[*nout].to = (uint16_t)b;
    (*nout)++;
}

static int srs_read_succinct(bin_r *r, nk_succinct_set *out, int skip_only)
{
    uint8_t ver = 0;
    if (br_u8(r, &ver) != 0)
        return -1;

    uint64_t nleaves = 0, nbm = 0, nlab = 0;
    if (br_uvarint(r, &nleaves) != 0 || nleaves > (1u << 22) ||
        nleaves > (r->len - r->pos) / 8)
        return -1;
    size_t leaves_off = r->pos;
    r->pos += (size_t)nleaves * 8;

    if (br_uvarint(r, &nbm) != 0 || nbm > (1u << 22) ||
        nbm > (r->len - r->pos) / 8)
        return -1;
    size_t bm_off = r->pos;
    r->pos += (size_t)nbm * 8;

    if (br_uvarint(r, &nlab) != 0 || nlab > (32u << 20) ||
        nlab > r->len - r->pos)
        return -1;
    size_t lab_off = r->pos;
    r->pos += (size_t)nlab;

    if (skip_only)
        return 0;

    memset(out, 0, sizeof(*out));
    out->bitmap = (uint64_t *)malloc((size_t)(nbm ? nbm : 1) * sizeof(uint64_t));
    out->labels = (uint8_t *)malloc((size_t)(nlab ? nlab : 1));
    if (!out->bitmap || !out->labels)
        goto fail;
    out->nbitmap = (size_t)nbm;
    out->nlabels = (size_t)nlab;

    int32_t ones = 0, last_one = -1;
    for (size_t i = 0; i < (size_t)nbm; i++) {
        bin_r wr = { r->p + bm_off + i * 8, 8, 0 };
        uint64_t w = 0;
        br_u64be(&wr, &w);
        out->bitmap[i] = w;
        ones += popcnt64(w);
        if (w)
            last_one = (int32_t)((i << 6) | (size_t)(63 - clz64(w)));
    }
    int32_t zeros = last_one + 1 - ones;
    if (ones != zeros + 1 || (size_t)zeros != (size_t)nlab)
        goto fail;

    size_t need_leaves = (size_t)((ones + 63) >> 6);
    size_t alloc_leaves = (size_t)nleaves > need_leaves ? (size_t)nleaves : need_leaves;
    out->leaves = (uint64_t *)calloc(alloc_leaves ? alloc_leaves : 1, sizeof(uint64_t));
    if (!out->leaves)
        goto fail;
    out->nleaves = alloc_leaves;
    for (size_t i = 0; i < (size_t)nleaves; i++) {
        bin_r wr = { r->p + leaves_off + i * 8, 8, 0 };
        uint64_t w = 0;
        br_u64be(&wr, &w);
        out->leaves[i] = w;
    }
    if (nlab)
        memcpy(out->labels, r->p + lab_off, (size_t)nlab);
    if (succinct_build_index(out) != 0)
        goto fail;
    return 0;

fail:
    succinct_free(out);
    return -1;
}

static int srs_read_ipset(bin_r *r, nk_ipset *ips, int skip_only)
{
    uint8_t ver = 0;
    uint64_t count = 0;
    if (br_u8(r, &ver) != 0 || ver != 1 || br_u64be(r, &count) != 0 || count > (1u << 22))
        return -1;
    for (uint64_t i = 0; i < count; i++) {
        const uint8_t *fb = NULL, *tb = NULL;
        size_t fl = 0, tl = 0;
        if (br_bytes(r, &fb, &fl) != 0 || br_bytes(r, &tb, &tl) != 0 ||
            fl != tl || (fl != 4 && fl != 16))
            return -1;
        if (skip_only)
            continue;
        if (fl == 4) {
            uint32_t from = ((uint32_t)fb[0] << 24) | ((uint32_t)fb[1] << 16) |
                            ((uint32_t)fb[2] << 8) | fb[3];
            uint32_t to = ((uint32_t)tb[0] << 24) | ((uint32_t)tb[1] << 16) |
                          ((uint32_t)tb[2] << 8) | tb[3];
            if (ipset_add4_range(ips, from, to) != 0)
                return -1;
        } else {
            if (ipset_add6_range(ips, fb, tb) != 0)
                return -1;
        }
    }
    return 0;
}

static int srs_skip_string_slice(bin_r *r)
{
    uint64_t n = 0;
    if (br_uvarint(r, &n) != 0 || n > (1u << 20))
        return -1;
    for (uint64_t i = 0; i < n; i++) {
        const uint8_t *s = NULL;
        size_t sl = 0;
        if (br_bytes(r, &s, &sl) != 0)
            return -1;
    }
    return 0;
}

static int srs_skip_prefix(bin_r *r)
{
    const uint8_t *ab = NULL;
    size_t al = 0;
    uint8_t bits = 0;
    if (br_bytes(r, &ab, &al) != 0 || (al != 4 && al != 16) || br_u8(r, &bits) != 0)
        return -1;
    return 0;
}

static int srs_read_rule(bin_r *r, srs_rule *out, int depth, size_t *budget);

static int srs_read_default_rule(bin_r *r, srs_rule *out)
{
    int had_supported = 0, had_unsupported = 0;
    for (;;) {
        uint8_t item = 0;
        if (br_u8(r, &item) != 0)
            return -1;
        switch (item) {
        case 0: { /* query_type: []uint16 */
            uint64_t n = 0;
            if (br_uvarint(r, &n) != 0 || n > (r->len - r->pos) / 2)
                return -1;
            r->pos += (size_t)n * 2;
            had_unsupported = 1;
            break;
        }
        case 1: { /* network: []string */
            uint64_t n = 0;
            if (br_uvarint(r, &n) != 0 || n > r->len - r->pos)
                return -1;
            for (uint64_t i = 0; i < n; i++) {
                const uint8_t *s = NULL;
                size_t sl = 0;
                if (br_bytes(r, &s, &sl) != 0)
                    return -1;
                if (str_eq_ci_n(s, sl, "tcp"))
                    out->proto_mask |= 1;
                else if (str_eq_ci_n(s, sl, "udp"))
                    out->proto_mask |= 2;
            }
            had_supported = 1;
            break;
        }
        case 2: { /* domain succinct trie */
            nk_succinct_set ss;
            if (srs_read_succinct(r, &ss, 0) != 0)
                return -1;
            if (domset_add_succinct(&out->doms, &ss) != 0) {
                succinct_free(&ss);
                return -1;
            }
            had_supported = 1;
            break;
        }
        case 3: { /* domain_keyword */
            uint64_t n = 0;
            if (br_uvarint(r, &n) != 0 || n > r->len - r->pos)
                return -1;
            for (uint64_t i = 0; i < n; i++) {
                const uint8_t *s = NULL;
                size_t sl = 0;
                if (br_bytes(r, &s, &sl) != 0)
                    return -1;
                domset_add_keyword(&out->doms, (const char *)s, sl);
            }
            had_supported = 1;
            break;
        }
        case 4: { /* domain_regex */
            uint64_t n = 0;
            if (br_uvarint(r, &n) != 0 || n > r->len - r->pos)
                return -1;
            for (uint64_t i = 0; i < n; i++) {
                const uint8_t *s = NULL;
                size_t sl = 0;
                if (br_bytes(r, &s, &sl) != 0)
                    return -1;
                domset_add_regex(&out->doms, (const char *)s, sl);
            }
            had_supported = 1;
            break;
        }
        case 5: /* source_ip_cidr */
            if (srs_read_ipset(r, NULL, 1) != 0)
                return -1;
            had_unsupported = 1;
            break;
        case 6: /* ip_cidr */
            if (srs_read_ipset(r, &out->ips, 0) != 0)
                return -1;
            had_supported = 1;
            break;
        case 7: { /* source_port: []uint16 */
            uint64_t n = 0;
            if (br_uvarint(r, &n) != 0 || n > (r->len - r->pos) / 2)
                return -1;
            r->pos += (size_t)n * 2;
            had_unsupported = 1;
            break;
        }
        case 8: /* source_port_range */
            if (srs_skip_string_slice(r) != 0)
                return -1;
            had_unsupported = 1;
            break;
        case 9: { /* port: []uint16 */
            uint64_t n = 0;
            if (br_uvarint(r, &n) != 0 || n > (r->len - r->pos) / 2)
                return -1;
            for (uint64_t i = 0; i < n; i++) {
                uint16_t p = 0;
                if (br_u16be(r, &p) != 0)
                    return -1;
                srs_add_port_range(out, p, p);
            }
            had_supported = 1;
            break;
        }
        case 10: { /* port_range: []string */
            uint64_t n = 0;
            if (br_uvarint(r, &n) != 0 || n > r->len - r->pos)
                return -1;
            for (uint64_t i = 0; i < n; i++) {
                const uint8_t *s = NULL;
                size_t sl = 0;
                if (br_bytes(r, &s, &sl) != 0)
                    return -1;
                parse_port_range_str((const char *)s, sl, &out->ports, &out->nports, &out->cap_ports);
            }
            had_supported = 1;
            break;
        }
        case 11: /* process_name */
        case 12: /* process_path */
        case 13: /* package_name */
        case 14: /* wifi_ssid */
        case 15: /* wifi_bssid */
        case 17: /* process_path_regex */
        case 23: /* package_name_regex */
            if (srs_skip_string_slice(r) != 0)
                return -1;
            had_unsupported = 1;
            break;
        case 16: /* adguard_domain */
            if (srs_read_succinct(r, NULL, 1) != 0)
                return -1;
            had_unsupported = 1;
            break;
        case 18: { /* network_type: []uint8 */
            uint64_t n = 0;
            if (br_uvarint(r, &n) != 0 || n > r->len - r->pos)
                return -1;
            r->pos += (size_t)n;
            had_unsupported = 1;
            break;
        }
        case 19: /* network_is_expensive */
        case 20: /* network_is_constrained */
            had_unsupported = 1;
            break;
        case 21: { /* network_interface_address */
            uint64_t sz = 0;
            if (br_uvarint(r, &sz) != 0 || sz > r->len - r->pos)
                return -1;
            for (uint64_t i = 0; i < sz; i++) {
                uint8_t k = 0;
                uint64_t pc = 0;
                if (br_u8(r, &k) != 0 || br_uvarint(r, &pc) != 0 || pc > r->len - r->pos)
                    return -1;
                for (uint64_t j = 0; j < pc; j++)
                    if (srs_skip_prefix(r) != 0)
                        return -1;
            }
            had_unsupported = 1;
            break;
        }
        case 22: { /* default_interface_address */
            uint64_t pc = 0;
            if (br_uvarint(r, &pc) != 0 || pc > r->len - r->pos)
                return -1;
            for (uint64_t j = 0; j < pc; j++)
                if (srs_skip_prefix(r) != 0)
                    return -1;
            had_unsupported = 1;
            break;
        }
        case 0xff: { /* final: bool invert */
            uint8_t inv = 0;
            if (br_u8(r, &inv) != 0)
                return -1;
            out->invert = inv != 0;
            out->has_unsupported_only = (!had_supported && had_unsupported);
            ipset_finalize(&out->ips);
            domset_finalize(&out->doms);
            return 0;
        }
        default:
            return -1;
        }
    }
}

static int srs_read_rule(bin_r *r, srs_rule *out, int depth, size_t *budget)
{
    if (depth > 32 || *budget == 0)
        return -1;
    (*budget)--;
    memset(out, 0, sizeof(*out));
    uint8_t rtype = 0;
    if (br_u8(r, &rtype) != 0)
        return -1;
    if (rtype == 0)
        return srs_read_default_rule(r, out);
    if (rtype == 1) {
        uint8_t mode = 0;
        uint64_t n = 0;
        if (br_u8(r, &mode) != 0 || br_uvarint(r, &n) != 0 ||
            n > 65536 || n > (r->len - r->pos) / 2 || n > *budget)
            return -1;
        out->is_logical = 1;
        out->logical_and = (mode == 0);
        if (n > 0) {
            out->sub = (srs_rule *)calloc((size_t)n, sizeof(srs_rule));
            if (!out->sub)
                return -1;
            out->nsub = (size_t)n;
            for (size_t i = 0; i < (size_t)n; i++) {
                if (srs_read_rule(r, &out->sub[i], depth + 1, budget) != 0)
                    return -1;
            }
        }
        uint8_t inv = 0;
        if (br_u8(r, &inv) != 0)
            return -1;
        out->invert = inv != 0;
        return 0;
    }
    return -1;
}

typedef struct {
    char *tag;
    srs_rule *rules;
    size_t nrules;
} nk_ruleset;

static void ruleset_free(nk_ruleset *rs)
{
    free(rs->tag);
    for (size_t i = 0; i < rs->nrules; i++)
        srs_rule_free(&rs->rules[i]);
    free(rs->rules);
    memset(rs, 0, sizeof(*rs));
}

static int load_srs_binary(const uint8_t *raw, size_t raw_len, nk_ruleset *out)
{
    if (raw_len < 10 || raw[0] != 'S' || raw[1] != 'R' || raw[2] != 'S')
        return -1;
    uint8_t ver = raw[3];
    if (ver < 1 || ver > 5)
        return -1;
    uint8_t *plain = NULL;
    size_t plen = 0;
    if (nk_zlib_inflate(raw + 4, raw_len - 4, 32u << 20, &plain, &plen) != 0)
        return -1;

    bin_r r = { plain, plen, 0 };
    uint64_t nrules = 0;
    size_t budget = 65536;
    if (br_uvarint(&r, &nrules) != 0 || nrules > 65536 || nrules > (r.len - r.pos) / 2) {
        free(plain);
        return -1;
    }
    if (nrules > 0) {
        out->rules = (srs_rule *)calloc((size_t)nrules, sizeof(srs_rule));
        if (!out->rules) {
            free(plain);
            return -1;
        }
        out->nrules = (size_t)nrules;
        for (size_t i = 0; i < (size_t)nrules; i++) {
            if (srs_read_rule(&r, &out->rules[i], 0, &budget) != 0) {
                free(plain);
                return -1;
            }
        }
    }
    free(plain);
    return 0;
}

static void json_str_or_arr(const nk_json *v, void (*cb)(const char *s, size_t l, void *ctx), void *ctx)
{
    if (!v)
        return;
    if (v->type == NK_JSON_STRING) {
        cb(v->u.string.ptr, v->u.string.len, ctx);
    } else if (v->type == NK_JSON_ARRAY) {
        for (size_t i = 0; i < v->u.array.count; i++) {
            const nk_json *it = nk_json_at(v, i);
            if (it && it->type == NK_JSON_STRING)
                cb(it->u.string.ptr, it->u.string.len, ctx);
        }
    }
}

static void cb_add_full(const char *s, size_t l, void *ctx) { domset_add_domain((nk_domset *)ctx, s, l, DOM_FULL); }
static void cb_add_suffix(const char *s, size_t l, void *ctx) { domset_add_domain((nk_domset *)ctx, s, l, DOM_SUFFIX); }
static void cb_add_kw(const char *s, size_t l, void *ctx) { domset_add_keyword((nk_domset *)ctx, s, l); }
static void cb_add_re(const char *s, size_t l, void *ctx) { domset_add_regex((nk_domset *)ctx, s, l); }
static void cb_add_cidr(const char *s, size_t l, void *ctx)
{
    char buf[128];
    if (l < sizeof(buf)) {
        memcpy(buf, s, l);
        buf[l] = '\0';
        ipset_add_cidr_str((nk_ipset *)ctx, buf);
    }
}
static void cb_add_net(const char *s, size_t l, void *ctx)
{
    int *m = (int *)ctx;
    if (str_eq_ci_n((const uint8_t *)s, l, "tcp")) *m |= 1;
    else if (str_eq_ci_n((const uint8_t *)s, l, "udp")) *m |= 2;
}
static void cb_add_prange(const char *s, size_t l, void *ctx)
{
    srs_rule *r = (srs_rule *)ctx;
    parse_port_range_str(s, l, &r->ports, &r->nports, &r->cap_ports);
}

static int parse_json_srs_rule(const nk_json *j, srs_rule *out, int depth)
{
    if (!j || j->type != NK_JSON_OBJECT || depth > 32)
        return -1;
    memset(out, 0, sizeof(*out));
    const nk_json *type = nk_json_get(j, "type");
    out->invert = nk_json_bool(nk_json_get(j, "invert"), 0);
    if (type && type->type == NK_JSON_STRING && !strcmp(type->u.string.ptr, "logical")) {
        out->is_logical = 1;
        const nk_json *mode = nk_json_get(j, "mode");
        out->logical_and = !(mode && mode->type == NK_JSON_STRING && !strcmp(mode->u.string.ptr, "or"));
        const nk_json *subs = nk_json_get(j, "rules");
        if (subs && subs->type == NK_JSON_ARRAY && subs->u.array.count > 0) {
            out->sub = (srs_rule *)calloc(subs->u.array.count, sizeof(srs_rule));
            if (!out->sub)
                return -1;
            out->nsub = subs->u.array.count;
            for (size_t i = 0; i < subs->u.array.count; i++)
                if (parse_json_srs_rule(nk_json_at(subs, i), &out->sub[i], depth + 1) != 0)
                    return -1;
        }
        return 0;
    }

    json_str_or_arr(nk_json_get(j, "domain"), cb_add_full, &out->doms);
    json_str_or_arr(nk_json_get(j, "domain_suffix"), cb_add_suffix, &out->doms);
    json_str_or_arr(nk_json_get(j, "domain_keyword"), cb_add_kw, &out->doms);
    json_str_or_arr(nk_json_get(j, "domain_regex"), cb_add_re, &out->doms);
    json_str_or_arr(nk_json_get(j, "ip_cidr"), cb_add_cidr, &out->ips);
    json_str_or_arr(nk_json_get(j, "network"), cb_add_net, &out->proto_mask);
    json_str_or_arr(nk_json_get(j, "port_range"), cb_add_prange, out);
    const nk_json *ports = nk_json_get(j, "port");
    if (ports && ports->type == NK_JSON_NUMBER) {
        int p = (int)ports->u.number;
        if (p >= 0 && p <= 65535)
            srs_add_port_range(out, (uint16_t)p, (uint16_t)p);
    } else if (ports && ports->type == NK_JSON_ARRAY) {
        for (size_t i = 0; i < ports->u.array.count; i++) {
            const nk_json *it = nk_json_at(ports, i);
            if (it && it->type == NK_JSON_NUMBER) {
                int p = (int)it->u.number;
                if (p >= 0 && p <= 65535)
                    srs_add_port_range(out, (uint16_t)p, (uint16_t)p);
            }
        }
    }
    ipset_finalize(&out->ips);
    domset_finalize(&out->doms);
    return 0;
}

static int load_srs_json(const uint8_t *raw, size_t raw_len, nk_ruleset *out)
{
    nk_arena *a = nk_arena_new(16384);
    if (!a)
        return -1;
    nk_error err;
    memset(&err, 0, sizeof(err));
    nk_json *root = nk_json_parse(a, (const char *)raw, raw_len, NULL, &err);
    if (!root || root->type != NK_JSON_OBJECT) {
        nk_arena_free(a);
        return -1;
    }
    const nk_json *rules = nk_json_get(root, "rules");
    if (rules && rules->type == NK_JSON_ARRAY && rules->u.array.count > 0) {
        out->rules = (srs_rule *)calloc(rules->u.array.count, sizeof(srs_rule));
        if (!out->rules) {
            nk_arena_free(a);
            return -1;
        }
        out->nrules = rules->u.array.count;
        for (size_t i = 0; i < rules->u.array.count; i++) {
            if (parse_json_srs_rule(nk_json_at(rules, i), &out->rules[i], 0) != 0) {
                nk_arena_free(a);
                return -1;
            }
        }
    }
    nk_arena_free(a);
    return 0;
}

static int load_ruleset_file(const char *path, const char *format, nk_ruleset *out)
{
    mapped_file mf;
    if (map_file_ro(path, &mf) != 0)
        return -1;
    int is_bin = 0;
    if (format && !strcasecmp(format, "binary"))
        is_bin = 1;
    else if (format && !strcasecmp(format, "source"))
        is_bin = 0;
    else
        is_bin = (mf.len >= 4 && mf.data[0] == 'S' && mf.data[1] == 'R' && mf.data[2] == 'S');
    int rc = is_bin ? load_srs_binary(mf.data, mf.len, out) : load_srs_json(mf.data, mf.len, out);
    unmap_file_ro(&mf);
    return rc;
}

static int srs_rule_match(const srs_rule *r, int is_udp, const char *host,
                          int has_ip, int is_v6, uint32_t v4, const uint8_t v6[16], int port)
{
    int matched = 0;
    if (r->is_logical) {
        if (r->nsub == 0) {
            matched = 0;
        } else if (r->logical_and) {
            matched = 1;
            for (size_t i = 0; i < r->nsub; i++) {
                if (!srs_rule_match(&r->sub[i], is_udp, host, has_ip, is_v6, v4, v6, port)) {
                    matched = 0;
                    break;
                }
            }
        } else {
            matched = 0;
            for (size_t i = 0; i < r->nsub; i++) {
                if (srs_rule_match(&r->sub[i], is_udp, host, has_ip, is_v6, v4, v6, port)) {
                    matched = 1;
                    break;
                }
            }
        }
    } else if (r->has_unsupported_only) {
        return 0;
    } else {
        int has_cond = 0;
        matched = 1;
        if (r->proto_mask) {
            has_cond = 1;
            int bit = is_udp ? 2 : 1;
            if (!(r->proto_mask & bit))
                matched = 0;
        }
        if (matched && r->nports > 0) {
            has_cond = 1;
            int pm = 0;
            for (size_t i = 0; i < r->nports; i++) {
                if (port >= r->ports[i].from && port <= r->ports[i].to) {
                    pm = 1;
                    break;
                }
            }
            if (!pm)
                matched = 0;
        }
        if (matched && !domset_is_empty(&r->doms)) {
            has_cond = 1;
            if (!domset_match(&r->doms, host))
                matched = 0;
        }
        if (matched && (r->ips.n4 > 0 || r->ips.n6 > 0)) {
            has_cond = 1;
            if (!has_ip || (is_v6 ? !ipset_match6(&r->ips, v6) : !ipset_match4(&r->ips, v4)))
                matched = 0;
        }
        if (!has_cond)
            matched = 0;
    }
    return r->invert ? !matched : matched;
}

static int ruleset_match(const nk_ruleset *rs, int is_udp, const char *host,
                         int has_ip, int is_v6, uint32_t v4, const uint8_t v6[16], int port)
{
    for (size_t i = 0; i < rs->nrules; i++) {
        if (srs_rule_match(&rs->rules[i], is_udp, host, has_ip, is_v6, v4, v6, port))
            return 1;
    }
    return 0;
}

/* ================================================================== */
/* Compiled Router                                                    */
/* ================================================================== */

typedef struct {
    nk_domset doms;
    nk_ipset ips;
    int ip_inverse;
    int ip_is_private;
    char **mmdb_codes;
    size_t nmmdb_codes;

    size_t *rs_indices;
    size_t nrs_indices;

    char **inbound_tags;
    size_t ninbound_tags;

    port_range *ports;
    size_t nports, cap_ports;

    int proto_mask;
    int invert;
    int action;
    int has_any_cond;
} compiled_rule;

struct nk_router {
    nk_ruleset *rulesets;
    size_t nrulesets;
    compiled_rule *rules;
    size_t nrules;
    nk_mmdb mmdb;
    int has_mmdb;
    int has_domain_rules;
    int default_action;
};

static int has_dotdot_component(const char *s)
{
    const char *p = s;
    while (*p) {
        const char *sl = strchr(p, '/');
        size_t len = sl ? (size_t)(sl - p) : strlen(p);
        if (len == 2 && p[0] == '.' && p[1] == '.')
            return 1;
        if (!sl)
            break;
        p = sl + 1;
    }
    return 0;
}

static int resolve_asset_path(const char *asset_dir, const char *config_dir,
                              const char *name, char out[512])
{
    if (!name || !*name || nk_has_ctl(name))
        return -1;
    if (name[0] == '/') {
        int n = snprintf(out, 512, "%s", name);
        if (n <= 0 || n >= 512)
            return -1;
        return access(out, R_OK) == 0 ? 0 : -1;
    }
    if (has_dotdot_component(name))
        return -1;
    const char *dirs[4];
    size_t nd = 0;
    if (asset_dir && *asset_dir)
        dirs[nd++] = asset_dir;
    const char *env = getenv("XRAY_LOCATION_ASSET");
    if (env && *env)
        dirs[nd++] = env;
    if (config_dir && *config_dir)
        dirs[nd++] = config_dir;
    dirs[nd++] = ".";
    for (size_t i = 0; i < nd; i++) {
        int n = snprintf(out, 512, "%s/%s", dirs[i], name);
        if (n <= 0 || n >= 512)
            continue;
        if (access(out, R_OK) == 0) {
            char real_dir[PATH_MAX], real_file[PATH_MAX];
            if (!realpath(dirs[i], real_dir) || !realpath(out, real_file))
                continue;
            size_t dlen = strlen(real_dir);
            if (strncmp(real_file, real_dir, dlen) != 0 ||
                (real_file[dlen] != '/' && !(dlen == 1 && real_dir[0] == '/')))
                continue;
            return 0;
        }
    }
    return -1;
}

static void add_mmdb_code(compiled_rule *cr, const char *code)
{
    char **nc = (char **)realloc(cr->mmdb_codes, (cr->nmmdb_codes + 1) * sizeof(char *));
    if (!nc)
        return;
    cr->mmdb_codes = nc;
    cr->mmdb_codes[cr->nmmdb_codes] = strdup(code);
    if (cr->mmdb_codes[cr->nmmdb_codes])
        cr->nmmdb_codes++;
}

static void parse_port_spec_list(const char *spec, port_range **out, size_t *nout, size_t *cap)
{
    if (!spec || !*spec)
        return;
    const char *p = spec;
    while (*p) {
        while (*p == ' ' || *p == ',')
            p++;
        if (!*p)
            break;
        const char *q = p;
        while (*q && *q != ',')
            q++;
        parse_port_range_str(p, (size_t)(q - p), out, nout, cap);
        p = q;
    }
}

static int load_geosite_expr(const char *asset_dir, const char *config_dir,
                             const char *file_name, const char *tag, nk_domset *ds)
{
    char path[512];
    if (file_name) {
        if (resolve_asset_path(asset_dir, config_dir, file_name, path) != 0)
            return -1;
        size_t fl = strlen(file_name);
        if (fl > 3 && !strcasecmp(file_name + fl - 3, ".db"))
            return load_singbox_geosite_db_tag(path, tag, ds);
        return load_xray_geosite_tag(path, tag, ds);
    }
    if (resolve_asset_path(asset_dir, config_dir, "geosite.dat", path) == 0 &&
        load_xray_geosite_tag(path, tag, ds) == 0)
        return 0;
    if (resolve_asset_path(asset_dir, config_dir, "geosite.db", path) == 0 &&
        load_singbox_geosite_db_tag(path, tag, ds) == 0)
        return 0;
    return -1;
}

static int load_geoip_expr(nk_router *rt, const char *asset_dir, const char *config_dir,
                           const char *file_name, const char *code, compiled_rule *cr)
{
    if (!strcasecmp(code, "private")) {
        cr->ip_is_private = 1;
        return 0;
    }
    char path[512];
    if (file_name) {
        if (resolve_asset_path(asset_dir, config_dir, file_name, path) != 0)
            return -1;
        size_t fl = strlen(file_name);
        if (fl > 3 && !strcasecmp(file_name + fl - 3, ".db")) {
            if (!rt->has_mmdb && mmdb_open(&rt->mmdb, path) == 0)
                rt->has_mmdb = 1;
            if (rt->has_mmdb) {
                add_mmdb_code(cr, code);
                return 0;
            }
            return -1;
        }
        return load_xray_geoip_code(path, code, &cr->ips, &cr->ip_inverse);
    }
    if (resolve_asset_path(asset_dir, config_dir, "geoip.dat", path) == 0 &&
        load_xray_geoip_code(path, code, &cr->ips, &cr->ip_inverse) == 0)
        return 0;
    if (resolve_asset_path(asset_dir, config_dir, "geoip.db", path) == 0) {
        if (!rt->has_mmdb && mmdb_open(&rt->mmdb, path) == 0)
            rt->has_mmdb = 1;
        if (rt->has_mmdb) {
            add_mmdb_code(cr, code);
            return 0;
        }
    }
    return -1;
}

nk_router *nk_router_build(const nk_profile *prof, const char *asset_dir,
                           char *err, size_t errlen)
{
    if (!prof || (!prof->nroute_rules && !prof->nrule_sets && prof->default_action == NK_ROUTE_PROXY))
        return NULL;

    nk_router *rt = (nk_router *)calloc(1, sizeof(*rt));
    if (!rt) {
        if (err && errlen)
            snprintf(err, errlen, "out of memory");
        return NULL;
    }
    rt->default_action = prof->default_action;

    /* 1. Load declared sing-box rule-sets (.srs / .json). */
    if (prof->nrule_sets > 0) {
        rt->rulesets = (nk_ruleset *)calloc(prof->nrule_sets, sizeof(nk_ruleset));
        if (!rt->rulesets) {
            nk_router_free(rt);
            return NULL;
        }
        rt->nrulesets = prof->nrule_sets;
        for (size_t i = 0; i < prof->nrule_sets; i++) {
            const nk_ruleset_spec *sp = &prof->rule_sets[i];
            rt->rulesets[i].tag = strdup(sp->tag ? sp->tag : "");
            char path[512];
            if (resolve_asset_path(asset_dir, prof->config_dir, sp->path, path) != 0) {
                NK_LOGW("rule_set '%s': cannot find %s", sp->tag ? sp->tag : "",
                        sp->path ? sp->path : "(null)");
                continue;
            }
            if (load_ruleset_file(path, sp->format, &rt->rulesets[i]) != 0) {
                NK_LOGW("rule_set '%s': failed to parse %s", sp->tag ? sp->tag : "", path);
                for (size_t j = 0; j < rt->rulesets[i].nrules; j++)
                    srs_rule_free(&rt->rulesets[i].rules[j]);
                free(rt->rulesets[i].rules);
                rt->rulesets[i].rules = NULL;
                rt->rulesets[i].nrules = 0;
                continue;
            }
            NK_LOGI("loaded rule_set '%s' (%s, %zu rules)", sp->tag ? sp->tag : "",
                    path, rt->rulesets[i].nrules);
        }
    }

    /* 2. Compile routing rules. */
    if (prof->nroute_rules > 0) {
        rt->rules = (compiled_rule *)calloc(prof->nroute_rules, sizeof(compiled_rule));
        if (!rt->rules) {
            nk_router_free(rt);
            return NULL;
        }
        rt->nrules = prof->nroute_rules;
        for (size_t i = 0; i < prof->nroute_rules; i++) {
            const nk_route_rule_spec *sp = &prof->route_rules[i];
            compiled_rule *cr = &rt->rules[i];
            cr->action = sp->action;
            cr->proto_mask = sp->proto_mask;
            cr->ip_is_private = sp->ip_is_private;
            cr->invert = sp->invert;

            if (sp->port_spec && *sp->port_spec)
                parse_port_spec_list(sp->port_spec, &cr->ports, &cr->nports, &cr->cap_ports);

            if (sp->ninbound_tags > 0) {
                cr->inbound_tags = (char **)calloc(sp->ninbound_tags, sizeof(char *));
                if (cr->inbound_tags) {
                    for (size_t k = 0; k < sp->ninbound_tags; k++)
                        cr->inbound_tags[k] = strdup(sp->inbound_tags[k]);
                    cr->ninbound_tags = sp->ninbound_tags;
                }
            }

            /* Domain expressions (Xray prefixes or bare) */
            for (size_t k = 0; k < sp->ndomains; k++) {
                const char *d = sp->domains[k];
                if (!d || !*d)
                    continue;
                if (!strncasecmp(d, "geosite:", 8)) {
                    if (load_geosite_expr(asset_dir, prof->config_dir, NULL, d + 8, &cr->doms) != 0)
                        NK_LOGW("routing: geosite tag '%s' not found", d + 8);
                } else if (!strncasecmp(d, "ext:", 4)) {
                    const char *colon = strchr(d + 4, ':');
                    if (colon && colon > d + 4 && colon[1]) {
                        char fname[256];
                        size_t fl = (size_t)(colon - (d + 4));
                        if (fl < sizeof(fname)) {
                            memcpy(fname, d + 4, fl);
                            fname[fl] = '\0';
                            if (load_geosite_expr(asset_dir, prof->config_dir, fname, colon + 1, &cr->doms) != 0)
                                NK_LOGW("routing: %s not found", d);
                        }
                    }
                } else if (!strncasecmp(d, "domain:", 7)) {
                    domset_add_domain(&cr->doms, d + 7, strlen(d + 7), DOM_SUFFIX);
                } else if (!strncasecmp(d, "full:", 5)) {
                    domset_add_domain(&cr->doms, d + 5, strlen(d + 5), DOM_FULL);
                } else if (!strncasecmp(d, "keyword:", 8)) {
                    domset_add_keyword(&cr->doms, d + 8, strlen(d + 8));
                } else if (!strncasecmp(d, "regexp:", 7)) {
                    domset_add_regex(&cr->doms, d + 7, strlen(d + 7));
                } else {
                    /* Bare string: sing-box domain (full) or Xray keyword; treat
                     * exact host with '.' cleanly as full match (consistent with sing-box). */
                    domset_add_domain(&cr->doms, d, strlen(d), DOM_FULL);
                }
            }
            for (size_t k = 0; k < sp->ndomain_suffix; k++)
                domset_add_domain(&cr->doms, sp->domain_suffix[k], strlen(sp->domain_suffix[k]), DOM_SUFFIX);
            for (size_t k = 0; k < sp->ndomain_keyword; k++)
                domset_add_keyword(&cr->doms, sp->domain_keyword[k], strlen(sp->domain_keyword[k]));
            for (size_t k = 0; k < sp->ndomain_regex; k++)
                domset_add_regex(&cr->doms, sp->domain_regex[k], strlen(sp->domain_regex[k]));

            /* IP expressions (geoip:, ext:, CIDR) */
            for (size_t k = 0; k < sp->nips; k++) {
                const char *ip = sp->ips[k];
                if (!ip || !*ip)
                    continue;
                if (!strncasecmp(ip, "geoip:", 6)) {
                    if (load_geoip_expr(rt, asset_dir, prof->config_dir, NULL, ip + 6, cr) != 0)
                        NK_LOGW("routing: geoip code '%s' not found", ip + 6);
                } else if (!strncasecmp(ip, "ext:", 4)) {
                    const char *colon = strchr(ip + 4, ':');
                    if (colon && colon > ip + 4 && colon[1]) {
                        char fname[256];
                        size_t fl = (size_t)(colon - (ip + 4));
                        if (fl < sizeof(fname)) {
                            memcpy(fname, ip + 4, fl);
                            fname[fl] = '\0';
                            if (load_geoip_expr(rt, asset_dir, prof->config_dir, fname, colon + 1, cr) != 0)
                                NK_LOGW("routing: %s not found", ip);
                        }
                    }
                } else {
                    ipset_add_cidr_str(&cr->ips, ip);
                }
            }

            /* sing-box rule_set references */
            if (sp->nrule_sets > 0) {
                cr->rs_indices = (size_t *)calloc(sp->nrule_sets, sizeof(size_t));
                if (cr->rs_indices) {
                    for (size_t k = 0; k < sp->nrule_sets; k++) {
                        for (size_t ri = 0; ri < rt->nrulesets; ri++) {
                            if (rt->rulesets[ri].tag &&
                                !strcmp(rt->rulesets[ri].tag, sp->rule_sets[k])) {
                                cr->rs_indices[cr->nrs_indices++] = ri;
                                break;
                            }
                        }
                    }
                }
            }

            domset_finalize(&cr->doms);
            ipset_finalize(&cr->ips);
            if (!domset_is_empty(&cr->doms) || cr->nrs_indices > 0)
                rt->has_domain_rules = 1;
            cr->has_any_cond = (!domset_is_empty(&cr->doms) ||
                                cr->ips.n4 > 0 || cr->ips.n6 > 0 ||
                                cr->ip_is_private || cr->nmmdb_codes > 0 ||
                                cr->nrs_indices > 0 || cr->ninbound_tags > 0 ||
                                cr->nports > 0 || cr->proto_mask != 0);
        }
    }
    return rt;
}

void nk_router_free(nk_router *rt)
{
    if (!rt)
        return;
    for (size_t i = 0; i < rt->nrulesets; i++)
        ruleset_free(&rt->rulesets[i]);
    free(rt->rulesets);
    for (size_t i = 0; i < rt->nrules; i++) {
        compiled_rule *cr = &rt->rules[i];
        domset_free(&cr->doms);
        ipset_free(&cr->ips);
        for (size_t k = 0; k < cr->nmmdb_codes; k++)
            free(cr->mmdb_codes[k]);
        free(cr->mmdb_codes);
        free(cr->rs_indices);
        for (size_t k = 0; k < cr->ninbound_tags; k++)
            free(cr->inbound_tags[k]);
        free(cr->inbound_tags);
        free(cr->ports);
    }
    free(rt->rules);
    if (rt->has_mmdb)
        mmdb_close(&rt->mmdb);
    free(rt);
}

int nk_router_has_rules(const nk_router *r)
{
    return r && (r->nrules > 0 || r->default_action != NK_ROUTE_PROXY);
}

int nk_router_needs_sniff(const nk_router *r)
{
    return r && r->has_domain_rules;
}

int nk_router_match(const nk_router *rt, const char *inbound_tag, int is_udp,
                    const char *host, const char *ip_str, int port)
{
    if (!rt)
        return NK_ROUTE_PROXY;

    int has_ip = 0, is_v6 = 0;
    uint32_t v4 = 0;
    uint8_t v6[16];
    if (ip_str && *ip_str)
        has_ip = parse_ip_literal(ip_str, &is_v6, &v4, v6);
    if (!has_ip && host && *host)
        has_ip = parse_ip_literal(host, &is_v6, &v4, v6);

    const char *dom = (host && *host && !nk_ip_is_literal(host)) ? host : NULL;
    char mmdb_code[32] = { 0 };
    int mmdb_queried = 0;

    for (size_t i = 0; i < rt->nrules; i++) {
        const compiled_rule *cr = &rt->rules[i];
        if (!cr->has_any_cond)
            continue;

        int matched = 1;
        if (cr->ninbound_tags > 0) {
            int ok = 0;
            for (size_t k = 0; k < cr->ninbound_tags; k++) {
                if (inbound_tag && !strcmp(inbound_tag, cr->inbound_tags[k])) {
                    ok = 1;
                    break;
                }
            }
            if (!ok)
                matched = 0;
        }
        if (matched && cr->proto_mask) {
            int bit = is_udp ? 2 : 1;
            if (!(cr->proto_mask & bit))
                matched = 0;
        }
        if (matched && cr->nports > 0) {
            int ok = 0;
            for (size_t k = 0; k < cr->nports; k++) {
                if (port >= cr->ports[k].from && port <= cr->ports[k].to) {
                    ok = 1;
                    break;
                }
            }
            if (!ok)
                matched = 0;
        }
        if (matched && !domset_is_empty(&cr->doms)) {
            if (!dom || !domset_match(&cr->doms, dom))
                matched = 0;
        }
        if (matched && (cr->ips.n4 > 0 || cr->ips.n6 > 0 || cr->ip_is_private || cr->nmmdb_codes > 0)) {
            int ok = 0;
            if (has_ip) {
                if (cr->ip_is_private && (is_v6 ? ip6_is_private(v6) : ip4_is_private(v4)))
                    ok = 1;
                if (!ok && (cr->ips.n4 > 0 || cr->ips.n6 > 0)) {
                    int in_set = is_v6 ? ipset_match6(&cr->ips, v6) : ipset_match4(&cr->ips, v4);
                    if (cr->ip_inverse ? !in_set : in_set)
                        ok = 1;
                }
                if (!ok && cr->nmmdb_codes > 0 && rt->has_mmdb) {
                    if (!mmdb_queried) {
                        mmdb_queried = 1;
                        mmdb_lookup(&rt->mmdb, is_v6, v4, v6, mmdb_code);
                    }
                    if (mmdb_code[0]) {
                        for (size_t k = 0; k < cr->nmmdb_codes; k++) {
                            if (!strcasecmp(mmdb_code, cr->mmdb_codes[k])) {
                                ok = 1;
                                break;
                            }
                        }
                    }
                }
            }
            if (!ok)
                matched = 0;
        }
        if (matched && cr->nrs_indices > 0) {
            int ok = 0;
            for (size_t k = 0; k < cr->nrs_indices; k++) {
                if (ruleset_match(&rt->rulesets[cr->rs_indices[k]], is_udp, dom,
                                  has_ip, is_v6, v4, v6, port)) {
                    ok = 1;
                    break;
                }
            }
            if (!ok)
                matched = 0;
        }
        if (cr->invert)
            matched = !matched;
        if (matched)
            return cr->action;
    }
    return rt->default_action;
}

/* ================================================================== */
/* TLS ClientHello SNI & HTTP/1.x Host Sniffer                        */
/* ================================================================== */

static int sniff_host_chars_ok(const uint8_t *p, size_t n)
{
    if (!n || n >= 255)
        return 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        if (c <= 0x20 || c >= 0x7f || c == '/' || c == '\\')
            return 0;
    }
    return 1;
}

static int sniff_tls_sni(const uint8_t *d, size_t len, char out[256])
{
    if (len < 43 || d[0] != 0x16 || d[1] != 0x03 || d[2] > 0x04)
        return 0;
    size_t rec_len = ((size_t)d[3] << 8) | d[4];
    size_t avail = len - 5;
    if (rec_len < avail)
        avail = rec_len;
    const uint8_t *p = d + 5;
    if (avail < 38 || p[0] != 0x01) /* ClientHello */
        return 0;
    size_t hs_len = ((size_t)p[1] << 16) | ((size_t)p[2] << 8) | p[3];
    if (4 + hs_len < avail)
        avail = 4 + hs_len;
    size_t pos = 4 + 2 + 32; /* hs hdr + version + random */
    if (pos + 1 > avail)
        return 0;
    uint8_t sid_len = p[pos++];
    pos += sid_len;
    if (pos + 2 > avail)
        return 0;
    size_t cs_len = ((size_t)p[pos] << 8) | p[pos + 1];
    pos += 2 + cs_len;
    if (pos + 1 > avail)
        return 0;
    uint8_t comp_len = p[pos++];
    pos += comp_len;
    if (pos + 2 > avail)
        return 0;
    size_t ext_len = ((size_t)p[pos] << 8) | p[pos + 1];
    pos += 2;
    size_t ext_end = pos + ext_len;
    if (ext_end > avail)
        ext_end = avail;
    while (pos + 4 <= ext_end) {
        uint16_t etype = (uint16_t)(((uint16_t)p[pos] << 8) | p[pos + 1]);
        uint16_t elen = (uint16_t)(((uint16_t)p[pos + 2] << 8) | p[pos + 3]);
        pos += 4;
        if (pos + elen > ext_end)
            break;
        if (etype == 0x0000 && elen >= 5) {
            size_t list_len = ((size_t)p[pos] << 8) | p[pos + 1];
            size_t sp = pos + 2;
            size_t send = sp + list_len;
            if (send > pos + elen)
                send = pos + elen;
            while (sp + 3 <= send) {
                uint8_t ntype = p[sp];
                size_t nlen = ((size_t)p[sp + 1] << 8) | p[sp + 2];
                sp += 3;
                if (sp + nlen > send)
                    break;
                if (ntype == 0 && sniff_host_chars_ok(p + sp, nlen)) {
                    memcpy(out, p + sp, nlen);
                    out[nlen] = '\0';
                    return 1;
                }
                sp += nlen;
            }
        }
        pos += elen;
    }
    return 0;
}

static int sniff_http_host(const uint8_t *d, size_t len, char out[256])
{
    static const char *const methods[] = {
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "
    };
    int ok = 0;
    for (size_t i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        size_t ml = strlen(methods[i]);
        if (len > ml && memcmp(d, methods[i], ml) == 0) {
            ok = 1;
            break;
        }
    }
    if (!ok)
        return 0;
    const char *s = (const char *)d;
    const char *end = s + (len < 2048 ? len : 2048);
    const char *line = (const char *)memchr(s, '\n', (size_t)(end - s));
    while (line && line + 1 < end) {
        line++;
        if (*line == '\r' || *line == '\n')
            break;
        const char *nl = (const char *)memchr(line, '\n', (size_t)(end - line));
        const char *lend = nl ? nl : end;
        while (lend > line && (lend[-1] == '\r' || lend[-1] == ' ' || lend[-1] == '\t'))
            lend--;
        if ((size_t)(lend - line) > 5 && !strncasecmp(line, "Host:", 5)) {
            const char *v = line + 5;
            while (v < lend && (*v == ' ' || *v == '\t'))
                v++;
            const char *vend = lend;
            if (v < vend && *v == '[') {
                const char *rb = (const char *)memchr(v + 1, ']', (size_t)(vend - (v + 1)));
                if (!rb)
                    return 0;
                v++;
                vend = rb;
            } else if (v < vend) {
                const char *colon = (const char *)memchr(v, ':', (size_t)(vend - v));
                if (colon)
                    vend = colon;
            }
            size_t hl = (size_t)(vend - v);
            if (sniff_host_chars_ok((const uint8_t *)v, hl)) {
                memcpy(out, v, hl);
                out[hl] = '\0';
                return 1;
            }
            return 0;
        }
        line = nl;
    }
    return 0;
}

int nk_sniff_host(const uint8_t *data, size_t len, char out[256])
{
    if (!data || len < 8 || !out)
        return 0;
    if (sniff_tls_sni(data, len, out))
        return 1;
    if (sniff_http_host(data, len, out))
        return 1;
    return 0;
}
