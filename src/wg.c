/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/ip4.h"
#include "lwip/ip6.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/timeouts.h"

/* Pure-C99 userspace WireGuard + AmneziaWG (v1 / v1.5 CPS / v2 / v3) client.
 *
 * - Plain WireGuard (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s + cookie reply + WARP reserved[3])
 * - AWG v1:   jc, jmin, jmax, s1, s2, h1..h4
 * - AWG v1.5: i1..i5 CPS signature packets (<b>, <c>, <t>, <r>, <rc>, <rd>, <d>, <ds>, <dz>)
 * - AWG v2:   s3, s4, h1..h4 uint32 ranges
 * - AWG v3:   header_protection_key (ChaCha20 XOR), content_padding_addition,
 *             random_trailers, disable_cookies, randomized rekey/keepalive timings
 *
 * Transport modes:
 * - SOCKS5 / HTTP / TPROXY / probe: single-threaded lwIP netif ("wg") for TCP +
 *   direct IPv4/IPv6 UDP framing + in-tunnel DNS resolver, exposed via socketpairs.
 * - TUN mode: raw L3 callback (zero lwIP involvement in wg.c; tun.c does L3 NAT). */

#define WG_MSG_INIT      1u
#define WG_MSG_RESP      2u
#define WG_MSG_COOKIE    3u
#define WG_MSG_TRANSPORT 4u

#define WG_INIT_SIZE      148
#define WG_RESP_SIZE       92
#define WG_COOKIE_SIZE     64
#define WG_TRANS_HDR_SIZE  16
#define WG_TAG_SIZE        16
#define WG_MIN_TRANS_SIZE  32

#define WG_MAX_TCP_FLOWS   64
#define WG_MAX_UDP_FLOWS   64
#define WG_MAX_DNS_CACHE   32
#define WG_MAX_PEND_PKTS   64
#define WG_MAX_PKT_BUF   2048
#define WG_TCP_TX_CAP   (64 * 1024)
#define WG_REPLAY_BITS   2048
#define WG_REPLAY_WORDS  (WG_REPLAY_BITS / 64)

static const char WG_CONSTRUCTION[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const char WG_IDENTIFIER[] = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const char WG_LABEL_MAC1[] = "mac1----";
static const char WG_LABEL_COOKIE[] = "cookie--";

static inline uint32_t le32_rd(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void le32_wr(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline uint64_t le64_rd(const uint8_t *p)
{
    return (uint64_t)le32_rd(p) | ((uint64_t)le32_rd(p + 4) << 32);
}

static inline void le64_wr(uint8_t *p, uint64_t v)
{
    le32_wr(p, (uint32_t)v);
    le32_wr(p + 4, (uint32_t)(v >> 32));
}

static inline uint16_t be16_rd(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline void be16_wr(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}

static inline void be32_wr(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

static inline uint32_t rotr32(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t rotl32(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32u - n));
}

static uint64_t wg_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static uint32_t wg_range_pick(nk_u32_range r, uint32_t def)
{
    if (r.lo == 0 && r.hi == 0)
        return def;
    uint32_t lo = r.lo;
    uint32_t hi = r.hi >= lo ? r.hi : lo;
    if (lo == hi)
        return lo;
    uint64_t span = (uint64_t)hi - (uint64_t)lo + 1ULL;
    return lo + (uint32_t)(nk_rand32() % span);
}

static int wg_range_contains(nk_u32_range r, uint32_t v, uint32_t def)
{
    if (r.lo == 0 && r.hi == 0)
        return v == def;
    uint32_t lo = r.lo;
    uint32_t hi = r.hi >= lo ? r.hi : lo;
    return v >= lo && v <= hi;
}

/* ================================================================== */
/* RFC 7693 BLAKE2s (keyed & unkeyed, 16 or 32 byte digest)           */
/* ================================================================== */

static const uint32_t B2S_IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
};

static const uint8_t B2S_SIGMA[10][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 },
    { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 },
    { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 },
    { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 },
    { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 },
    { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 }
};

typedef struct {
    uint32_t h[8];
    uint32_t t[2];
    uint8_t buf[64];
    size_t buflen;
    size_t outlen;
} b2s_ctx;

#define B2S_G(v, a, b, c, d, x, y)      \
    do {                                \
        v[a] += v[b] + (x);             \
        v[d] = rotr32(v[d] ^ v[a], 16); \
        v[c] += v[d];                   \
        v[b] = rotr32(v[b] ^ v[c], 12); \
        v[a] += v[b] + (y);             \
        v[d] = rotr32(v[d] ^ v[a], 8);  \
        v[c] += v[d];                   \
        v[b] = rotr32(v[b] ^ v[c], 7);  \
    } while (0)

static void b2s_compress(b2s_ctx *ctx, const uint8_t block[64], int last)
{
    uint32_t m[16], v[16];
    for (int i = 0; i < 16; i++)
        m[i] = le32_rd(block + i * 4);
    for (int i = 0; i < 8; i++) {
        v[i] = ctx->h[i];
        v[i + 8] = B2S_IV[i];
    }
    v[12] ^= ctx->t[0];
    v[13] ^= ctx->t[1];
    if (last)
        v[14] = ~v[14];
    for (int r = 0; r < 10; r++) {
        const uint8_t *s = B2S_SIGMA[r];
        B2S_G(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
        B2S_G(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
        B2S_G(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
        B2S_G(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
        B2S_G(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
        B2S_G(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
        B2S_G(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
        B2S_G(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for (int i = 0; i < 8; i++)
        ctx->h[i] ^= v[i] ^ v[i + 8];
}

static void b2s_init(b2s_ctx *ctx, size_t outlen, const void *key, size_t keylen)
{
    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->h, B2S_IV, sizeof(ctx->h));
    ctx->h[0] ^= 0x01010000u ^ ((uint32_t)keylen << 8) ^ (uint32_t)outlen;
    ctx->outlen = outlen;
    if (key && keylen > 0) {
        memcpy(ctx->buf, key, keylen);
        ctx->buflen = 64;
    }
}

static void b2s_update(b2s_ctx *ctx, const void *in, size_t inlen)
{
    const uint8_t *p = (const uint8_t *)in;
    while (inlen > 0) {
        if (ctx->buflen == 64) {
            ctx->t[0] += 64;
            if (ctx->t[0] < 64)
                ctx->t[1]++;
            b2s_compress(ctx, ctx->buf, 0);
            ctx->buflen = 0;
        }
        size_t take = 64 - ctx->buflen;
        if (take > inlen)
            take = inlen;
        memcpy(ctx->buf + ctx->buflen, p, take);
        ctx->buflen += take;
        p += take;
        inlen -= take;
    }
}

static void b2s_final(b2s_ctx *ctx, uint8_t *out)
{
    ctx->t[0] += (uint32_t)ctx->buflen;
    if (ctx->t[0] < (uint32_t)ctx->buflen)
        ctx->t[1]++;
    if (ctx->buflen < 64)
        memset(ctx->buf + ctx->buflen, 0, 64 - ctx->buflen);
    b2s_compress(ctx, ctx->buf, 1);
    uint8_t full[32];
    for (int i = 0; i < 8; i++)
        le32_wr(full + i * 4, ctx->h[i]);
    memcpy(out, full, ctx->outlen);
    nk_memzero(full, sizeof(full));
    nk_memzero(ctx, sizeof(*ctx));
}

void nk_blake2s(uint8_t *out, size_t outlen, const void *in, size_t inlen,
                const void *key, size_t keylen)
{
    b2s_ctx ctx;
    b2s_init(&ctx, outlen, key, keylen);
    if (in && inlen)
        b2s_update(&ctx, in, inlen);
    b2s_final(&ctx, out);
}

static void b2s_hash2(uint8_t out[32], const void *a, size_t alen, const void *b, size_t blen)
{
    b2s_ctx ctx;
    b2s_init(&ctx, 32, NULL, 0);
    if (a && alen)
        b2s_update(&ctx, a, alen);
    if (b && blen)
        b2s_update(&ctx, b, blen);
    b2s_final(&ctx, out);
}

static void wg_hmac2(uint8_t out[32], const uint8_t key[32],
                     const void *in0, size_t l0, const void *in1, size_t l1)
{
    uint8_t pad[64];
    b2s_ctx ctx;
    memset(pad, 0x36, sizeof(pad));
    for (int i = 0; i < 32; i++)
        pad[i] ^= key[i];
    b2s_init(&ctx, 32, NULL, 0);
    b2s_update(&ctx, pad, 64);
    if (in0 && l0)
        b2s_update(&ctx, in0, l0);
    if (in1 && l1)
        b2s_update(&ctx, in1, l1);
    uint8_t inner[32];
    b2s_final(&ctx, inner);

    memset(pad, 0x5c, sizeof(pad));
    for (int i = 0; i < 32; i++)
        pad[i] ^= key[i];
    b2s_init(&ctx, 32, NULL, 0);
    b2s_update(&ctx, pad, 64);
    b2s_update(&ctx, inner, 32);
    b2s_final(&ctx, out);
    nk_memzero(pad, sizeof(pad));
    nk_memzero(inner, sizeof(inner));
}

static void wg_kdf1(uint8_t t0[32], const uint8_t key[32], const void *in, size_t inlen)
{
    uint8_t prk[32];
    static const uint8_t one = 1;
    wg_hmac2(prk, key, in, inlen, NULL, 0);
    wg_hmac2(t0, prk, &one, 1, NULL, 0);
    nk_memzero(prk, sizeof(prk));
}

static void wg_kdf2(uint8_t t0[32], uint8_t t1[32], const uint8_t key[32],
                    const void *in, size_t inlen)
{
    uint8_t prk[32], tmp0[32];
    static const uint8_t one = 1, two = 2;
    wg_hmac2(prk, key, in, inlen, NULL, 0);
    wg_hmac2(tmp0, prk, &one, 1, NULL, 0);
    wg_hmac2(t1, prk, tmp0, 32, &two, 1);
    memcpy(t0, tmp0, 32);
    nk_memzero(prk, sizeof(prk));
    nk_memzero(tmp0, sizeof(tmp0));
}

static void wg_kdf3(uint8_t t0[32], uint8_t t1[32], uint8_t t2[32], const uint8_t key[32],
                    const void *in, size_t inlen)
{
    uint8_t prk[32], tmp0[32], tmp1[32];
    static const uint8_t one = 1, two = 2, three = 3;
    wg_hmac2(prk, key, in, inlen, NULL, 0);
    wg_hmac2(tmp0, prk, &one, 1, NULL, 0);
    wg_hmac2(tmp1, prk, tmp0, 32, &two, 1);
    wg_hmac2(t2, prk, tmp1, 32, &three, 1);
    memcpy(t0, tmp0, 32);
    memcpy(t1, tmp1, 32);
    nk_memzero(prk, sizeof(prk));
    nk_memzero(tmp0, sizeof(tmp0));
    nk_memzero(tmp1, sizeof(tmp1));
}

/* ================================================================== */
/* Raw ChaCha20 stream (AWG v3 header protection) & XChaCha20-Poly1305 */
/* ================================================================== */

#define WG_QR(a, b, c, d)             \
    do {                              \
        a += b; d ^= a; d = rotl32(d, 16); \
        c += d; b ^= c; b = rotl32(b, 12); \
        a += b; d ^= a; d = rotl32(d, 8);  \
        c += d; b ^= c; b = rotl32(b, 7);  \
    } while (0)

static void wg_chacha20_block(const uint32_t st[16], uint8_t out[64])
{
    uint32_t x[16];
    memcpy(x, st, sizeof(x));
    for (int i = 0; i < 10; i++) {
        WG_QR(x[0], x[4], x[8], x[12]);
        WG_QR(x[1], x[5], x[9], x[13]);
        WG_QR(x[2], x[6], x[10], x[14]);
        WG_QR(x[3], x[7], x[11], x[15]);
        WG_QR(x[0], x[5], x[10], x[15]);
        WG_QR(x[1], x[6], x[11], x[12]);
        WG_QR(x[2], x[7], x[8], x[13]);
        WG_QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++)
        le32_wr(out + i * 4, x[i] + st[i]);
}

void nk_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                     const uint8_t *in, uint8_t *out, size_t len)
{
    uint32_t st[16];
    st[0] = 0x61707865u;
    st[1] = 0x3320646eu;
    st[2] = 0x79622d32u;
    st[3] = 0x6b206574u;
    for (int i = 0; i < 8; i++)
        st[4 + i] = le32_rd(key + i * 4);
    st[12] = counter;
    st[13] = le32_rd(nonce);
    st[14] = le32_rd(nonce + 4);
    st[15] = le32_rd(nonce + 8);

    uint8_t ks[64];
    size_t off = 0;
    while (off < len) {
        wg_chacha20_block(st, ks);
        st[12]++;
        size_t take = len - off;
        if (take > 64)
            take = 64;
        for (size_t i = 0; i < take; i++)
            out[off + i] = in[off + i] ^ ks[i];
        off += take;
    }
    nk_memzero(ks, sizeof(ks));
    nk_memzero(st, sizeof(st));
}

static void wg_hchacha20(const uint8_t key[32], const uint8_t nonce16[16], uint8_t subkey[32])
{
    uint32_t x[16];
    x[0] = 0x61707865u;
    x[1] = 0x3320646eu;
    x[2] = 0x79622d32u;
    x[3] = 0x6b206574u;
    for (int i = 0; i < 8; i++)
        x[4 + i] = le32_rd(key + i * 4);
    for (int i = 0; i < 4; i++)
        x[12 + i] = le32_rd(nonce16 + i * 4);
    for (int i = 0; i < 10; i++) {
        WG_QR(x[0], x[4], x[8], x[12]);
        WG_QR(x[1], x[5], x[9], x[13]);
        WG_QR(x[2], x[6], x[10], x[14]);
        WG_QR(x[3], x[7], x[11], x[15]);
        WG_QR(x[0], x[5], x[10], x[15]);
        WG_QR(x[1], x[6], x[11], x[12]);
        WG_QR(x[2], x[7], x[8], x[13]);
        WG_QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 4; i++)
        le32_wr(subkey + i * 4, x[i]);
    for (int i = 0; i < 4; i++)
        le32_wr(subkey + 16 + i * 4, x[12 + i]);
    nk_memzero(x, sizeof(x));
}

static int wg_xchacha20poly1305_open(const uint8_t key[32], const uint8_t nonce24[24],
                                     const uint8_t *aad, size_t aadlen,
                                     const uint8_t *ct, size_t ctlen,
                                     uint8_t *pt, size_t *ptlen)
{
    uint8_t subkey[32], n12[12];
    wg_hchacha20(key, nonce24, subkey);
    memset(n12, 0, 4);
    memcpy(n12 + 4, nonce24 + 16, 8);
    int rc = nk_aead_open(NK_AEAD_CHACHA20POLY1305, subkey, n12, aad, aadlen, ct, ctlen, pt, ptlen);
    nk_memzero(subkey, sizeof(subkey));
    return rc;
}

/* ================================================================== */
/* Key parsing, TAI64N, anti-replay window                            */
/* ================================================================== */

int nk_wg_parse_key(const char *str, uint8_t out[32])
{
    if (!str || !*str)
        return -1;
    size_t n = strlen(str);
    /* Trim trailing whitespace */
    while (n > 0 && (str[n - 1] == ' ' || str[n - 1] == '\t' || str[n - 1] == '\r' ||
                     str[n - 1] == '\n'))
        n--;
    if (n == 64 && strspn(str, "0123456789abcdefABCDEF") == 64) {
        for (int i = 0; i < 32; i++) {
            int hi = str[i * 2] <= '9' ? str[i * 2] - '0' : (str[i * 2] | 32) - 'a' + 10;
            int lo = str[i * 2 + 1] <= '9' ? str[i * 2 + 1] - '0'
                                           : (str[i * 2 + 1] | 32) - 'a' + 10;
            out[i] = (uint8_t)((hi << 4) | lo);
        }
        return 0;
    }
    /* Standard or URL-safe base64 (with or without '=' padding) */
    char clean[64];
    if (n >= sizeof(clean))
        return -1;
    for (size_t i = 0; i < n; i++) {
        char c = str[i];
        if (c == '+')
            c = '-';
        else if (c == '/')
            c = '_';
        clean[i] = c;
    }
    while (n > 0 && clean[n - 1] == '=')
        n--;
    clean[n] = '\0';
    size_t got = 0;
    if (nk_base64_url_decode(clean, n, out, 32, &got) != 0 || got != 32)
        return -1;
    return 0;
}

typedef struct {
    uint64_t last_sec;
    uint32_t last_nsec;
} wg_tai64n;

static void wg_tai64n_next(wg_tai64n *st, uint8_t out[12])
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t sec = 0x400000000000000aULL + (uint64_t)ts.tv_sec;
    uint32_t nsec = (uint32_t)(ts.tv_nsec & ~((long)0xffffff)); /* 16ms resolution per WG spec */
    if (sec < st->last_sec || (sec == st->last_sec && nsec <= st->last_nsec)) {
        sec = st->last_sec;
        nsec = st->last_nsec + 1u;
        if (nsec >= 1000000000u) {
            sec++;
            nsec = 0;
        }
    }
    st->last_sec = sec;
    st->last_nsec = nsec;
    for (int i = 0; i < 8; i++)
        out[i] = (uint8_t)(sec >> (56 - i * 8));
    be32_wr(out + 8, nsec);
}

typedef struct {
    uint64_t last;
    uint64_t bitmap[WG_REPLAY_WORDS];
} wg_replay;

static int wg_replay_accept(wg_replay *w, uint64_t counter)
{
    if (counter >= 0xffffffffffffe000ULL)
        return 0;
    if (counter > w->last) {
        uint64_t diff = counter - w->last;
        if (diff >= WG_REPLAY_BITS) {
            memset(w->bitmap, 0, sizeof(w->bitmap));
        } else {
            for (uint64_t i = 1; i <= diff; i++) {
                uint64_t idx = (w->last + i) % WG_REPLAY_BITS;
                w->bitmap[idx / 64] &= ~(1ULL << (idx % 64));
            }
        }
        w->last = counter;
        uint64_t idx = counter % WG_REPLAY_BITS;
        w->bitmap[idx / 64] |= 1ULL << (idx % 64);
        return 1;
    }
    uint64_t diff = w->last - counter;
    if (diff >= WG_REPLAY_BITS)
        return 0;
    uint64_t idx = counter % WG_REPLAY_BITS;
    uint64_t bit = 1ULL << (idx % 64);
    if (w->bitmap[idx / 64] & bit)
        return 0;
    w->bitmap[idx / 64] |= bit;
    return 1;
}

/* ================================================================== */
/* AmneziaWG v1.5 CPS signature packet compiler (I1..I5)              */
/* ================================================================== */

enum {
    CPS_BYTES = 1,
    CPS_COUNTER,
    CPS_TIMESTAMP,
    CPS_RAND,
    CPS_RAND_CHARS,
    CPS_RAND_DIGITS,
    CPS_DATA,
    CPS_DATA_STR,
    CPS_DATA_SIZE
};

typedef struct {
    int kind;
    int len;
    uint8_t *bytes;
    uint32_t counter;
} cps_op;

typedef struct {
    cps_op *ops;
    size_t nops;
} cps_chain;

static void cps_free(cps_chain *c)
{
    if (!c)
        return;
    for (size_t i = 0; i < c->nops; i++)
        free(c->ops[i].bytes);
    free(c->ops);
    memset(c, 0, sizeof(*c));
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int cps_compile(const char *spec, cps_chain *out)
{
    memset(out, 0, sizeof(*out));
    if (!spec || !*spec)
        return 0;
    size_t cap = 8;
    out->ops = (cps_op *)calloc(cap, sizeof(cps_op));
    if (!out->ops)
        return -1;
    const char *p = spec;
    while ((p = strchr(p, '<')) != NULL) {
        const char *end = strchr(p, '>');
        if (!end) {
            cps_free(out);
            return -1;
        }
        p++;
        while (p < end && isspace((unsigned char)*p))
            p++;
        const char *kstart = p;
        while (p < end && !isspace((unsigned char)*p))
            p++;
        size_t klen = (size_t)(p - kstart);
        while (p < end && isspace((unsigned char)*p))
            p++;
        const char *vstart = p;
        const char *vend = end;
        while (vend > vstart && isspace((unsigned char)vend[-1]))
            vend--;
        size_t vlen = (size_t)(vend - vstart);

        if (klen == 0) {
            p = end + 1;
            continue;
        }
        if (out->nops == cap) {
            cap *= 2;
            cps_op *no = (cps_op *)realloc(out->ops, cap * sizeof(cps_op));
            if (!no) {
                cps_free(out);
                return -1;
            }
            out->ops = no;
        }
        cps_op *op = &out->ops[out->nops];
        memset(op, 0, sizeof(*op));
        if (klen == 1 && kstart[0] == 'b') {
            if (vlen >= 2 && vstart[0] == '0' && (vstart[1] == 'x' || vstart[1] == 'X')) {
                vstart += 2;
                vlen -= 2;
            }
            if (vlen == 0 || (vlen & 1)) {
                cps_free(out);
                return -1;
            }
            op->kind = CPS_BYTES;
            op->len = (int)(vlen / 2);
            op->bytes = (uint8_t *)malloc((size_t)op->len);
            if (!op->bytes) {
                cps_free(out);
                return -1;
            }
            for (int i = 0; i < op->len; i++) {
                int hi = hex_val(vstart[i * 2]);
                int lo = hex_val(vstart[i * 2 + 1]);
                if (hi < 0 || lo < 0) {
                    cps_free(out);
                    return -1;
                }
                op->bytes[i] = (uint8_t)((hi << 4) | lo);
            }
        } else if (klen == 1 && kstart[0] == 'c') {
            op->kind = CPS_COUNTER;
            op->len = 4;
        } else if (klen == 1 && kstart[0] == 't') {
            op->kind = CPS_TIMESTAMP;
            op->len = 4;
        } else if ((klen == 1 && kstart[0] == 'r') ||
                   (klen == 2 && kstart[0] == 'r' && (kstart[1] == 'c' || kstart[1] == 'd')) ||
                   (klen == 2 && kstart[0] == 'd' && kstart[1] == 'z')) {
            char nb[32];
            if (vlen == 0 || vlen >= sizeof(nb)) {
                cps_free(out);
                return -1;
            }
            memcpy(nb, vstart, vlen);
            nb[vlen] = '\0';
            int lv = atoi(nb);
            if (lv < 0 || lv > 1400) {
                cps_free(out);
                return -1;
            }
            op->kind = (klen == 1) ? CPS_RAND
                       : (kstart[1] == 'c') ? CPS_RAND_CHARS
                       : (kstart[1] == 'd') ? CPS_RAND_DIGITS
                                            : CPS_DATA_SIZE;
            op->len = lv;
        } else if (klen == 1 && kstart[0] == 'd') {
            op->kind = CPS_DATA;
        } else if (klen == 2 && kstart[0] == 'd' && kstart[1] == 's') {
            op->kind = CPS_DATA_STR;
        } else {
            cps_free(out);
            return -1;
        }
        out->nops++;
        p = end + 1;
    }
    return 0;
}

static size_t cps_emit(cps_chain *c, uint8_t *dst, size_t cap)
{
    static const char chars52[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    size_t o = 0;
    for (size_t i = 0; i < c->nops; i++) {
        cps_op *op = &c->ops[i];
        if (op->len < 0 || o + (size_t)op->len > cap)
            return o;
        switch (op->kind) {
        case CPS_BYTES:
            memcpy(dst + o, op->bytes, (size_t)op->len);
            o += (size_t)op->len;
            break;
        case CPS_COUNTER:
            be32_wr(dst + o, op->counter++);
            o += 4;
            break;
        case CPS_TIMESTAMP:
            be32_wr(dst + o, (uint32_t)time(NULL));
            o += 4;
            break;
        case CPS_RAND:
            nk_rand_bytes(dst + o, (size_t)op->len);
            o += (size_t)op->len;
            break;
        case CPS_RAND_CHARS:
            nk_rand_bytes(dst + o, (size_t)op->len);
            for (int k = 0; k < op->len; k++)
                dst[o + k] = (uint8_t)chars52[dst[o + k] % 52u];
            o += (size_t)op->len;
            break;
        case CPS_RAND_DIGITS:
            nk_rand_bytes(dst + o, (size_t)op->len);
            for (int k = 0; k < op->len; k++)
                dst[o + k] = (uint8_t)('0' + (dst[o + k] % 10u));
            o += (size_t)op->len;
            break;
        case CPS_DATA_SIZE:
            memset(dst + o, 0, (size_t)op->len);
            o += (size_t)op->len;
            break;
        default:
            break;
        }
    }
    return o;
}

/* ================================================================== */
/* IPv4 / IPv6 / UDP checksum & raw packet helpers                    */
/* ================================================================== */

static uint32_t csum_add(uint32_t sum, const uint8_t *p, size_t len)
{
    while (len >= 2) {
        sum += ((uint32_t)p[0] << 8) | p[1];
        p += 2;
        len -= 2;
    }
    if (len)
        sum += (uint32_t)p[0] << 8;
    return sum;
}

static uint16_t csum_fold(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)(~sum & 0xffffu);
}

static size_t build_ipv4_udp(uint8_t *pkt, size_t cap, const uint8_t src[4], uint16_t sport,
                             const uint8_t dst[4], uint16_t dport,
                             const uint8_t *payload, size_t plen)
{
    size_t ulen = 8 + plen;
    size_t total = 20 + ulen;
    if (total > cap || total > 65535)
        return 0;
    memset(pkt, 0, 20);
    pkt[0] = 0x45;
    be16_wr(pkt + 2, (uint16_t)total);
    uint16_t id = (uint16_t)nk_rand32();
    be16_wr(pkt + 4, id);
    pkt[6] = 0x40; /* DF */
    pkt[8] = 64;   /* TTL */
    pkt[9] = 17;   /* UDP */
    memcpy(pkt + 12, src, 4);
    memcpy(pkt + 16, dst, 4);
    be16_wr(pkt + 10, csum_fold(csum_add(0, pkt, 20)));

    uint8_t *u = pkt + 20;
    be16_wr(u + 0, sport);
    be16_wr(u + 2, dport);
    be16_wr(u + 4, (uint16_t)ulen);
    be16_wr(u + 6, 0);
    if (plen)
        memcpy(u + 8, payload, plen);
    uint32_t sum = 17u + (uint32_t)ulen;
    sum = csum_add(sum, src, 4);
    sum = csum_add(sum, dst, 4);
    sum = csum_add(sum, u, ulen);
    uint16_t uc = csum_fold(sum);
    be16_wr(u + 6, uc ? uc : 0xffffu);
    return total;
}

static size_t build_ipv6_udp(uint8_t *pkt, size_t cap, const uint8_t src[16], uint16_t sport,
                             const uint8_t dst[16], uint16_t dport,
                             const uint8_t *payload, size_t plen)
{
    size_t ulen = 8 + plen;
    size_t total = 40 + ulen;
    if (total > cap || ulen > 65535)
        return 0;
    memset(pkt, 0, 40);
    pkt[0] = 0x60;
    be16_wr(pkt + 4, (uint16_t)ulen);
    pkt[6] = 17; /* UDP */
    pkt[7] = 64; /* Hop limit */
    memcpy(pkt + 8, src, 16);
    memcpy(pkt + 24, dst, 16);

    uint8_t *u = pkt + 40;
    be16_wr(u + 0, sport);
    be16_wr(u + 2, dport);
    be16_wr(u + 4, (uint16_t)ulen);
    be16_wr(u + 6, 0);
    if (plen)
        memcpy(u + 8, payload, plen);
    uint32_t sum = 17u + (uint32_t)ulen;
    sum = csum_add(sum, src, 16);
    sum = csum_add(sum, dst, 16);
    sum = csum_add(sum, u, ulen);
    uint16_t uc = csum_fold(sum);
    be16_wr(u + 6, uc ? uc : 0xffffu);
    return total;
}

/* ================================================================== */
/* WireGuard / AmneziaWG session & event loop                         */
/* ================================================================== */

typedef struct {
    int valid;
    uint32_t local_idx;
    uint32_t remote_idx;
    nk_aead_ctx *send_aead;
    nk_aead_ctx *recv_aead;
    uint64_t send_nonce;
    wg_replay replay;
    uint64_t created_ms;
} wg_keypair;

typedef struct {
    int active;
    int fd; /* local socketpair end */
    struct tcp_pcb *pcb;
    uint8_t tx_buf[WG_TCP_TX_CAP];
    size_t tx_pos, tx_len;
    int sock_eof;
    int connected;
    int closing;
    nk_wg *wg;
} wg_tcp_flow;

typedef struct {
    int active;
    int fd; /* local SOCK_DGRAM socketpair end */
    int is_v6;
    uint16_t local_port;
    uint8_t dst_ip[16];
    uint16_t dst_port;
    uint64_t last_ms;
} wg_udp_flow;

typedef struct {
    char host[256];
    int is_v6;
    uint8_t ip[16];
    uint64_t expire_ms;
} wg_dns_entry;

typedef struct {
    uint8_t data[WG_MAX_PKT_BUF];
    size_t len;
} wg_pend_pkt;

enum {
    WG_CMD_OPEN_TCP = 1,
    WG_CMD_OPEN_UDP = 2,
    WG_CMD_SEND_RAW = 3,
    WG_CMD_SET_RAW = 4
};

typedef struct wg_cmd {
    int type;
    int fd;
    int is_v6;
    uint8_t dst_ip[16];
    uint16_t dst_port;
    uint8_t *raw_pkt;
    size_t raw_len;
    nk_wg_raw_rx_fn raw_cb;
    void *raw_user;
    struct wg_cmd *next;
} wg_cmd;

struct nk_wg {
    /* Static WireGuard keys & precomputed values */
    uint8_t local_priv[32];
    uint8_t local_pub[32];
    uint8_t peer_pub[32];
    uint8_t psk[32];
    uint8_t static_static[32];
    uint8_t init_chain[32];
    uint8_t init_hash[32];
    uint8_t mac1_key[32];
    uint8_t cookie_key[32];

    /* Local tunnel addresses & config */
    int has_v4, has_v6;
    uint8_t local_v4[4];
    uint8_t local_v6[16];
    int has_dns;
    uint8_t dns_v4[4];
    int mtu;
    int persistent_keepalive_s;
    uint8_t reserved[3];
    int has_reserved;

    /* Peer endpoint */
    char peer_host[256];
    int peer_port;
    struct sockaddr_storage peer_sa;
    socklen_t peer_salen;
    int udp_fd;

    /* AmneziaWG parameters */
    int jc, jmin, jmax;
    int s1, s2, s3, s4;
    nk_u32_range h1, h2, h3, h4;
    cps_chain ipackets[5];
    uint8_t hpk[32];
    int has_hpk;
    nk_u32_range content_pad;
    nk_u32_range rekey_after_s;
    nk_u32_range rekey_timeout_s;
    nk_u32_range reject_after_s;
    nk_u32_range keepalive_s;
    nk_u32_range max_hs_attempts;
    int random_trailers;
    int disable_cookies;
    uint32_t udp_window;

    /* Handshake & keypair state (owned by wg_loop thread) */
    wg_tai64n tai;
    int hs_in_progress;
    uint32_t hs_local_idx;
    uint8_t hs_e_priv[32];
    uint8_t hs_chain[32];
    uint8_t hs_hash[32];
    uint8_t last_mac1[16];
    int has_last_mac1;
    uint8_t cookie[16];
    uint64_t cookie_set_ms;
    uint64_t last_hs_sent_ms;
    uint64_t last_tx_ms;
    uint64_t last_rx_ms;
    uint64_t last_data_rx_ms;
    int need_passive_ka;
    int hs_attempts;
    uint32_t cur_rekey_after_ms;
    uint32_t cur_rekey_timeout_ms;
    uint32_t cur_reject_after_ms;
    uint32_t cur_keepalive_ms;
    uint32_t cur_max_hs_attempts;

    wg_keypair kp_cur;
    wg_keypair kp_prev;

    /* Pending outbound IP packets waiting for handshake completion */
    wg_pend_pkt pend[WG_MAX_PEND_PKTS];
    size_t pend_head, pend_count;

    /* Raw L3 mode (TUN) vs lwIP mode (SOCKS/HTTP/TPROXY) */
    nk_wg_raw_rx_fn raw_rx;
    void *raw_rx_user;
    int lwip_active;
    struct netif nif;

    wg_tcp_flow tcp_flows[WG_MAX_TCP_FLOWS];
    wg_udp_flow udp_flows[WG_MAX_UDP_FLOWS];
    uint16_t next_udp_port;
    int max_conns;

    /* DNS cache (protected by dns_lock) */
    pthread_mutex_t dns_lock;
    wg_dns_entry dns_cache[WG_MAX_DNS_CACHE];

    /* Threading & command queue */
    int wake_pipe[2];
    pthread_mutex_t cmd_lock;
    wg_cmd *cmd_head, *cmd_tail;
    pthread_t tid;
    int thread_started;
    volatile int stop;
};

static void wg_keypair_clear(wg_keypair *kp)
{
    if (kp->send_aead)
        nk_aead_ctx_free(kp->send_aead);
    if (kp->recv_aead)
        nk_aead_ctx_free(kp->recv_aead);
    nk_memzero(kp, sizeof(*kp));
}

static void wg_refresh_timings(nk_wg *wg)
{
    wg->cur_rekey_after_ms = wg_range_pick(wg->rekey_after_s, 120u) * 1000u;
    wg->cur_rekey_timeout_ms = wg_range_pick(wg->rekey_timeout_s, 5u) * 1000u;
    wg->cur_reject_after_ms = wg_range_pick(wg->reject_after_s, 180u) * 1000u;
    wg->cur_keepalive_ms = wg_range_pick(wg->keepalive_s, 10u) * 1000u;
    wg->cur_max_hs_attempts = wg_range_pick(wg->max_hs_attempts, 18u);
}

static int wg_is_std_type(nk_u32_range r, uint32_t def)
{
    return (r.lo == 0 && r.hi == 0) || (r.lo == def && r.hi == def);
}

static void wg_put_type(const nk_wg *wg, uint8_t hdr[4], nk_u32_range r, uint32_t def)
{
    if (wg->has_reserved && wg_is_std_type(r, def)) {
        hdr[0] = (uint8_t)def;
        hdr[1] = wg->reserved[0];
        hdr[2] = wg->reserved[1];
        hdr[3] = wg->reserved[2];
    } else {
        le32_wr(hdr, wg_range_pick(r, def));
    }
}

static int wg_match_type(const nk_wg *wg, const uint8_t hdr[4], nk_u32_range r, uint32_t def)
{
    if (wg_is_std_type(r, def)) {
        /* Standard WireGuard: byte 0 is message type (bytes 1..3 may carry reserved bytes) */
        return hdr[0] == (uint8_t)def;
    }
    return wg_range_contains(r, le32_rd(hdr), def);
}

static void wg_udp_send(nk_wg *wg, const uint8_t *buf, size_t len)
{
    if (wg->udp_fd < 0 || !len)
        return;
    ssize_t n;
    do {
        n = sendto(wg->udp_fd, buf, len, NK_MSG_NOSIGNAL,
                   (const struct sockaddr *)&wg->peer_sa, wg->peer_salen);
    } while (n < 0 && errno == EINTR);
}

static void wg_send_initiation(nk_wg *wg)
{
    uint64_t now = wg_mono_ms();
    if (wg->hs_in_progress && now - wg->last_hs_sent_ms < wg->cur_rekey_timeout_ms)
        return;

    /* 1. Emit AWG v1.5 CPS signature packets I1..I5 */
    uint8_t tmp[WG_MAX_PKT_BUF];
    for (int i = 0; i < 5; i++) {
        if (wg->ipackets[i].nops > 0) {
            size_t clen = cps_emit(&wg->ipackets[i], tmp, sizeof(tmp));
            if (clen > 0)
                wg_udp_send(wg, tmp, clen);
        }
    }

    /* 2. Emit AWG v1 junk packets (Jc packets of [Jmin..Jmax] random bytes) */
    if (wg->jc > 0 && wg->jmax > 0) {
        int jlo = wg->jmin > 0 ? wg->jmin : 1;
        int jhi = wg->jmax >= jlo ? wg->jmax : jlo;
        if (jhi > 1400)
            jhi = 1400;
        if (jlo > jhi)
            jlo = jhi;
        for (int i = 0; i < wg->jc; i++) {
            int jlen = nk_range_rand(jlo, jhi);
            nk_rand_bytes(tmp, (size_t)jlen);
            wg_udp_send(wg, tmp, (size_t)jlen);
        }
    }

    /* 3. Build Noise_IKpsk2 Handshake Initiation (148 bytes) */
    uint8_t e_pub[32];
    if (nk_x25519_keypair(e_pub, wg->hs_e_priv) != 0)
        return;

    uint8_t chain[32], hash[32], ss[32], key[32];
    static const uint8_t zero12[12] = { 0 };
    b2s_hash2(hash, wg->init_hash, 32, wg->peer_pub, 32);
    b2s_hash2(hash, hash, 32, e_pub, 32);
    wg_kdf1(chain, wg->init_chain, e_pub, 32);

    if (nk_x25519_shared(ss, wg->hs_e_priv, wg->peer_pub) != 0)
        return;
    wg_kdf2(chain, key, chain, ss, 32);
    nk_memzero(ss, sizeof(ss));

    uint8_t enc_static[48];
    size_t elen = 0;
    if (nk_aead_seal(NK_AEAD_CHACHA20POLY1305, key, zero12, hash, 32,
                     wg->local_pub, 32, enc_static, &elen) != 0 || elen != 48) {
        nk_memzero(key, sizeof(key));
        return;
    }
    b2s_hash2(hash, hash, 32, enc_static, 48);

    wg_kdf2(chain, key, chain, wg->static_static, 32);
    uint8_t ts[12], enc_ts[28];
    wg_tai64n_next(&wg->tai, ts);
    if (nk_aead_seal(NK_AEAD_CHACHA20POLY1305, key, zero12, hash, 32,
                     ts, 12, enc_ts, &elen) != 0 || elen != 28) {
        nk_memzero(key, sizeof(key));
        return;
    }
    b2s_hash2(hash, hash, 32, enc_ts, 28);
    nk_memzero(key, sizeof(key));

    wg->hs_local_idx = nk_rand32();
    if (wg->hs_local_idx == 0)
        wg->hs_local_idx = 1;
    memcpy(wg->hs_chain, chain, 32);
    memcpy(wg->hs_hash, hash, 32);
    nk_memzero(chain, sizeof(chain));
    nk_memzero(hash, sizeof(hash));

    int pad = wg->s1 > 0 ? wg->s1 : 0;
    int trailer = 0;
    if (wg->random_trailers && pad + WG_INIT_SIZE < 500)
        trailer = nk_range_rand(0, 500 - (pad + WG_INIT_SIZE));
    if ((size_t)(pad + WG_INIT_SIZE + trailer) > sizeof(tmp))
        trailer = 0;

    if (pad > 0)
        nk_rand_bytes(tmp, (size_t)pad);

    uint8_t *msg = tmp + pad;
    wg_put_type(wg, msg, wg->h1, WG_MSG_INIT);
    le32_wr(msg + 4, wg->hs_local_idx);
    memcpy(msg + 8, e_pub, 32);
    memcpy(msg + 40, enc_static, 48);
    memcpy(msg + 88, enc_ts, 28);

    /* MAC1 */
    nk_blake2s(msg + 116, 16, msg, 116, wg->mac1_key, 32);
    memcpy(wg->last_mac1, msg + 116, 16);
    wg->has_last_mac1 = 1;

    /* MAC2 */
    if (!wg->disable_cookies && wg->cookie_set_ms > 0 && now - wg->cookie_set_ms < 120000ULL) {
        nk_blake2s(msg + 132, 16, msg, 132, wg->cookie, 16);
    } else {
        memset(msg + 132, 0, 16);
    }

    /* AWG v3 header protection XOR over full initiation message */
    if (wg->has_hpk && pad >= 12)
        nk_chacha20_xor(wg->hpk, tmp, 0, msg, msg, WG_INIT_SIZE);

    if (trailer > 0)
        nk_rand_bytes(msg + WG_INIT_SIZE, (size_t)trailer);

    wg->hs_in_progress = 1;
    wg->last_hs_sent_ms = now;
    wg->last_tx_ms = now;
    wg->hs_attempts++;
    wg_udp_send(wg, tmp, (size_t)(pad + WG_INIT_SIZE + trailer));
    NK_LOGD("wg: sent handshake initiation (idx=%u, s1=%d)", wg->hs_local_idx, pad);
}

static void wg_encrypt_and_send(nk_wg *wg, const uint8_t *plain, size_t plen)
{
    if (!wg->kp_cur.valid || !wg->kp_cur.send_aead)
        return;
    uint64_t now = wg_mono_ms();
    if (now - wg->kp_cur.created_ms >= wg->cur_reject_after_ms) {
        wg_keypair_clear(&wg->kp_cur);
        wg_send_initiation(wg);
        return;
    }

    int pad_pre = wg->s4 > 0 ? wg->s4 : 0;
    uint32_t win_sz = (uint32_t)(pad_pre + WG_MIN_TRANS_SIZE + plen);
    if (wg->udp_window < win_sz)
        wg->udp_window = win_sz;

    /* Calculate WireGuard / AWG v3 content padding */
    size_t content_pad = 0;
    if (wg->content_pad.hi > 0) {
        uint32_t add = wg_range_pick(wg->content_pad, 0);
        size_t pkt_sz = (size_t)pad_pre + WG_MIN_TRANS_SIZE + plen;
        if (wg->udp_window > pkt_sz) {
            size_t space = (size_t)wg->udp_window - pkt_sz;
            content_pad = add < space ? add : space;
        }
    } else if (wg->random_trailers) {
        size_t pkt_sz = (size_t)pad_pre + WG_MIN_TRANS_SIZE + plen;
        if (wg->udp_window > pkt_sz)
            content_pad = (size_t)nk_range_rand(0, (int)(wg->udp_window - pkt_sz));
    } else if (plen > 0) {
        size_t mtu = (size_t)(wg->mtu > 0 ? wg->mtu : 1408);
        size_t last = plen > mtu ? (plen % mtu) : plen;
        size_t padded = (last + 15u) & ~15u;
        if (padded > mtu)
            padded = mtu;
        content_pad = padded - last;
    }

    uint8_t pt[WG_MAX_PKT_BUF];
    uint8_t wire[WG_MAX_PKT_BUF];
    if (plen + content_pad > sizeof(pt) ||
        (size_t)pad_pre + WG_TRANS_HDR_SIZE + plen + content_pad + WG_TAG_SIZE > sizeof(wire))
        content_pad = 0;
    if (plen + content_pad > sizeof(pt) ||
        (size_t)pad_pre + WG_TRANS_HDR_SIZE + plen + content_pad + WG_TAG_SIZE > sizeof(wire))
        return;

    if (plen > 0)
        memcpy(pt, plain, plen);
    if (content_pad > 0)
        memset(pt + plen, 0, content_pad);

    if (pad_pre > 0)
        nk_rand_bytes(wire, (size_t)pad_pre);

    uint64_t nonce_val = wg->kp_cur.send_nonce++;
    uint8_t *hdr = wire + pad_pre;
    wg_put_type(wg, hdr, wg->h4, WG_MSG_TRANSPORT);
    le32_wr(hdr + 4, wg->kp_cur.remote_idx);
    le64_wr(hdr + 8, nonce_val);

    uint8_t nonce12[12];
    memset(nonce12, 0, 4);
    le64_wr(nonce12 + 4, nonce_val);

    size_t ctlen = 0;
    if (nk_aead_ctx_seal(wg->kp_cur.send_aead, nonce12, NULL, 0,
                         pt, plen + content_pad, hdr + WG_TRANS_HDR_SIZE, &ctlen) != 0)
        return;

    if (wg->has_hpk && pad_pre >= 12)
        nk_chacha20_xor(wg->hpk, wire, 0, hdr, hdr, WG_TRANS_HDR_SIZE);

    wg_udp_send(wg, wire, (size_t)pad_pre + WG_TRANS_HDR_SIZE + ctlen);
    wg->last_tx_ms = now;
    if (plen > 0)
        wg->need_passive_ka = 0;

    if (now - wg->kp_cur.created_ms >= wg->cur_rekey_after_ms && !wg->hs_in_progress)
        wg_send_initiation(wg);
}

static void wg_queue_or_send_ip(nk_wg *wg, const uint8_t *pkt, size_t len)
{
    if (!pkt || len == 0 || len > WG_MAX_PKT_BUF)
        return;
    if (wg->kp_cur.valid && wg_mono_ms() - wg->kp_cur.created_ms < wg->cur_reject_after_ms) {
        wg_encrypt_and_send(wg, pkt, len);
        return;
    }
    if (wg->pend_count < WG_MAX_PEND_PKTS) {
        size_t slot = (wg->pend_head + wg->pend_count) % WG_MAX_PEND_PKTS;
        memcpy(wg->pend[slot].data, pkt, len);
        wg->pend[slot].len = len;
        wg->pend_count++;
    }
    wg_send_initiation(wg);
}

static void wg_flush_pending(nk_wg *wg)
{
    while (wg->pend_count > 0 && wg->kp_cur.valid) {
        wg_pend_pkt *p = &wg->pend[wg->pend_head];
        wg_encrypt_and_send(wg, p->data, p->len);
        wg->pend_head = (wg->pend_head + 1) % WG_MAX_PEND_PKTS;
        wg->pend_count--;
    }
}

static void wg_handle_response(nk_wg *wg, const uint8_t *msg)
{
    if (!wg->hs_in_progress)
        return;
    uint32_t remote_idx = le32_rd(msg + 4);
    uint32_t local_idx = le32_rd(msg + 8);
    if (local_idx != wg->hs_local_idx)
        return;

    const uint8_t *re = msg + 12;
    const uint8_t *enc_empty = msg + 44;

    uint8_t hash[32], chain[32], ss[32], tau[32], key[32];
    static const uint8_t zero12[12] = { 0 };
    b2s_hash2(hash, wg->hs_hash, 32, re, 32);
    wg_kdf1(chain, wg->hs_chain, re, 32);

    if (nk_x25519_shared(ss, wg->hs_e_priv, re) != 0)
        return;
    wg_kdf1(chain, chain, ss, 32);

    if (nk_x25519_shared(ss, wg->local_priv, re) != 0)
        return;
    wg_kdf1(chain, chain, ss, 32);
    nk_memzero(ss, sizeof(ss));

    wg_kdf3(chain, tau, key, chain, wg->psk, 32);
    b2s_hash2(hash, hash, 32, tau, 32);
    nk_memzero(tau, sizeof(tau));

    uint8_t dummy[1];
    size_t outlen = 0;
    if (nk_aead_open(NK_AEAD_CHACHA20POLY1305, key, zero12, hash, 32,
                     enc_empty, 16, dummy, &outlen) != 0) {
        nk_memzero(key, sizeof(key));
        nk_memzero(chain, sizeof(chain));
        return;
    }
    nk_memzero(key, sizeof(key));

    uint8_t send_key[32], recv_key[32];
    wg_kdf2(send_key, recv_key, chain, NULL, 0);
    nk_memzero(chain, sizeof(chain));
    nk_memzero(hash, sizeof(hash));

    wg_keypair_clear(&wg->kp_prev);
    wg->kp_prev = wg->kp_cur;
    memset(&wg->kp_cur, 0, sizeof(wg->kp_cur));

    wg->kp_cur.local_idx = local_idx;
    wg->kp_cur.remote_idx = remote_idx;
    wg->kp_cur.send_aead = nk_aead_ctx_new(NK_AEAD_CHACHA20POLY1305, send_key);
    wg->kp_cur.recv_aead = nk_aead_ctx_new(NK_AEAD_CHACHA20POLY1305, recv_key);
    nk_memzero(send_key, sizeof(send_key));
    nk_memzero(recv_key, sizeof(recv_key));

    if (!wg->kp_cur.send_aead || !wg->kp_cur.recv_aead) {
        wg_keypair_clear(&wg->kp_cur);
        return;
    }
    wg->kp_cur.created_ms = wg_mono_ms();
    wg->kp_cur.valid = 1;
    wg->hs_in_progress = 0;
    wg->hs_attempts = 0;
    wg->last_rx_ms = wg->kp_cur.created_ms;
    wg_refresh_timings(wg);
    NK_LOGI("wg: handshake complete (local=%u remote=%u)", local_idx, remote_idx);

    /* Confirm session immediately with queued packets or a keepalive */
    if (wg->pend_count > 0)
        wg_flush_pending(wg);
    else
        wg_encrypt_and_send(wg, NULL, 0);
}

static void wg_handle_cookie(nk_wg *wg, const uint8_t *msg)
{
    if (!wg->has_last_mac1)
        return;
    uint32_t recv_idx = le32_rd(msg + 4);
    if (wg->hs_in_progress && recv_idx != wg->hs_local_idx)
        return;
    uint8_t dec[16];
    size_t dlen = 0;
    if (wg_xchacha20poly1305_open(wg->cookie_key, msg + 8, wg->last_mac1, 16,
                                  msg + 32, 32, dec, &dlen) != 0 || dlen != 16)
        return;
    memcpy(wg->cookie, dec, 16);
    wg->cookie_set_ms = wg_mono_ms();
    NK_LOGD("wg: received valid cookie reply");
}

/* Forward declarations for lwIP / UDP delivery */
static void wg_deliver_ip(nk_wg *wg, const uint8_t *pkt, size_t len);

static void wg_handle_udp_packet(nk_wg *wg, uint8_t *raw, size_t len)
{
    if (len < WG_MIN_TRANS_SIZE)
        return;

    uint8_t type_mask[4] = { 0, 0, 0, 0 };
    if (wg->has_hpk && len >= 12) {
        uint8_t z[4] = { 0, 0, 0, 0 };
        nk_chacha20_xor(wg->hpk, raw, 0, z, type_mask, 4);
    }

    uint32_t msg_type = 0;
    size_t msg_size = 0;
    size_t pad = 0;

    /* 1. Handshake Response (s2 + 92) */
    {
        size_t p2 = wg->s2 > 0 ? (size_t)wg->s2 : 0;
        if (len == p2 + WG_RESP_SIZE || (wg->random_trailers && len > p2 + WG_RESP_SIZE)) {
            uint8_t h[4];
            for (int i = 0; i < 4; i++)
                h[i] = raw[p2 + i] ^ type_mask[i];
            if (wg_match_type(wg, h, wg->h2, WG_MSG_RESP)) {
                msg_type = WG_MSG_RESP;
                msg_size = WG_RESP_SIZE;
                pad = p2;
            }
        }
    }

    /* 2. Cookie Reply (s3 + 64) */
    if (!msg_type) {
        size_t p3 = wg->s3 > 0 ? (size_t)wg->s3 : 0;
        if (len == p3 + WG_COOKIE_SIZE || (wg->random_trailers && len > p3 + WG_COOKIE_SIZE)) {
            uint8_t h[4];
            for (int i = 0; i < 4; i++)
                h[i] = raw[p3 + i] ^ type_mask[i];
            if (wg_match_type(wg, h, wg->h3, WG_MSG_COOKIE)) {
                msg_type = WG_MSG_COOKIE;
                msg_size = WG_COOKIE_SIZE;
                pad = p3;
            }
        }
    }

    /* 3. Transport Data (s4 + >=32) */
    if (!msg_type) {
        size_t p4 = wg->s4 > 0 ? (size_t)wg->s4 : 0;
        if (len >= p4 + WG_MIN_TRANS_SIZE) {
            uint8_t h[4];
            for (int i = 0; i < 4; i++)
                h[i] = raw[p4 + i] ^ type_mask[i];
            if (wg_match_type(wg, h, wg->h4, WG_MSG_TRANSPORT)) {
                msg_type = WG_MSG_TRANSPORT;
                msg_size = len - p4;
                pad = p4;
            } else if (p4 > 0 && wg_match_type(wg, raw, wg->h4, WG_MSG_TRANSPORT)) {
                /* Compatibility fallback when peer sends unpadded transport */
                msg_type = WG_MSG_TRANSPORT;
                msg_size = len;
                pad = 0;
            }
        }
    }

    if (!msg_type)
        return;

    uint8_t *msg = raw + pad;
    if (wg->has_hpk && pad >= 12) {
        size_t xor_len = (msg_type == WG_MSG_TRANSPORT) ? WG_TRANS_HDR_SIZE : msg_size;
        nk_chacha20_xor(wg->hpk, raw, 0, msg, msg, xor_len);
    }

    if (msg_type == WG_MSG_RESP) {
        wg_handle_response(wg, msg);
        return;
    }
    if (msg_type == WG_MSG_COOKIE) {
        wg_handle_cookie(wg, msg);
        return;
    }

    /* Transport Data */
    if (msg_size < WG_MIN_TRANS_SIZE)
        return;
    uint32_t recv_idx = le32_rd(msg + 4);
    uint64_t counter = le64_rd(msg + 8);
    wg_keypair *kp = NULL;
    if (wg->kp_cur.valid && wg->kp_cur.local_idx == recv_idx)
        kp = &wg->kp_cur;
    else if (wg->kp_prev.valid && wg->kp_prev.local_idx == recv_idx)
        kp = &wg->kp_prev;
    if (!kp || !kp->recv_aead)
        return;
    uint64_t now = wg_mono_ms();
    if (now - kp->created_ms >= wg->cur_reject_after_ms)
        return;

    uint8_t nonce12[12];
    memset(nonce12, 0, 4);
    le64_wr(nonce12 + 4, counter);

    uint8_t pt[WG_MAX_PKT_BUF];
    size_t ptlen = 0;
    size_t ctlen = msg_size - WG_TRANS_HDR_SIZE;
    if (ctlen > sizeof(pt) + WG_TAG_SIZE)
        return;
    if (nk_aead_ctx_open(kp->recv_aead, nonce12, NULL, 0,
                         msg + WG_TRANS_HDR_SIZE, ctlen, pt, &ptlen) != 0)
        return;
    if (!wg_replay_accept(&kp->replay, counter))
        return;

    wg->last_rx_ms = now;
    if (ptlen == 0)
        return; /* keepalive */

    /* Strip trailing WireGuard zero-padding using IP header length */
    uint8_t ver = pt[0] >> 4;
    size_t ip_len = 0;
    if (ver == 4 && ptlen >= 20) {
        ip_len = be16_rd(pt + 2);
        if (ip_len < 20 || ip_len > ptlen)
            return;
    } else if (ver == 6 && ptlen >= 40) {
        ip_len = 40u + be16_rd(pt + 4);
        if (ip_len < 40 || ip_len > ptlen)
            return;
    } else {
        return;
    }

    wg->last_data_rx_ms = now;
    wg->need_passive_ka = 1;
    wg_deliver_ip(wg, pt, ip_len);
}

/* ================================================================== */
/* lwIP netif ("wg") + TCP/UDP flow pumps (SOCKS/HTTP/TPROXY mode)    */
/* ================================================================== */

static err_t wg_netif_output_pbuf(struct netif *nif, struct pbuf *p)
{
    nk_wg *wg = (nk_wg *)nif->state;
    if (!wg || p->tot_len == 0 || p->tot_len > WG_MAX_PKT_BUF)
        return ERR_BUF;
    uint8_t flat[WG_MAX_PKT_BUF];
    if (pbuf_copy_partial(p, flat, p->tot_len, 0) != p->tot_len)
        return ERR_BUF;
    wg_queue_or_send_ip(wg, flat, p->tot_len);
    return ERR_OK;
}

static err_t wg_netif_out4(struct netif *nif, struct pbuf *p, const ip4_addr_t *dst)
{
    (void)dst;
    return wg_netif_output_pbuf(nif, p);
}

static err_t wg_netif_out6(struct netif *nif, struct pbuf *p, const ip6_addr_t *dst)
{
    (void)dst;
    return wg_netif_output_pbuf(nif, p);
}

static err_t wg_netif_init(struct netif *nif)
{
    nif->name[0] = 'w';
    nif->name[1] = 'g';
    nif->output = wg_netif_out4;
    nif->output_ip6 = wg_netif_out6;
    nif->flags = NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

static void wg_ensure_lwip(nk_wg *wg)
{
    if (wg->lwip_active || wg->raw_rx)
        return;
    nk_lwip_init_once();
    ip4_addr_t ip, mask, gw;
    IP4_ADDR(&ip, wg->local_v4[0], wg->local_v4[1], wg->local_v4[2], wg->local_v4[3]);
    IP4_ADDR(&mask, 0, 0, 0, 0);
    IP4_ADDR(&gw, wg->local_v4[0], wg->local_v4[1], wg->local_v4[2], wg->local_v4[3]);
    if (!netif_add(&wg->nif, &ip, &mask, &gw, wg, wg_netif_init, ip_input))
        return;
    wg->nif.mtu = (u16_t)(wg->mtu > 0 ? wg->mtu : 1408);
    if (wg->has_v6) {
        ip6_addr_t a6;
        memcpy(a6.addr, wg->local_v6, 16);
        ip6_addr_clear_zone(&a6);
        netif_ip6_addr_set(&wg->nif, 0, &a6);
        netif_ip6_addr_set_state(&wg->nif, 0, IP6_ADDR_PREFERRED);
    }
    netif_set_default(&wg->nif);
    netif_set_up(&wg->nif);
    wg->lwip_active = 1;
}

static void wg_tcp_flow_close(wg_tcp_flow *f, int abort_pcb)
{
    if (!f->active)
        return;
    if (f->pcb) {
        struct tcp_pcb *pcb = f->pcb;
        f->pcb = NULL;
        tcp_arg(pcb, NULL);
        tcp_recv(pcb, NULL);
        tcp_sent(pcb, NULL);
        tcp_err(pcb, NULL);
        if (abort_pcb) {
            tcp_abort(pcb);
        } else if (tcp_close(pcb) != ERR_OK) {
            tcp_abort(pcb);
        }
    }
    if (f->fd >= 0) {
        close(f->fd);
        f->fd = -1;
    }
    f->active = 0;
}

static void wg_tcp_flush_tx(wg_tcp_flow *f)
{
    if (!f->active || !f->pcb || !f->connected)
        return;
    while (f->tx_pos < f->tx_len) {
        u16_t avail = tcp_sndbuf(f->pcb);
        if (avail == 0)
            break;
        size_t rem = f->tx_len - f->tx_pos;
        u16_t chunk = (u16_t)(rem < avail ? rem : avail);
        err_t e = tcp_write(f->pcb, f->tx_buf + f->tx_pos, chunk, TCP_WRITE_FLAG_COPY);
        if (e == ERR_MEM)
            break;
        if (e != ERR_OK) {
            wg_tcp_flow_close(f, 1);
            return;
        }
        f->tx_pos += chunk;
    }
    if (f->tx_pos == f->tx_len)
        f->tx_pos = f->tx_len = 0;
    (void)tcp_output(f->pcb);
    if (f->sock_eof && f->tx_len == 0)
        wg_tcp_flow_close(f, 0);
}

static err_t wg_tcp_on_recv(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err)
{
    wg_tcp_flow *f = (wg_tcp_flow *)arg;
    if (!f || !f->active) {
        if (p)
            pbuf_free(p);
        return ERR_OK;
    }
    if (err != ERR_OK || !p) {
        if (p)
            pbuf_free(p);
        if (f->fd >= 0)
            shutdown(f->fd, SHUT_WR);
        wg_tcp_flow_close(f, 0);
        return ERR_OK;
    }
    for (struct pbuf *q = p; q; q = q->next) {
        if (q->len > 0 && nk_write_all(f->fd, q->payload, q->len) != 0) {
            pbuf_free(p);
            wg_tcp_flow_close(f, 1);
            return ERR_ABRT;
        }
    }
    tcp_recved(pcb, p->tot_len);
    pbuf_free(p);
    return ERR_OK;
}

static err_t wg_tcp_on_sent(void *arg, struct tcp_pcb *pcb, u16_t len)
{
    (void)pcb;
    (void)len;
    wg_tcp_flow *f = (wg_tcp_flow *)arg;
    if (f && f->active)
        wg_tcp_flush_tx(f);
    return ERR_OK;
}

static void wg_tcp_on_err(void *arg, err_t err)
{
    (void)err;
    wg_tcp_flow *f = (wg_tcp_flow *)arg;
    if (!f || !f->active)
        return;
    f->pcb = NULL; /* lwIP already freed pcb before calling err callback */
    if (f->fd >= 0) {
        close(f->fd);
        f->fd = -1;
    }
    f->active = 0;
}

static err_t wg_tcp_on_connected(void *arg, struct tcp_pcb *pcb, err_t err)
{
    (void)pcb;
    wg_tcp_flow *f = (wg_tcp_flow *)arg;
    if (!f || !f->active)
        return ERR_OK;
    if (err != ERR_OK) {
        wg_tcp_flow_close(f, 1);
        return ERR_ABRT;
    }
    f->connected = 1;
    wg_tcp_flush_tx(f);
    return ERR_OK;
}

static void wg_deliver_ip(nk_wg *wg, const uint8_t *pkt, size_t len)
{
    if (wg->raw_rx) {
        wg->raw_rx(wg->raw_rx_user, pkt, len);
        return;
    }

    uint8_t ver = pkt[0] >> 4;
    /* Demux UDP directly (LWIP_UDP == 0) */
    if (ver == 4 && len >= 28 && pkt[9] == 17) {
        size_t ihl = (size_t)(pkt[0] & 0x0fu) * 4u;
        if (ihl >= 20 && ihl + 8 <= len) {
            uint16_t dport = be16_rd(pkt + ihl + 2);
            size_t ulen = be16_rd(pkt + ihl + 4);
            if (ulen >= 8 && ihl + ulen <= len) {
                for (int i = 0; i < WG_MAX_UDP_FLOWS; i++) {
                    wg_udp_flow *uf = &wg->udp_flows[i];
                    if (uf->active && !uf->is_v6 && uf->local_port == dport) {
                        uf->last_ms = wg_mono_ms();
                        (void)send(uf->fd, pkt + ihl + 8, ulen - 8, NK_MSG_NOSIGNAL | MSG_DONTWAIT);
                        return;
                    }
                }
            }
        }
        return;
    }
    if (ver == 6 && len >= 48 && pkt[6] == 17) {
        uint16_t dport = be16_rd(pkt + 42);
        size_t ulen = be16_rd(pkt + 44);
        if (ulen >= 8 && 40 + ulen <= len) {
            for (int i = 0; i < WG_MAX_UDP_FLOWS; i++) {
                wg_udp_flow *uf = &wg->udp_flows[i];
                if (uf->active && uf->is_v6 && uf->local_port == dport) {
                    uf->last_ms = wg_mono_ms();
                    (void)send(uf->fd, pkt + 48, ulen - 8, NK_MSG_NOSIGNAL | MSG_DONTWAIT);
                    return;
                }
            }
        }
        return;
    }

    /* TCP -> feed to lwIP netif */
    if (wg->lwip_active && ((ver == 4 && pkt[9] == 6) || (ver == 6 && pkt[6] == 6))) {
        struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_POOL);
        if (!p)
            return;
        if (pbuf_take(p, pkt, (u16_t)len) != ERR_OK ||
            wg->nif.input(p, &wg->nif) != ERR_OK) {
            pbuf_free(p);
        }
    }
}

static void wg_exec_cmd(nk_wg *wg, wg_cmd *cmd)
{
    if (cmd->type == WG_CMD_SET_RAW) {
        wg->raw_rx = cmd->raw_cb;
        wg->raw_rx_user = cmd->raw_user;
        if (wg->lwip_active) {
            netif_remove(&wg->nif);
            wg->lwip_active = 0;
        }
        return;
    }
    if (cmd->type == WG_CMD_SEND_RAW) {
        wg_queue_or_send_ip(wg, cmd->raw_pkt, cmd->raw_len);
        free(cmd->raw_pkt);
        return;
    }
    if (cmd->type == WG_CMD_OPEN_UDP) {
        wg_udp_flow *slot = NULL;
        for (int i = 0; i < WG_MAX_UDP_FLOWS; i++) {
            if (!wg->udp_flows[i].active) {
                slot = &wg->udp_flows[i];
                break;
            }
        }
        if (!slot) {
            close(cmd->fd);
            return;
        }
        memset(slot, 0, sizeof(*slot));
        slot->active = 1;
        slot->fd = cmd->fd;
        slot->is_v6 = cmd->is_v6;
        memcpy(slot->dst_ip, cmd->dst_ip, 16);
        slot->dst_port = cmd->dst_port;
        slot->local_port = wg->next_udp_port++;
        if (wg->next_udp_port < 40000)
            wg->next_udp_port = 40000;
        slot->last_ms = wg_mono_ms();
        nk_set_nonblock(slot->fd, 1);
        return;
    }
    if (cmd->type == WG_CMD_OPEN_TCP) {
        wg_ensure_lwip(wg);
        wg_tcp_flow *slot = NULL;
        for (int i = 0; i < WG_MAX_TCP_FLOWS; i++) {
            if (!wg->tcp_flows[i].active) {
                slot = &wg->tcp_flows[i];
                break;
            }
        }
        if (!slot || !wg->lwip_active) {
            close(cmd->fd);
            return;
        }
        struct tcp_pcb *pcb = tcp_new_ip_type(cmd->is_v6 ? IPADDR_TYPE_V6 : IPADDR_TYPE_V4);
        if (!pcb) {
            close(cmd->fd);
            return;
        }
        ip_addr_t local, remote;
        memset(&local, 0, sizeof(local));
        memset(&remote, 0, sizeof(remote));
        if (cmd->is_v6) {
            IP_SET_TYPE_VAL(local, IPADDR_TYPE_V6);
            IP_SET_TYPE_VAL(remote, IPADDR_TYPE_V6);
            memcpy(ip_2_ip6(&local)->addr, wg->local_v6, 16);
            memcpy(ip_2_ip6(&remote)->addr, cmd->dst_ip, 16);
        } else {
            IP_SET_TYPE_VAL(local, IPADDR_TYPE_V4);
            IP_SET_TYPE_VAL(remote, IPADDR_TYPE_V4);
            memcpy(&ip_2_ip4(&local)->addr, wg->local_v4, 4);
            memcpy(&ip_2_ip4(&remote)->addr, cmd->dst_ip, 4);
        }
        if (tcp_bind(pcb, &local, 0) != ERR_OK) {
            tcp_abort(pcb);
            close(cmd->fd);
            return;
        }
        tcp_bind_netif(pcb, &wg->nif);
        memset(slot, 0, sizeof(*slot));
        slot->active = 1;
        slot->fd = cmd->fd;
        slot->pcb = pcb;
        slot->wg = wg;
        nk_set_nonblock(slot->fd, 1);

        tcp_arg(pcb, slot);
        tcp_recv(pcb, wg_tcp_on_recv);
        tcp_sent(pcb, wg_tcp_on_sent);
        tcp_err(pcb, wg_tcp_on_err);
        if (tcp_connect(pcb, &remote, cmd->dst_port, wg_tcp_on_connected) != ERR_OK) {
            wg_tcp_flow_close(slot, 1);
            return;
        }
    }
}

static void wg_drain_cmds(nk_wg *wg)
{
    uint8_t drain[64];
    while (read(wg->wake_pipe[0], drain, sizeof(drain)) > 0) {
    }
    for (;;) {
        pthread_mutex_lock(&wg->cmd_lock);
        wg_cmd *c = wg->cmd_head;
        if (c) {
            wg->cmd_head = c->next;
            if (!wg->cmd_head)
                wg->cmd_tail = NULL;
        }
        pthread_mutex_unlock(&wg->cmd_lock);
        if (!c)
            break;
        wg_exec_cmd(wg, c);
        free(c);
    }
}

static void wg_service_timers(nk_wg *wg, uint64_t now)
{
    if (wg->hs_in_progress) {
        if (now - wg->last_hs_sent_ms >= wg->cur_rekey_timeout_ms) {
            if ((uint32_t)wg->hs_attempts >= wg->cur_max_hs_attempts) {
                /* Drop stale queued packets after max attempts */
                wg->pend_count = 0;
                wg->hs_in_progress = 0;
                wg->hs_attempts = 0;
            } else {
                wg_send_initiation(wg);
            }
        }
    }

    if (wg->kp_cur.valid) {
        if (wg->need_passive_ka && now - wg->last_data_rx_ms >= wg->cur_keepalive_ms &&
            now - wg->last_tx_ms >= wg->cur_keepalive_ms) {
            wg_encrypt_and_send(wg, NULL, 0);
            wg->need_passive_ka = 0;
        }
        if (wg->persistent_keepalive_s > 0 &&
            now - wg->last_tx_ms >= (uint64_t)wg->persistent_keepalive_s * 1000ULL) {
            wg_encrypt_and_send(wg, NULL, 0);
        }
        if (now - wg->kp_cur.created_ms >= wg->cur_rekey_after_ms && !wg->hs_in_progress) {
            wg_send_initiation(wg);
        }
    }

    /* Reap idle UDP flows after 120s */
    for (int i = 0; i < WG_MAX_UDP_FLOWS; i++) {
        wg_udp_flow *uf = &wg->udp_flows[i];
        if (uf->active && now - uf->last_ms > 120000ULL) {
            close(uf->fd);
            uf->fd = -1;
            uf->active = 0;
        }
    }
}

static void *wg_loop_main(void *arg)
{
    nk_wg *wg = (nk_wg *)arg;
    uint8_t rx[WG_MAX_PKT_BUF];
    uint64_t last_lwip_ms = wg_mono_ms();

    /* Initiate handshake proactively if persistent_keepalive is configured */
    if (wg->persistent_keepalive_s > 0)
        wg_send_initiation(wg);

    while (!nk_is_stopped((const int *)&wg->stop)) {
        struct pollfd pf[2 + WG_MAX_TCP_FLOWS + WG_MAX_UDP_FLOWS];
        int map_kind[2 + WG_MAX_TCP_FLOWS + WG_MAX_UDP_FLOWS];
        int map_idx[2 + WG_MAX_TCP_FLOWS + WG_MAX_UDP_FLOWS];
        int nfds = 0;

        pf[nfds].fd = wg->udp_fd;
        pf[nfds].events = POLLIN;
        pf[nfds].revents = 0;
        map_kind[nfds++] = 0;

        pf[nfds].fd = wg->wake_pipe[0];
        pf[nfds].events = POLLIN;
        pf[nfds].revents = 0;
        map_kind[nfds++] = 1;

        for (int i = 0; i < WG_MAX_TCP_FLOWS; i++) {
            wg_tcp_flow *tf = &wg->tcp_flows[i];
            if (!tf->active || tf->fd < 0 || tf->sock_eof)
                continue;
            if (tf->tx_len < WG_TCP_TX_CAP) {
                pf[nfds].fd = tf->fd;
                pf[nfds].events = POLLIN;
                pf[nfds].revents = 0;
                map_kind[nfds] = 2;
                map_idx[nfds++] = i;
            }
        }
        for (int i = 0; i < WG_MAX_UDP_FLOWS; i++) {
            wg_udp_flow *uf = &wg->udp_flows[i];
            if (!uf->active || uf->fd < 0)
                continue;
            pf[nfds].fd = uf->fd;
            pf[nfds].events = POLLIN;
            pf[nfds].revents = 0;
            map_kind[nfds] = 3;
            map_idx[nfds++] = i;
        }

        int pr = poll(pf, (nfds_t)nfds, 25);
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr < 0)
            break;

        if (pf[1].revents & POLLIN)
            wg_drain_cmds(wg);

        if (pf[0].revents & POLLIN) {
            for (int b = 0; b < 64; b++) {
                struct sockaddr_storage from;
                socklen_t flen = sizeof(from);
                ssize_t n = recvfrom(wg->udp_fd, rx, sizeof(rx), MSG_DONTWAIT,
                                     (struct sockaddr *)&from, &flen);
                if (n <= 0)
                    break;
                wg_handle_udp_packet(wg, rx, (size_t)n);
            }
        }

        for (int k = 2; k < nfds; k++) {
            if (!pf[k].revents)
                continue;
            if (map_kind[k] == 2) {
                wg_tcp_flow *tf = &wg->tcp_flows[map_idx[k]];
                if (!tf->active)
                    continue;
                size_t room = WG_TCP_TX_CAP - tf->tx_len;
                if (room > 0) {
                    ssize_t n = recv(tf->fd, tf->tx_buf + tf->tx_len, room, MSG_DONTWAIT);
                    if (n > 0) {
                        tf->tx_len += (size_t)n;
                        wg_tcp_flush_tx(tf);
                    } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                        tf->sock_eof = 1;
                        wg_tcp_flush_tx(tf);
                    }
                }
            } else if (map_kind[k] == 3) {
                wg_udp_flow *uf = &wg->udp_flows[map_idx[k]];
                if (!uf->active)
                    continue;
                uint8_t dgram[1500];
                ssize_t n = recv(uf->fd, dgram, sizeof(dgram), MSG_DONTWAIT);
                if (n > 0) {
                    uint8_t ip_pkt[WG_MAX_PKT_BUF];
                    size_t plen = uf->is_v6
                                      ? build_ipv6_udp(ip_pkt, sizeof(ip_pkt), wg->local_v6,
                                                       uf->local_port, uf->dst_ip, uf->dst_port,
                                                       dgram, (size_t)n)
                                      : build_ipv4_udp(ip_pkt, sizeof(ip_pkt), wg->local_v4,
                                                       uf->local_port, uf->dst_ip, uf->dst_port,
                                                       dgram, (size_t)n);
                    if (plen > 0) {
                        uf->last_ms = wg_mono_ms();
                        wg_queue_or_send_ip(wg, ip_pkt, plen);
                    }
                } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    close(uf->fd);
                    uf->fd = -1;
                    uf->active = 0;
                }
            }
        }

        uint64_t now = wg_mono_ms();
        if (wg->lwip_active && now - last_lwip_ms >= 25ULL) {
            sys_check_timeouts();
            last_lwip_ms = now;
        }
        wg_service_timers(wg, now);
    }

    for (int i = 0; i < WG_MAX_TCP_FLOWS; i++)
        wg_tcp_flow_close(&wg->tcp_flows[i], 1);
    for (int i = 0; i < WG_MAX_UDP_FLOWS; i++) {
        if (wg->udp_flows[i].active) {
            close(wg->udp_flows[i].fd);
            wg->udp_flows[i].active = 0;
        }
    }
    if (wg->lwip_active) {
        netif_remove(&wg->nif);
        wg->lwip_active = 0;
    }
    return NULL;
}

static int wg_post_cmd(nk_wg *wg, wg_cmd *c)
{
    pthread_mutex_lock(&wg->cmd_lock);
    c->next = NULL;
    if (wg->cmd_tail)
        wg->cmd_tail->next = c;
    else
        wg->cmd_head = c;
    wg->cmd_tail = c;
    pthread_mutex_unlock(&wg->cmd_lock);
    uint8_t b = 1;
    ssize_t ignored = write(wg->wake_pipe[1], &b, 1);
    (void)ignored;
    return 0;
}

/* ================================================================== */
/* In-tunnel DNS A/AAAA resolver (prevents DNS leaks in SOCKS mode)   */
/* ================================================================== */

static int wg_dns_resolve_tunnel(nk_wg *wg, const char *host, int *is_v6, uint8_t ip_out[16])
{
    if (!wg->has_dns)
        return -1;
    uint64_t now = wg_mono_ms();
    pthread_mutex_lock(&wg->dns_lock);
    for (int i = 0; i < WG_MAX_DNS_CACHE; i++) {
        if (wg->dns_cache[i].expire_ms > now && !strcasecmp(wg->dns_cache[i].host, host)) {
            *is_v6 = wg->dns_cache[i].is_v6;
            memcpy(ip_out, wg->dns_cache[i].ip, 16);
            pthread_mutex_unlock(&wg->dns_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&wg->dns_lock);

    /* Build compact DNS query (A record) */
    uint8_t q[512];
    size_t o = 0;
    uint16_t txid = (uint16_t)nk_rand32();
    be16_wr(q + 0, txid);
    be16_wr(q + 2, 0x0100); /* RD=1 */
    be16_wr(q + 4, 1);
    be16_wr(q + 6, 0);
    be16_wr(q + 8, 0);
    be16_wr(q + 10, 0);
    o = 12;
    const char *p = host;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen == 0 || llen > 63 || o + 1 + llen + 5 >= sizeof(q))
            return -1;
        q[o++] = (uint8_t)llen;
        memcpy(q + o, p, llen);
        o += llen;
        p = dot ? dot + 1 : p + llen;
    }
    q[o++] = 0;
    be16_wr(q + o, 1); /* QTYPE=A */
    o += 2;
    be16_wr(q + o, 1); /* QCLASS=IN */
    o += 2;

    int sp[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) != 0)
        return -1;
    wg_cmd *cmd = (wg_cmd *)calloc(1, sizeof(*cmd));
    if (!cmd) {
        close(sp[0]);
        close(sp[1]);
        return -1;
    }
    cmd->type = WG_CMD_OPEN_UDP;
    cmd->fd = sp[1];
    cmd->is_v6 = 0;
    memcpy(cmd->dst_ip, wg->dns_v4, 4);
    cmd->dst_port = 53;
    wg_post_cmd(wg, cmd);

    int ok = -1;
    for (int attempt = 0; attempt < 2 && ok != 0; attempt++) {
        (void)send(sp[0], q, o, NK_MSG_NOSIGNAL);
        struct pollfd pf = { sp[0], POLLIN, 0 };
        if (poll(&pf, 1, 1500) <= 0)
            continue;
        uint8_t resp[512];
        ssize_t n = recv(sp[0], resp, sizeof(resp), 0);
        if (n < 12 || be16_rd(resp) != txid)
            continue;
        uint16_t qd = be16_rd(resp + 4);
        uint16_t an = be16_rd(resp + 6);
        size_t pos = 12;
        for (uint16_t i = 0; i < qd && pos < (size_t)n; i++) {
            while (pos < (size_t)n && resp[pos] != 0) {
                if ((resp[pos] & 0xc0) == 0xc0) {
                    pos += 2;
                    goto qname_done;
                }
                pos += 1u + resp[pos];
            }
            pos++;
        qname_done:
            pos += 4;
        }
        for (uint16_t i = 0; i < an && pos + 12 <= (size_t)n; i++) {
            while (pos < (size_t)n && resp[pos] != 0) {
                if ((resp[pos] & 0xc0) == 0xc0) {
                    pos += 2;
                    goto aname_done;
                }
                pos += 1u + resp[pos];
            }
            pos++;
        aname_done:
            if (pos + 10 > (size_t)n)
                break;
            uint16_t rtype = be16_rd(resp + pos);
            uint16_t rdlen = be16_rd(resp + pos + 8);
            pos += 10;
            if (pos + rdlen > (size_t)n)
                break;
            if (rtype == 1 && rdlen == 4) {
                *is_v6 = 0;
                memset(ip_out, 0, 16);
                memcpy(ip_out, resp + pos, 4);
                ok = 0;
                break;
            }
            pos += rdlen;
        }
    }
    close(sp[0]);

    if (ok == 0) {
        pthread_mutex_lock(&wg->dns_lock);
        int slot = 0;
        for (int i = 0; i < WG_MAX_DNS_CACHE; i++) {
            if (wg->dns_cache[i].expire_ms <= now) {
                slot = i;
                break;
            }
            if (wg->dns_cache[i].expire_ms < wg->dns_cache[slot].expire_ms)
                slot = i;
        }
        snprintf(wg->dns_cache[slot].host, sizeof(wg->dns_cache[slot].host), "%s", host);
        wg->dns_cache[slot].is_v6 = *is_v6;
        memcpy(wg->dns_cache[slot].ip, ip_out, 16);
        wg->dns_cache[slot].expire_ms = wg_mono_ms() + 60000ULL;
        pthread_mutex_unlock(&wg->dns_lock);
    }
    return ok;
}

static int wg_resolve_target(nk_wg *wg, const char *host, int *is_v6, uint8_t ip_out[16])
{
    memset(ip_out, 0, 16);
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1) {
        *is_v6 = 0;
        memcpy(ip_out, &a4, 4);
        return 0;
    }
    if (inet_pton(AF_INET6, host, &a6) == 1) {
        if (!wg->has_v6)
            return -1;
        *is_v6 = 1;
        memcpy(ip_out, &a6, 16);
        return 0;
    }
    if (wg_dns_resolve_tunnel(wg, host, is_v6, ip_out) == 0)
        return 0;

    /* Fallback to system resolver */
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = wg->has_v6 ? AF_UNSPEC : AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res)
        return -1;
    int rc = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET && wg->has_v4) {
            *is_v6 = 0;
            memcpy(ip_out, &((struct sockaddr_in *)ai->ai_addr)->sin_addr, 4);
            rc = 0;
            break;
        }
        if (ai->ai_family == AF_INET6 && wg->has_v6) {
            *is_v6 = 1;
            memcpy(ip_out, &((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr, 16);
            rc = 0;
            break;
        }
    }
    freeaddrinfo(res);
    return rc;
}

/* ================================================================== */
/* Public WireGuard / AmneziaWG API                                   */
/* ================================================================== */

static int parse_ip_prefix(const char *s, int *is_v6, uint8_t out[16])
{
    if (!s || !*s)
        return -1;
    char buf[64];
    const char *sl = strchr(s, '/');
    size_t n = sl ? (size_t)(sl - s) : strlen(s);
    if (n == 0 || n >= sizeof(buf))
        return -1;
    memcpy(buf, s, n);
    buf[n] = '\0';
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, buf, &a4) == 1) {
        *is_v6 = 0;
        memcpy(out, &a4, 4);
        return 0;
    }
    if (inet_pton(AF_INET6, buf, &a6) == 1) {
        *is_v6 = 1;
        memcpy(out, &a6, 16);
        return 0;
    }
    return -1;
}

int nk_wg_validate(const nk_outbound *ob, char *err, size_t errlen)
{
    if (!ob || !ob->addr || !*ob->addr || ob->port < 1 || ob->port > 65535 ||
        !ob->wg_privkey || !ob->wg_pubkey) {
        snprintf(err, errlen, "wireguard: missing endpoint, private_key, or peer public_key");
        return -1;
    }
    uint8_t priv[32], pub[32], psk[32], shared[32];
    if (nk_wg_parse_key(ob->wg_privkey, priv) != 0) {
        snprintf(err, errlen, "wireguard: invalid private key");
        return -1;
    }
    priv[0] &= 248;
    priv[31] = (uint8_t)((priv[31] & 127) | 64);
    if (nk_wg_parse_key(ob->wg_pubkey, pub) != 0) {
        nk_memzero(priv, sizeof(priv));
        snprintf(err, errlen, "wireguard: invalid peer public key");
        return -1;
    }
    if (ob->wg_psk && *ob->wg_psk && nk_wg_parse_key(ob->wg_psk, psk) != 0) {
        nk_memzero(priv, sizeof(priv));
        snprintf(err, errlen, "wireguard: invalid preshared key");
        return -1;
    }
    int rc = nk_x25519_shared(shared, priv, pub);
    nk_memzero(priv, sizeof(priv));
    nk_memzero(psk, sizeof(psk));
    nk_memzero(shared, sizeof(shared));
    if (rc != 0) {
        snprintf(err, errlen, "wireguard: invalid peer public key (low-order)");
        return -1;
    }
    return 0;
}

nk_wg *nk_wg_new(const nk_outbound *ob, int max_conns, char *err, size_t errlen)
{
    if (!ob || !ob->addr || !*ob->addr || ob->port < 1 || ob->port > 65535 ||
        !ob->wg_privkey || !ob->wg_pubkey) {
        snprintf(err, errlen, "wireguard: missing endpoint, private_key, or peer public_key");
        return NULL;
    }
    nk_wg *wg = (nk_wg *)calloc(1, sizeof(*wg));
    if (!wg) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    wg->udp_fd = -1;
    wg->wake_pipe[0] = wg->wake_pipe[1] = -1;
    wg->next_udp_port = 40000;
    wg->max_conns = max_conns > 0 ? max_conns : 64;
    pthread_mutex_init(&wg->cmd_lock, NULL);
    pthread_mutex_init(&wg->dns_lock, NULL);

    if (nk_wg_parse_key(ob->wg_privkey, wg->local_priv) != 0) {
        snprintf(err, errlen, "wireguard: invalid private key");
        nk_wg_free(wg);
        return NULL;
    }
    /* Clamp private key per X25519 / WireGuard spec */
    wg->local_priv[0] &= 248;
    wg->local_priv[31] = (uint8_t)((wg->local_priv[31] & 127) | 64);
    nk_x25519_base(wg->local_pub, wg->local_priv);

    if (nk_wg_parse_key(ob->wg_pubkey, wg->peer_pub) != 0) {
        snprintf(err, errlen, "wireguard: invalid peer public key");
        nk_wg_free(wg);
        return NULL;
    }
    if (ob->wg_psk && *ob->wg_psk) {
        if (nk_wg_parse_key(ob->wg_psk, wg->psk) != 0) {
            snprintf(err, errlen, "wireguard: invalid preshared key");
            nk_wg_free(wg);
            return NULL;
        }
    }
    if (nk_x25519_shared(wg->static_static, wg->local_priv, wg->peer_pub) != 0) {
        snprintf(err, errlen, "wireguard: invalid peer public key (low-order)");
        nk_wg_free(wg);
        return NULL;
    }

    /* Precompute Noise_IKpsk2 initial chain/hash and MAC/cookie keys */
    nk_blake2s(wg->init_chain, 32, WG_CONSTRUCTION, sizeof(WG_CONSTRUCTION) - 1, NULL, 0);
    b2s_hash2(wg->init_hash, wg->init_chain, 32, WG_IDENTIFIER, sizeof(WG_IDENTIFIER) - 1);
    b2s_hash2(wg->mac1_key, WG_LABEL_MAC1, sizeof(WG_LABEL_MAC1) - 1, wg->peer_pub, 32);
    b2s_hash2(wg->cookie_key, WG_LABEL_COOKIE, sizeof(WG_LABEL_COOKIE) - 1, wg->peer_pub, 32);

    /* Local tunnel IPv4 / IPv6 */
    if (ob->wg_local_v4 && *ob->wg_local_v4) {
        int v6 = 0;
        uint8_t ip[16];
        if (parse_ip_prefix(ob->wg_local_v4, &v6, ip) == 0 && !v6) {
            memcpy(wg->local_v4, ip, 4);
            wg->has_v4 = 1;
        }
    }
    if (ob->wg_local_v6 && *ob->wg_local_v6) {
        int v6 = 0;
        uint8_t ip[16];
        if (parse_ip_prefix(ob->wg_local_v6, &v6, ip) == 0 && v6) {
            memcpy(wg->local_v6, ip, 16);
            wg->has_v6 = 1;
        }
    }
    if (!wg->has_v4 && !wg->has_v6) {
        /* Default Cloudflare WARP / bogon local IPv4 */
        wg->local_v4[0] = 172;
        wg->local_v4[1] = 16;
        wg->local_v4[2] = 0;
        wg->local_v4[3] = 2;
        wg->has_v4 = 1;
    }

    if (ob->wg_dns && *ob->wg_dns) {
        int v6 = 0;
        uint8_t ip[16];
        if (parse_ip_prefix(ob->wg_dns, &v6, ip) == 0 && !v6) {
            memcpy(wg->dns_v4, ip, 4);
            wg->has_dns = 1;
        }
    } else if (wg->has_v4) {
        /* Default in-tunnel DNS 1.1.1.1 */
        wg->dns_v4[0] = 1;
        wg->dns_v4[1] = 1;
        wg->dns_v4[2] = 1;
        wg->dns_v4[3] = 1;
        wg->has_dns = 1;
    }

    wg->mtu = ob->wg_mtu > 0 ? ob->wg_mtu : 1280;
    if (wg->mtu < 1200)
        wg->mtu = 1200;
    if (wg->mtu > 1420)
        wg->mtu = 1420;
    wg->persistent_keepalive_s = ob->wg_keepalive;
    wg->has_reserved = ob->wg_has_reserved;
    memcpy(wg->reserved, ob->wg_reserved, 3);

    /* Copy AmneziaWG options */
    wg->jc = ob->awg.jc;
    wg->jmin = ob->awg.jmin;
    wg->jmax = ob->awg.jmax;
    wg->s1 = ob->awg.s1;
    wg->s2 = ob->awg.s2;
    wg->s3 = ob->awg.s3;
    wg->s4 = ob->awg.s4;
    wg->h1 = ob->awg.h1;
    wg->h2 = ob->awg.h2;
    wg->h3 = ob->awg.h3;
    wg->h4 = ob->awg.h4;
    wg->content_pad = ob->awg.content_pad;
    wg->rekey_after_s = ob->awg.rekey_after_s;
    wg->rekey_timeout_s = ob->awg.rekey_timeout_s;
    wg->reject_after_s = ob->awg.reject_after_s;
    wg->keepalive_s = ob->awg.keepalive_s;
    wg->max_hs_attempts = ob->awg.max_hs_attempts;
    wg->random_trailers = ob->awg.random_trailers;
    wg->disable_cookies = ob->awg.disable_cookies;
    wg->udp_window = 500;
    wg_refresh_timings(wg);

    if (ob->awg.header_protection_key && *ob->awg.header_protection_key) {
        if (nk_wg_parse_key(ob->awg.header_protection_key, wg->hpk) != 0) {
            snprintf(err, errlen, "amneziawg: invalid header_protection_key");
            nk_wg_free(wg);
            return NULL;
        }
        wg->has_hpk = 1;
    }
    for (int i = 0; i < 5; i++) {
        if (ob->awg.i_spec[i] && *ob->awg.i_spec[i]) {
            if (cps_compile(ob->awg.i_spec[i], &wg->ipackets[i]) != 0) {
                snprintf(err, errlen, "amneziawg: invalid CPS spec in i%d", i + 1);
                nk_wg_free(wg);
                return NULL;
            }
        }
    }

    /* Resolve peer endpoint & create UDP socket */
    snprintf(wg->peer_host, sizeof(wg->peer_host), "%s", ob->addr);
    wg->peer_port = ob->port;
    char port_s[16];
    snprintf(port_s, sizeof(port_s), "%d", ob->port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(ob->addr, port_s, &hints, &res) != 0 || !res) {
        snprintf(err, errlen, "wireguard: resolve %s:%d failed", ob->addr, ob->port);
        nk_wg_free(wg);
        return NULL;
    }
    memcpy(&wg->peer_sa, res->ai_addr, res->ai_addrlen);
    wg->peer_salen = (socklen_t)res->ai_addrlen;
    wg->udp_fd = socket(res->ai_family, SOCK_DGRAM, 0);
    freeaddrinfo(res);
    if (wg->udp_fd < 0) {
        snprintf(err, errlen, "wireguard: udp socket: %s", strerror(errno));
        nk_wg_free(wg);
        return NULL;
    }
    if (nk_protect_fd(wg->udp_fd) != 0) {
        snprintf(err, errlen, "wireguard: protect udp socket failed");
        nk_wg_free(wg);
        return NULL;
    }
    nk_set_nonblock(wg->udp_fd, 1);

    if (pipe(wg->wake_pipe) != 0) {
        snprintf(err, errlen, "wireguard: pipe: %s", strerror(errno));
        nk_wg_free(wg);
        return NULL;
    }
    nk_set_nonblock(wg->wake_pipe[0], 1);
    nk_set_nonblock(wg->wake_pipe[1], 1);

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    if (pthread_create(&wg->tid, &attr, wg_loop_main, wg) != 0) {
        pthread_attr_destroy(&attr);
        snprintf(err, errlen, "wireguard: failed to start worker thread");
        nk_wg_free(wg);
        return NULL;
    }
    pthread_attr_destroy(&attr);
    wg->thread_started = 1;
    return wg;
}

int nk_wg_open(nk_wg *wg, const char *host, int port, int udp)
{
    if (!wg || !host || !*host || port < 1 || port > 65535)
        return -1;
    int is_v6 = 0;
    uint8_t ip[16];
    if (wg_resolve_target(wg, host, &is_v6, ip) != 0) {
        NK_LOGW("wg: resolve %s failed", host);
        return -1;
    }
    int sp[2];
    if (socketpair(AF_UNIX, udp ? SOCK_DGRAM : SOCK_STREAM, 0, sp) != 0)
        return -1;
    wg_cmd *cmd = (wg_cmd *)calloc(1, sizeof(*cmd));
    if (!cmd) {
        close(sp[0]);
        close(sp[1]);
        return -1;
    }
    cmd->type = udp ? WG_CMD_OPEN_UDP : WG_CMD_OPEN_TCP;
    cmd->fd = sp[1];
    cmd->is_v6 = is_v6;
    memcpy(cmd->dst_ip, ip, 16);
    cmd->dst_port = (uint16_t)port;
    wg_post_cmd(wg, cmd);
    return sp[0];
}

int nk_wg_set_raw_rx(nk_wg *wg, nk_wg_raw_rx_fn cb, void *user)
{
    if (!wg)
        return -1;
    wg_cmd *cmd = (wg_cmd *)calloc(1, sizeof(*cmd));
    if (!cmd)
        return -1;
    cmd->type = WG_CMD_SET_RAW;
    cmd->raw_cb = cb;
    cmd->raw_user = user;
    return wg_post_cmd(wg, cmd);
}

int nk_wg_send_ip(nk_wg *wg, const uint8_t *pkt, size_t len)
{
    if (!wg || !pkt || len == 0 || len > WG_MAX_PKT_BUF)
        return -1;
    wg_cmd *cmd = (wg_cmd *)calloc(1, sizeof(*cmd));
    uint8_t *copy = (uint8_t *)malloc(len);
    if (!cmd || !copy) {
        free(cmd);
        free(copy);
        return -1;
    }
    memcpy(copy, pkt, len);
    cmd->type = WG_CMD_SEND_RAW;
    cmd->raw_pkt = copy;
    cmd->raw_len = len;
    return wg_post_cmd(wg, cmd);
}

int nk_wg_local_ipv4(const nk_wg *wg, uint8_t out[4])
{
    if (!wg || !wg->has_v4)
        return -1;
    memcpy(out, wg->local_v4, 4);
    return 0;
}

int nk_wg_local_ipv6(const nk_wg *wg, uint8_t out[16])
{
    if (!wg || !wg->has_v6)
        return -1;
    memcpy(out, wg->local_v6, 16);
    return 0;
}

int nk_wg_mtu(const nk_wg *wg)
{
    return wg ? wg->mtu : 1280;
}

void nk_wg_stop(nk_wg *wg)
{
    if (!wg)
        return;
    nk_set_stopped((int *)&wg->stop);
    if (wg->wake_pipe[1] >= 0) {
        uint8_t b = 1;
        ssize_t ignored = write(wg->wake_pipe[1], &b, 1);
        (void)ignored;
    }
}

void nk_wg_free(nk_wg *wg)
{
    if (!wg)
        return;
    nk_wg_stop(wg);
    if (wg->thread_started)
        pthread_join(wg->tid, NULL);

    wg_cmd *c = wg->cmd_head;
    while (c) {
        wg_cmd *next = c->next;
        if (c->type == WG_CMD_OPEN_TCP || c->type == WG_CMD_OPEN_UDP)
            close(c->fd);
        else if (c->type == WG_CMD_SEND_RAW)
            free(c->raw_pkt);
        free(c);
        c = next;
    }

    wg_keypair_clear(&wg->kp_cur);
    wg_keypair_clear(&wg->kp_prev);
    for (int i = 0; i < 5; i++)
        cps_free(&wg->ipackets[i]);
    if (wg->udp_fd >= 0)
        close(wg->udp_fd);
    if (wg->wake_pipe[0] >= 0)
        close(wg->wake_pipe[0]);
    if (wg->wake_pipe[1] >= 0)
        close(wg->wake_pipe[1]);
    pthread_mutex_destroy(&wg->cmd_lock);
    pthread_mutex_destroy(&wg->dns_lock);
    nk_memzero(wg->local_priv, sizeof(wg->local_priv));
    nk_memzero(wg->psk, sizeof(wg->psk));
    nk_memzero(wg->static_static, sizeof(wg->static_static));
    nk_memzero(wg->hpk, sizeof(wg->hpk));
    free(wg);
}

/* ================================================================== */
/* Self-test: RFC 7693 BLAKE2s + AWG v3 Noise_IKpsk2 + transport      */
/* ================================================================== */

int nk_wg_test_self_check(void)
{
    /* 1. BLAKE2s-256("abc") RFC 7693 test vector */
    static const uint8_t b2s_abc[32] = {
        0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2,
        0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb, 0x45, 0x2f,
        0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29,
        0x4d, 0x99, 0x9b, 0x4c, 0x86, 0x67, 0x59, 0x82
    };
    uint8_t digest[32];
    nk_blake2s(digest, 32, "abc", 3, NULL, 0);
    if (memcmp(digest, b2s_abc, 32) != 0)
        return -1;

    /* 2. Replay window checks */
    wg_replay rp;
    memset(&rp, 0, sizeof(rp));
    if (!wg_replay_accept(&rp, 0) || wg_replay_accept(&rp, 0))
        return -2;
    if (!wg_replay_accept(&rp, 100) || !wg_replay_accept(&rp, 50) || wg_replay_accept(&rp, 50))
        return -3;
    if (!wg_replay_accept(&rp, 5000) || wg_replay_accept(&rp, 100))
        return -4;

    /* 3. CPS tag engine (<b>, <c>, <t>, <r>, <rc>, <rd>) */
    cps_chain cc;
    if (cps_compile("<b 0xc700000001><c><t><r 8><rc 6><rd 4>", &cc) != 0)
        return -5;
    uint8_t out[64];
    size_t clen = cps_emit(&cc, out, sizeof(out));
    cps_free(&cc);
    if (clen != 5 + 4 + 4 + 8 + 6 + 4 || out[0] != 0xc7 || out[4] != 0x01)
        return -6;
    for (int i = 0; i < 6; i++) {
        uint8_t ch = out[5 + 4 + 4 + 8 + i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')))
            return -7;
    }
    for (int i = 0; i < 4; i++) {
        uint8_t ch = out[5 + 4 + 4 + 8 + 6 + i];
        if (ch < '0' || ch > '9')
            return -8;
    }

    /* 4. Full Noise_IKpsk2 + AWG v3 (S1/S2/S4, H1/H2/H4 ranges, header_protection_key) */
    uint8_t c_priv[32], c_pub[32], s_priv[32], s_pub[32], psk[32], hpk[32];
    nk_x25519_keypair(c_pub, c_priv);
    nk_x25519_keypair(s_pub, s_priv);
    nk_rand_bytes(psk, 32);
    nk_rand_bytes(hpk, 32);

    /* Simulate responder consuming initiator's handshake initiation & replying */
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) != 0)
        return -9;

    nk_wg *wg = (nk_wg *)calloc(1, sizeof(*wg));
    if (!wg) {
        close(sp[0]);
        close(sp[1]);
        return -10;
    }
    memcpy(wg->local_priv, c_priv, 32);
    memcpy(wg->local_pub, c_pub, 32);
    memcpy(wg->peer_pub, s_pub, 32);
    memcpy(wg->psk, psk, 32);
    nk_x25519_shared(wg->static_static, c_priv, s_pub);
    nk_blake2s(wg->init_chain, 32, WG_CONSTRUCTION, sizeof(WG_CONSTRUCTION) - 1, NULL, 0);
    b2s_hash2(wg->init_hash, wg->init_chain, 32, WG_IDENTIFIER, sizeof(WG_IDENTIFIER) - 1);
    b2s_hash2(wg->mac1_key, WG_LABEL_MAC1, sizeof(WG_LABEL_MAC1) - 1, s_pub, 32);
    b2s_hash2(wg->cookie_key, WG_LABEL_COOKIE, sizeof(WG_LABEL_COOKIE) - 1, s_pub, 32);
    wg->s1 = 17;
    wg->s2 = 29;
    wg->s3 = 17;
    wg->s4 = 29;
    wg->h1 = (nk_u32_range){ 1000, 1050 };
    wg->h2 = (nk_u32_range){ 2000, 2050 };
    wg->h3 = (nk_u32_range){ 3000, 3050 };
    wg->h4 = (nk_u32_range){ 4000, 4050 };
    memcpy(wg->hpk, hpk, 32);
    wg->has_hpk = 1;
    wg->udp_fd = sp[0];
    wg->peer_salen = 0; /* connected UNIX DGRAM */
    wg_refresh_timings(wg);

    /* Send initiation directly via send() helper? Wait: sendto with peer_salen=0 works on connected sock! */
    wg_send_initiation(wg);

    uint8_t wire[512];
    ssize_t n = recv(sp[1], wire, sizeof(wire), MSG_DONTWAIT);
    if (n != 17 + WG_INIT_SIZE) {
        close(sp[0]);
        close(sp[1]);
        wg->udp_fd = -1;
        wg_keypair_clear(&wg->kp_cur);
        free(wg);
        return -11;
    }

    /* Responder decrypts AWG v3 header protection + verifies H1 range + Noise_IKpsk2 */
    uint8_t *imsg = wire + 17;
    nk_chacha20_xor(hpk, wire, 0, imsg, imsg, WG_INIT_SIZE);
    uint32_t itype = le32_rd(imsg);
    if (itype < 1000 || itype > 1050) {
        close(sp[0]);
        close(sp[1]);
        wg->udp_fd = -1;
        free(wg);
        return -12;
    }
    uint32_t c_idx = le32_rd(imsg + 4);
    const uint8_t *ce = imsg + 8;
    uint8_t shash[32], schain[32], ss[32], key[32], dec_cpub[32], dec_ts[12];
    static const uint8_t zero12[12] = { 0 };
    size_t dlen = 0;
    b2s_hash2(shash, wg->init_hash, 32, s_pub, 32);
    b2s_hash2(shash, shash, 32, ce, 32);
    wg_kdf1(schain, wg->init_chain, ce, 32);
    nk_x25519_shared(ss, s_priv, ce);
    wg_kdf2(schain, key, schain, ss, 32);
    if (nk_aead_open(NK_AEAD_CHACHA20POLY1305, key, zero12, shash, 32,
                     imsg + 40, 48, dec_cpub, &dlen) != 0 ||
        memcmp(dec_cpub, c_pub, 32) != 0) {
        close(sp[0]);
        close(sp[1]);
        wg->udp_fd = -1;
        free(wg);
        return -13;
    }
    b2s_hash2(shash, shash, 32, imsg + 40, 48);
    nk_x25519_shared(ss, s_priv, c_pub);
    wg_kdf2(schain, key, schain, ss, 32);
    if (nk_aead_open(NK_AEAD_CHACHA20POLY1305, key, zero12, shash, 32,
                     imsg + 88, 28, dec_ts, &dlen) != 0) {
        close(sp[0]);
        close(sp[1]);
        wg->udp_fd = -1;
        free(wg);
        return -14;
    }
    b2s_hash2(shash, shash, 32, imsg + 88, 28);

    /* Build Responder MessageResponse with AWG v3 s2=29 + H2 + header_protection_key */
    uint8_t se_priv[32], se_pub[32], tau[32];
    nk_x25519_keypair(se_pub, se_priv);
    b2s_hash2(shash, shash, 32, se_pub, 32);
    wg_kdf1(schain, schain, se_pub, 32);
    nk_x25519_shared(ss, se_priv, ce);
    wg_kdf1(schain, schain, ss, 32);
    nk_x25519_shared(ss, se_priv, c_pub);
    wg_kdf1(schain, schain, ss, 32);
    wg_kdf3(schain, tau, key, schain, psk, 32);
    b2s_hash2(shash, shash, 32, tau, 32);

    uint8_t rwire[29 + WG_RESP_SIZE];
    nk_rand_bytes(rwire, 29);
    uint8_t *rmsg = rwire + 29;
    le32_wr(rmsg, 2025);
    le32_wr(rmsg + 4, 777);
    le32_wr(rmsg + 8, c_idx);
    memcpy(rmsg + 12, se_pub, 32);
    size_t elen = 0;
    nk_aead_seal(NK_AEAD_CHACHA20POLY1305, key, zero12, shash, 32, NULL, 0, rmsg + 44, &elen);
    memset(rmsg + 60, 0, 32);
    nk_chacha20_xor(hpk, rwire, 0, rmsg, rmsg, WG_RESP_SIZE);

    uint8_t srv_recv_key[32], srv_send_key[32];
    wg_kdf2(srv_recv_key, srv_send_key, schain, NULL, 0);

    wg_handle_udp_packet(wg, rwire, sizeof(rwire));
    if (!wg->kp_cur.valid || wg->kp_cur.remote_idx != 777) {
        close(sp[0]);
        close(sp[1]);
        wg->udp_fd = -1;
        wg_keypair_clear(&wg->kp_cur);
        free(wg);
        return -15;
    }

    /* Consume keepalive sent right after handshake & verify AWG v3 s4=29 + H4 + decrypt! */
    n = recv(sp[1], wire, sizeof(wire), MSG_DONTWAIT);
    if (n != 29 + WG_MIN_TRANS_SIZE) {
        close(sp[0]);
        close(sp[1]);
        wg->udp_fd = -1;
        wg_keypair_clear(&wg->kp_cur);
        free(wg);
        return -16;
    }
    uint8_t *tmsg = wire + 29;
    nk_chacha20_xor(hpk, wire, 0, tmsg, tmsg, WG_TRANS_HDR_SIZE);
    uint32_t ttype = le32_rd(tmsg);
    if (ttype < 4000 || ttype > 4050 || le32_rd(tmsg + 4) != 777) {
        close(sp[0]);
        close(sp[1]);
        wg->udp_fd = -1;
        wg_keypair_clear(&wg->kp_cur);
        free(wg);
        return -17;
    }
    uint8_t tn[12] = { 0 };
    le64_wr(tn + 4, le64_rd(tmsg + 8));
    uint8_t tpt[16];
    size_t tptl = 0;
    if (nk_aead_open(NK_AEAD_CHACHA20POLY1305, srv_recv_key, tn, NULL, 0,
                     tmsg + WG_TRANS_HDR_SIZE, WG_TAG_SIZE, tpt, &tptl) != 0 || tptl != 0) {
        close(sp[0]);
        close(sp[1]);
        wg->udp_fd = -1;
        wg_keypair_clear(&wg->kp_cur);
        free(wg);
        return -18;
    }

    close(sp[0]);
    close(sp[1]);
    wg->udp_fd = -1;
    wg_keypair_clear(&wg->kp_cur);
    wg_keypair_clear(&wg->kp_prev);
    free(wg);
    return 0;
}
