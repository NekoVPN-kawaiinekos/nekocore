/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

/* Constant-time X25519 (Curve25519 scalar multiplication, RFC 7748).
 * Uses 5x51-bit limbs with 128-bit products on 64-bit targets, and compact
 * 16x16-bit limbs (after TweetNaCl) on 32-bit targets. No dynamic memory. */

#if defined(__SIZEOF_INT128__) && !defined(NK_X25519_FORCE_16LIMB)

typedef __uint128_t u128;
typedef uint64_t fe[5];

#define MASK51 (((uint64_t)1 << 51) - 1)

static uint64_t load64_le(const uint8_t *p)
{
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
           ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static void store64_le(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static void fe_unpack(fe o, const uint8_t in[32])
{
    uint64_t t0 = load64_le(in);
    uint64_t t1 = load64_le(in + 8);
    uint64_t t2 = load64_le(in + 16);
    uint64_t t3 = load64_le(in + 24);
    o[0] = t0 & MASK51;
    o[1] = ((t0 >> 51) | (t1 << 13)) & MASK51;
    o[2] = ((t1 >> 38) | (t2 << 26)) & MASK51;
    o[3] = ((t2 >> 25) | (t3 << 39)) & MASK51;
    o[4] = (t3 >> 12) & MASK51; /* top bit masked per RFC 7748 */
}

static void fe_pack(uint8_t out[32], const fe in)
{
    uint64_t t0 = in[0], t1 = in[1], t2 = in[2], t3 = in[3], t4 = in[4];
    uint64_t c;
    c = t0 >> 51; t0 &= MASK51; t1 += c;
    c = t1 >> 51; t1 &= MASK51; t2 += c;
    c = t2 >> 51; t2 &= MASK51; t3 += c;
    c = t3 >> 51; t3 &= MASK51; t4 += c;
    c = t4 >> 51; t4 &= MASK51; t0 += c * 19;
    c = t0 >> 51; t0 &= MASK51; t1 += c;

    /* Conditional subtraction of p = 2^255 - 19 */
    uint64_t q = (t0 + 19) >> 51;
    q = (t1 + q) >> 51;
    q = (t2 + q) >> 51;
    q = (t3 + q) >> 51;
    q = (t4 + q) >> 51;
    t0 += 19 * q;
    c = t0 >> 51; t0 &= MASK51; t1 += c;
    c = t1 >> 51; t1 &= MASK51; t2 += c;
    c = t2 >> 51; t2 &= MASK51; t3 += c;
    c = t3 >> 51; t3 &= MASK51; t4 += c;
    t4 &= MASK51;

    store64_le(out,      t0 | (t1 << 51));
    store64_le(out + 8,  (t1 >> 13) | (t2 << 38));
    store64_le(out + 16, (t2 >> 26) | (t3 << 25));
    store64_le(out + 24, (t3 >> 39) | (t4 << 12));
}

static void fe_add(fe o, const fe a, const fe b)
{
    for (int i = 0; i < 5; i++)
        o[i] = a[i] + b[i];
}

static void fe_sub(fe o, const fe a, const fe b)
{
    /* Add 4*p to prevent unsigned underflow when inputs are < 4*2^51. */
    o[0] = a[0] + 0x1fffffffffffb4ULL - b[0];
    o[1] = a[1] + 0x1ffffffffffffcULL - b[1];
    o[2] = a[2] + 0x1ffffffffffffcULL - b[2];
    o[3] = a[3] + 0x1ffffffffffffcULL - b[3];
    o[4] = a[4] + 0x1ffffffffffffcULL - b[4];
}

static void fe_cswap(fe a, fe b, uint64_t swap)
{
    uint64_t mask = (uint64_t)0 - swap;
    for (int i = 0; i < 5; i++) {
        uint64_t d = mask & (a[i] ^ b[i]);
        a[i] ^= d;
        b[i] ^= d;
    }
}

static void fe_mul(fe o, const fe a, const fe b)
{
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4];
    uint64_t b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3], b4 = b[4];
    uint64_t b1_19 = b1 * 19, b2_19 = b2 * 19, b3_19 = b3 * 19, b4_19 = b4 * 19;

    u128 r0 = (u128)a0 * b0 + (u128)a1 * b4_19 + (u128)a2 * b3_19 + (u128)a3 * b2_19 + (u128)a4 * b1_19;
    u128 r1 = (u128)a0 * b1 + (u128)a1 * b0    + (u128)a2 * b4_19 + (u128)a3 * b3_19 + (u128)a4 * b2_19;
    u128 r2 = (u128)a0 * b2 + (u128)a1 * b1    + (u128)a2 * b0    + (u128)a3 * b4_19 + (u128)a4 * b3_19;
    u128 r3 = (u128)a0 * b3 + (u128)a1 * b2    + (u128)a2 * b1    + (u128)a3 * b0    + (u128)a4 * b4_19;
    u128 r4 = (u128)a0 * b4 + (u128)a1 * b3    + (u128)a2 * b2    + (u128)a3 * b1    + (u128)a4 * b0;

    uint64_t c;
    c = (uint64_t)(r0 >> 51); o[0] = (uint64_t)r0 & MASK51; r1 += c;
    c = (uint64_t)(r1 >> 51); o[1] = (uint64_t)r1 & MASK51; r2 += c;
    c = (uint64_t)(r2 >> 51); o[2] = (uint64_t)r2 & MASK51; r3 += c;
    c = (uint64_t)(r3 >> 51); o[3] = (uint64_t)r3 & MASK51; r4 += c;
    c = (uint64_t)(r4 >> 51); o[4] = (uint64_t)r4 & MASK51;
    o[0] += c * 19;
    c = o[0] >> 51; o[0] &= MASK51; o[1] += c;
}

static void fe_sq(fe o, const fe a)
{
    uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4];
    uint64_t a0_2 = a0 * 2, a1_2 = a1 * 2, a2_2 = a2 * 2, a3_19 = a3 * 19, a4_19 = a4 * 19;

    u128 r0 = (u128)a0 * a0   + (u128)a1_2 * a4_19 + (u128)a2_2 * a3_19;
    u128 r1 = (u128)a0_2 * a1 + (u128)a2_2 * a4_19 + (u128)a3 * a3_19;
    u128 r2 = (u128)a0_2 * a2 + (u128)a1 * a1      + (u128)a3_19 * (a4 * 2);
    u128 r3 = (u128)a0_2 * a3 + (u128)a1_2 * a2    + (u128)a4 * a4_19;
    u128 r4 = (u128)a0_2 * a4 + (u128)a1_2 * a3    + (u128)a2 * a2;

    uint64_t c;
    c = (uint64_t)(r0 >> 51); o[0] = (uint64_t)r0 & MASK51; r1 += c;
    c = (uint64_t)(r1 >> 51); o[1] = (uint64_t)r1 & MASK51; r2 += c;
    c = (uint64_t)(r2 >> 51); o[2] = (uint64_t)r2 & MASK51; r3 += c;
    c = (uint64_t)(r3 >> 51); o[3] = (uint64_t)r3 & MASK51; r4 += c;
    c = (uint64_t)(r4 >> 51); o[4] = (uint64_t)r4 & MASK51;
    o[0] += c * 19;
    c = o[0] >> 51; o[0] &= MASK51; o[1] += c;
}

static void fe_sq_n(fe o, const fe a, int n)
{
    fe_sq(o, a);
    for (int i = 1; i < n; i++)
        fe_sq(o, o);
}

static void fe_mul121666(fe o, const fe a)
{
    u128 r0 = (u128)a[0] * 121666;
    u128 r1 = (u128)a[1] * 121666;
    u128 r2 = (u128)a[2] * 121666;
    u128 r3 = (u128)a[3] * 121666;
    u128 r4 = (u128)a[4] * 121666;
    uint64_t c;
    c = (uint64_t)(r0 >> 51); o[0] = (uint64_t)r0 & MASK51; r1 += c;
    c = (uint64_t)(r1 >> 51); o[1] = (uint64_t)r1 & MASK51; r2 += c;
    c = (uint64_t)(r2 >> 51); o[2] = (uint64_t)r2 & MASK51; r3 += c;
    c = (uint64_t)(r3 >> 51); o[3] = (uint64_t)r3 & MASK51; r4 += c;
    c = (uint64_t)(r4 >> 51); o[4] = (uint64_t)r4 & MASK51;
    o[0] += c * 19;
    c = o[0] >> 51; o[0] &= MASK51; o[1] += c;
}

static void fe_inv(fe o, const fe z)
{
    fe t0, t1, t2, t3;
    fe_sq(t0, z);
    fe_sq_n(t1, t0, 2);
    fe_mul(t1, z, t1);
    fe_mul(t0, t0, t1);
    fe_sq(t2, t0);
    fe_mul(t1, t1, t2);
    fe_sq_n(t2, t1, 5);
    fe_mul(t1, t2, t1);
    fe_sq_n(t2, t1, 10);
    fe_mul(t2, t2, t1);
    fe_sq_n(t3, t2, 20);
    fe_mul(t2, t3, t2);
    fe_sq_n(t2, t2, 10);
    fe_mul(t1, t2, t1);
    fe_sq_n(t2, t1, 50);
    fe_mul(t2, t2, t1);
    fe_sq_n(t3, t2, 100);
    fe_mul(t2, t3, t2);
    fe_sq_n(t2, t2, 50);
    fe_mul(t1, t2, t1);
    fe_sq_n(t1, t1, 5);
    fe_mul(o, t1, t0);
}

int nk_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32])
{
    uint8_t e[32];
    memcpy(e, scalar, 32);
    e[0] &= 248;
    e[31] &= 127;
    e[31] |= 64;

    fe x1, x2 = { 1, 0, 0, 0, 0 }, z2 = { 0 }, x3, z3 = { 1, 0, 0, 0, 0 };
    fe tmp0, tmp1;
    fe_unpack(x1, point);
    memcpy(x3, x1, sizeof(fe));

    uint64_t swap = 0;
    for (int pos = 254; pos >= 0; --pos) {
        uint64_t b = (uint64_t)((e[pos >> 3] >> (pos & 7)) & 1);
        swap ^= b;
        fe_cswap(x2, x3, swap);
        fe_cswap(z2, z3, swap);
        swap = b;

        fe_sub(tmp0, x3, z3);
        fe_sub(tmp1, x2, z2);
        fe_add(x2, x2, z2);
        fe_add(z2, x3, z3);
        fe_mul(z3, tmp0, x2);
        fe_mul(z2, z2, tmp1);
        fe_sq(tmp0, tmp1);
        fe_sq(tmp1, x2);
        fe_add(x3, z3, z2);
        fe_sub(z2, z3, z2);
        fe_mul(x2, tmp1, tmp0);
        fe_sub(tmp1, tmp1, tmp0);
        fe_sq(z2, z2);
        fe_mul121666(z3, tmp1);
        fe_sq(x3, x3);
        fe_add(tmp0, tmp0, z3);
        fe_mul(z3, x1, z2);
        fe_mul(z2, tmp1, tmp0);
    }
    fe_cswap(x2, x3, swap);
    fe_cswap(z2, z3, swap);

    fe_inv(z2, z2);
    fe_mul(x2, x2, z2);
    fe_pack(out, x2);
    nk_memzero(e, sizeof(e));
    return 0;
}

#else /* 32-bit fallback: 16x16-bit limbs (after TweetNaCl) */

typedef int64_t i64;
typedef i64 gf[16];

static void car25519(gf o)
{
    for (int i = 0; i < 16; i++) {
        o[i] += (i64)1 << 16;
        i64 c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536;
    }
}

static void sel25519(gf p, gf q, int b)
{
    uint64_t mask = (uint64_t)0 - (uint64_t)(b & 1);
    for (int i = 0; i < 16; i++) {
        uint64_t pu = (uint64_t)p[i];
        uint64_t qu = (uint64_t)q[i];
        uint64_t t = mask & (pu ^ qu);
        p[i] = (i64)(pu ^ t);
        q[i] = (i64)(qu ^ t);
    }
}

static void pack25519(uint8_t *o, const gf n)
{
    gf m, t;
    for (int i = 0; i < 16; i++)
        t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        int b = (int)((m[15] >> 16) & 1);
        m[14] &= 0xffff;
        sel25519(t, m, 1 - b);
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static void unpack25519(gf o, const uint8_t *n)
{
    for (int i = 0; i < 16; i++)
        o[i] = n[2 * i] + ((i64)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static void gf_add(gf o, const gf a, const gf b)
{
    for (int i = 0; i < 16; i++)
        o[i] = a[i] + b[i];
}

static void gf_sub(gf o, const gf a, const gf b)
{
    for (int i = 0; i < 16; i++)
        o[i] = a[i] - b[i];
}

static void gf_mul(gf o, const gf a, const gf b)
{
    i64 t[31] = { 0 };
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 16; j++)
            t[i + j] += a[i] * b[j];
    for (int i = 0; i < 15; i++)
        t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++)
        o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void gf_sq(gf o, const gf a)
{
    i64 t[31] = { 0 };
    for (int i = 0; i < 16; i++) {
        t[2 * i] += a[i] * a[i];
        i64 a2 = 2 * a[i];
        for (int j = i + 1; j < 16; j++)
            t[i + j] += a2 * a[j];
    }
    for (int i = 0; i < 15; i++)
        t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++)
        o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void gf_sq_n(gf o, const gf a, int n)
{
    gf_sq(o, a);
    for (int i = 1; i < n; i++)
        gf_sq(o, o);
}

static void gf_mul121665(gf o, const gf a)
{
    for (int i = 0; i < 16; i++)
        o[i] = a[i] * 121665;
    car25519(o);
    car25519(o);
}

static void inv25519(gf o, const gf z)
{
    gf t0, t1, t2, t3;
    gf_sq(t0, z);
    gf_sq_n(t1, t0, 2);
    gf_mul(t1, z, t1);
    gf_mul(t0, t0, t1);
    gf_sq(t2, t0);
    gf_mul(t1, t1, t2);
    gf_sq_n(t2, t1, 5);
    gf_mul(t1, t2, t1);
    gf_sq_n(t2, t1, 10);
    gf_mul(t2, t2, t1);
    gf_sq_n(t3, t2, 20);
    gf_mul(t2, t3, t2);
    gf_sq_n(t2, t2, 10);
    gf_mul(t1, t2, t1);
    gf_sq_n(t2, t1, 50);
    gf_mul(t2, t2, t1);
    gf_sq_n(t3, t2, 100);
    gf_mul(t2, t3, t2);
    gf_sq_n(t2, t2, 50);
    gf_mul(t1, t2, t1);
    gf_sq_n(t1, t1, 5);
    gf_mul(o, t1, t0);
}

int nk_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32])
{
    uint8_t z[32];
    i64 x[80];
    gf a, b, c, d, e, f;

    for (int i = 0; i < 31; i++)
        z[i] = scalar[i];
    z[31] = (uint8_t)((scalar[31] & 127) | 64);
    z[0] &= 248;

    unpack25519(x, point);
    for (int i = 0; i < 16; i++) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;

    for (int i = 254; i >= 0; --i) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, r);
        sel25519(c, d, r);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_add(c, b, d);
        gf_sub(b, b, d);
        gf_sq(d, e);
        gf_sq(f, a);
        gf_mul(a, c, a);
        gf_mul(c, b, e);
        gf_add(e, a, c);
        gf_sub(a, a, c);
        gf_sq(b, a);
        gf_sub(c, d, f);
        gf_mul121665(a, c);
        gf_add(a, a, d);
        gf_mul(c, c, a);
        gf_mul(a, d, f);
        gf_mul(d, b, x);
        gf_sq(b, e);
        sel25519(a, b, r);
        sel25519(c, d, r);
    }
    for (int i = 0; i < 16; i++) {
        x[i + 16] = a[i];
        x[i + 32] = c[i];
        x[i + 48] = b[i];
        x[i + 64] = d[i];
    }
    inv25519(x + 32, x + 32);
    gf_mul(x + 16, x + 16, x + 32);
    pack25519(out, x + 16);
    nk_memzero(z, sizeof(z));
    return 0;
}

#endif /* __SIZEOF_INT128__ */

int nk_x25519_base(uint8_t out[32], const uint8_t scalar[32])
{
    static const uint8_t base[32] = { 9 };
    return nk_x25519(out, scalar, base);
}
