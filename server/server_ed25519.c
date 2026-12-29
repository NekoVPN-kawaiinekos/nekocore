/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"

/* Compact RFC 8032 Ed25519 keygen + sign (TweetNaCl-derived Edwards25519 math)
 * and minimal DER X.509 v3 Ed25519 certificate builder for REALITY. */

#if defined(NK_TLS_MBEDTLS)
#include <mbedtls/sha512.h>
int nk_srv_sha512(const void *data, size_t len, uint8_t out[64])
{
    return mbedtls_sha512((const unsigned char *)data, len, out, 0) == 0 ? 0 : -1;
}
#elif defined(NK_TLS_OPENSSL)
#include <openssl/evp.h>
int nk_srv_sha512(const void *data, size_t len, uint8_t out[64])
{
    unsigned int olen = 64;
    return EVP_Digest(data, len, out, &olen, EVP_sha512(), NULL) == 1 ? 0 : -1;
}
#else
#error "no TLS backend selected"
#endif

typedef int64_t gf[16];

static const gf GF0 = { 0 };
static const gf GF1 = { 1 };
static const gf D2 = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
static const gf X = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const gf Y = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};

static void set25519(gf r, const gf a)
{
    for (int i = 0; i < 16; i++)
        r[i] = a[i];
}

static void car25519(gf o)
{
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        /* Carries can be negative. Left-shifting a negative value is undefined in C99. */
        o[i] -= c * 65536;
    }
}

static void sel25519(gf p, gf q, int b)
{
    int64_t c = ~(b - 1);
    for (int i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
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

static void A(gf o, const gf a, const gf b)
{
    for (int i = 0; i < 16; i++)
        o[i] = a[i] + b[i];
}

static void Z(gf o, const gf a, const gf b)
{
    for (int i = 0; i < 16; i++)
        o[i] = a[i] - b[i];
}

static void M(gf o, const gf a, const gf b)
{
    int64_t t[31] = { 0 };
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

static void S(gf o, const gf a)
{
    M(o, a, a);
}

static void inv25519(gf o, const gf i)
{
    gf c;
    for (int a = 0; a < 16; a++)
        c[a] = i[a];
    for (int a = 253; a >= 0; a--) {
        S(c, c);
        if (a != 2 && a != 4)
            M(c, c, i);
    }
    for (int a = 0; a < 16; a++)
        o[a] = c[a];
}

static uint8_t par25519(const gf a)
{
    uint8_t d[32];
    pack25519(d, a);
    return (uint8_t)(d[0] & 1);
}

static void ed_add(gf p[4], gf q[4])
{
    gf a, b, c, d, t, e, f, g, h;
    Z(a, p[1], p[0]);
    Z(t, q[1], q[0]);
    M(a, a, t);
    A(b, p[0], p[1]);
    A(t, q[0], q[1]);
    M(b, b, t);
    M(c, p[3], q[3]);
    M(c, c, D2);
    M(d, p[2], q[2]);
    A(d, d, d);
    Z(e, b, a);
    Z(f, d, c);
    A(g, d, c);
    A(h, b, a);
    M(p[0], e, f);
    M(p[1], h, g);
    M(p[2], g, f);
    M(p[3], e, h);
}

static void cswap(gf p[4], gf q[4], uint8_t b)
{
    for (int i = 0; i < 4; i++)
        sel25519(p[i], q[i], b);
}

static void pack_point(uint8_t r[32], gf p[4])
{
    gf tx, ty, zi;
    inv25519(zi, p[2]);
    M(tx, p[0], zi);
    M(ty, p[1], zi);
    pack25519(r, ty);
    r[31] ^= (uint8_t)(par25519(tx) << 7);
}

static void scalarmult(gf p[4], gf q[4], const uint8_t s[32])
{
    set25519(p[0], GF0);
    set25519(p[1], GF1);
    set25519(p[2], GF1);
    set25519(p[3], GF0);
    for (int i = 255; i >= 0; i--) {
        uint8_t b = (uint8_t)((s[i / 8] >> (i & 7)) & 1);
        cswap(p, q, b);
        ed_add(q, p);
        ed_add(p, p);
        cswap(p, q, b);
    }
}

static void scalarbase(gf p[4], const uint8_t s[32])
{
    gf q[4];
    set25519(q[0], X);
    set25519(q[1], Y);
    set25519(q[2], GF1);
    M(q[3], X, Y);
    scalarmult(p, q, s);
}

static const uint64_t L_ORDER[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10
};

static void modL(uint8_t r[32], int64_t x[64])
{
    for (int i = 63; i >= 32; i--) {
        int64_t carry = 0;
        int j;
        for (j = i - 32; j < i - 12; j++) {
            x[j] += carry - 16 * x[i] * (int64_t)L_ORDER[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * (int64_t)L_ORDER[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; j++)
        x[j] -= carry * (int64_t)L_ORDER[j];
    for (int i = 0; i < 32; i++) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static void reduce_scalar(uint8_t r[64])
{
    int64_t x[64];
    for (int i = 0; i < 64; i++)
        x[i] = (uint64_t)r[i];
    for (int i = 0; i < 64; i++)
        r[i] = 0;
    modL(r, x);
}

void nk_srv_ed25519_pubkey(uint8_t pub[32], const uint8_t seed[32])
{
    uint8_t h[64];
    nk_srv_sha512(seed, 32, h);
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
    gf p[4];
    scalarbase(p, h);
    pack_point(pub, p);
}

void nk_srv_ed25519_sign(uint8_t sig[64], const uint8_t *msg, size_t msglen,
                         const uint8_t seed[32], const uint8_t pub[32])
{
    uint8_t d[64], r[64], hram[64];
    nk_srv_sha512(seed, 32, d);
    d[0] &= 248;
    d[31] &= 127;
    d[31] |= 64;

    /* r = H(d[32..63] || msg) mod L */
    uint8_t *buf = (uint8_t *)malloc(64 + msglen);
    if (!buf) {
        memset(sig, 0, 64);
        return;
    }
    memcpy(buf, d + 32, 32);
    if (msglen)
        memcpy(buf + 32, msg, msglen);
    nk_srv_sha512(buf, 32 + msglen, r);
    reduce_scalar(r);

    gf p[4];
    scalarbase(p, r);
    pack_point(sig, p);

    /* hram = H(R || A || msg) mod L */
    memcpy(buf, sig, 32);
    memcpy(buf + 32, pub, 32);
    if (msglen)
        memcpy(buf + 64, msg, msglen);
    nk_srv_sha512(buf, 64 + msglen, hram);
    free(buf);
    reduce_scalar(hram);

    int64_t x[64];
    for (int i = 0; i < 32; i++)
        x[i] = (int64_t)r[i];
    for (int i = 32; i < 64; i++)
        x[i] = 0;
    for (int i = 0; i < 32; i++)
        for (int j = 0; j < 32; j++)
            x[i + j] += (int64_t)hram[i] * (int64_t)d[j];
    modL(sig + 32, x);
}

/* ------------------------------------------------------------------ */
/* Minimal valid DER X.509 v3 Ed25519 certificate for REALITY          */
/* ------------------------------------------------------------------ */

static size_t der_len_bytes(size_t len)
{
    if (len < 128)
        return 1;
    if (len < 256)
        return 2;
    return 3;
}

static uint8_t *der_put_tl(uint8_t *p, uint8_t tag, size_t len)
{
    *p++ = tag;
    if (len < 128) {
        *p++ = (uint8_t)len;
    } else if (len < 256) {
        *p++ = 0x81;
        *p++ = (uint8_t)len;
    } else {
        *p++ = 0x82;
        *p++ = (uint8_t)(len >> 8);
        *p++ = (uint8_t)(len & 0xff);
    }
    return p;
}

/* Builds a Name: SEQUENCE { SET { SEQUENCE { OID(CN), UTF8String(cn) } } } */
static size_t build_cn_name(uint8_t *out, size_t cap, const char *cn)
{
    size_t cnlen = cn ? strlen(cn) : 0;
    if (cnlen == 0 || cnlen > 64) {
        cn = "localhost";
        cnlen = 9;
    }
    /* OID 2.5.4.3 (commonName): 06 03 55 04 03 */
    static const uint8_t oid_cn[] = { 0x06, 0x03, 0x55, 0x04, 0x03 };
    size_t val_len = 1 + der_len_bytes(cnlen) + cnlen;
    size_t atv_body = sizeof(oid_cn) + val_len;
    size_t atv_len = 1 + der_len_bytes(atv_body) + atv_body;
    size_t rdn_len = 1 + der_len_bytes(atv_len) + atv_len;
    size_t name_len = 1 + der_len_bytes(rdn_len) + rdn_len;
    if (name_len > cap)
        return 0;
    uint8_t *p = out;
    p = der_put_tl(p, 0x30, rdn_len);
    p = der_put_tl(p, 0x31, atv_len);
    p = der_put_tl(p, 0x30, atv_body);
    memcpy(p, oid_cn, sizeof(oid_cn));
    p += sizeof(oid_cn);
    p = der_put_tl(p, 0x0c, cnlen);
    memcpy(p, cn, cnlen);
    p += cnlen;
    return (size_t)(p - out);
}

size_t nk_srv_build_reality_cert(uint8_t *out, size_t cap, const uint8_t pub[32],
                                 const uint8_t sig64[64], const char *cn)
{
    /* Fixed valid DER pieces matching Go's crypto/x509 AND nekocore's cert_extract():
     *   tbsCertificate = SEQUENCE {
     *     [0] version = v3 (INTEGER 2)
     *     serialNumber = INTEGER (positive 8 bytes)
     *     signature = SEQUENCE { OID 1.3.101.112 (Ed25519) }         <-- 1st SEQ
     *     issuer = Name(CN)                                           <-- 2nd SEQ
     *     validity = SEQUENCE { UTCTime, UTCTime }                    <-- 3rd SEQ
     *     subject = Name(CN)                                          <-- 4th SEQ
     *     subjectPublicKeyInfo = SEQUENCE {                           <-- 5th SEQ
     *       SEQUENCE { OID 1.3.101.112 },
     *       BIT STRING (0x00 || pub[32])
     *     }
     *   }
     */
    static const uint8_t ver_v3[] = { 0xa0, 0x03, 0x02, 0x01, 0x02 };
    static const uint8_t alg_ed25519[] = { 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70 };
    static const uint8_t validity[] = {
        0x30, 0x1e,
        0x17, 0x0d, '2','0','0','1','0','1','0','0','0','0','0','0','Z',
        0x17, 0x0d, '3','5','1','2','3','1','2','3','5','9','5','9','Z'
    };

    uint8_t serial[11];
    serial[0] = 0x02;
    serial[1] = 0x09;
    serial[2] = 0x01; /* ensure positive & non-zero */
    nk_rand_bytes(serial + 3, 8);

    uint8_t name[128];
    size_t namelen = build_cn_name(name, sizeof(name), cn);
    if (!namelen)
        return 0;

    uint8_t spki[44];
    /* SEQUENCE(7 + 35 = 42): alg_ed25519(7) || BIT STRING(0x03, 33, 0x00, pub[32]) */
    spki[0] = 0x30;
    spki[1] = 42;
    memcpy(spki + 2, alg_ed25519, sizeof(alg_ed25519));
    spki[9] = 0x03;
    spki[10] = 33;
    spki[11] = 0x00;
    memcpy(spki + 12, pub, 32);

    size_t tbs_body = sizeof(ver_v3) + sizeof(serial) + sizeof(alg_ed25519) +
                      namelen + sizeof(validity) + namelen + sizeof(spki);
    size_t tbs_len = 1 + der_len_bytes(tbs_body) + tbs_body;

    /* BIT STRING of 64-byte signature: 03 41 00 <64 bytes> */
    size_t sig_tlv_len = 3 + 64;
    size_t cert_body = tbs_len + sizeof(alg_ed25519) + sig_tlv_len;
    size_t cert_len = 1 + der_len_bytes(cert_body) + cert_body;
    if (cert_len > cap)
        return 0;

    uint8_t *p = out;
    p = der_put_tl(p, 0x30, cert_body);
    p = der_put_tl(p, 0x30, tbs_body);
    memcpy(p, ver_v3, sizeof(ver_v3)); p += sizeof(ver_v3);
    memcpy(p, serial, sizeof(serial)); p += sizeof(serial);
    memcpy(p, alg_ed25519, sizeof(alg_ed25519)); p += sizeof(alg_ed25519);
    memcpy(p, name, namelen); p += namelen;
    memcpy(p, validity, sizeof(validity)); p += sizeof(validity);
    memcpy(p, name, namelen); p += namelen;
    memcpy(p, spki, sizeof(spki)); p += sizeof(spki);

    memcpy(p, alg_ed25519, sizeof(alg_ed25519)); p += sizeof(alg_ed25519);
    *p++ = 0x03;
    *p++ = 65;
    *p++ = 0x00;
    memcpy(p, sig64, 64); p += 64;

    return (size_t)(p - out);
}
