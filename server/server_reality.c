/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

/* Server-side TLS 1.3 REALITY implementation:
 * - Authenticates Xray/sing-box/nekocore REALITY ClientHello session_id
 * - Supports X25519MLKEM768 (0x11ec) and X25519 (0x001d)
 * - Generates valid X.509 Ed25519 certificate signed with HMAC-SHA512(authKey, pub)
 *   and RFC 8446 Ed25519 CertificateVerify
 * - On any authentication failure, transparently splices the exact raw ClientHello
 *   and bidirectional stream to the configured camouflage destination (dest/target)
 */

#define SRV_MAX_REC   (16384 + 256)
#define SRV_CH_MAX    16384
#define SRV_FB_IDLE   60000

struct nk_srv_reality_ctx {
    const nk_srv_inbound *inb;
    uint8_t ed_seed[32];
    uint8_t ed_pub[32];
};

typedef struct {
    int fd;
    int aead;
    size_t key_len;

    uint8_t c_hs_key[32], s_hs_key[32];
    uint8_t c_hs_iv[12], s_hs_iv[12];
    uint8_t c_ap_secret[32], s_ap_secret[32];
    uint8_t c_ap_key[32], s_ap_key[32];
    uint8_t c_ap_iv[12], s_ap_iv[12];

    uint64_t c_hs_seq, s_hs_seq, c_ap_seq, s_ap_seq;
    nk_aead_ctx *c_ap_ctx;
    nk_aead_ctx *s_ap_ctx;

    uint8_t rd_buf[SRV_MAX_REC + 5];
    size_t rd_pos, rd_len;
    uint8_t app[SRV_MAX_REC];
    size_t app_pos, app_len;
    int app_eof;

    uint8_t wr_cipher[5 + 16416];
} srv_reality_conn;

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

static uint16_t rd_u16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t rd_u24(const uint8_t *p)
{
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

static uint32_t rd_u32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static int64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int wait_fd(int fd, short ev, int64_t deadline)
{
    for (;;) {
        int left = (int)(deadline - mono_ms());
        if (left <= 0)
            return -1;
        struct pollfd p = { fd, ev, 0 };
        int n = poll(&p, 1, left);
        if (n > 0)
            return 0;
        if (n == 0 || errno != EINTR)
            return -1;
    }
}

static int read_exact_to(int fd, uint8_t *buf, size_t len, int64_t deadline)
{
    size_t got = 0;
    while (got < len) {
        if (wait_fd(fd, POLLIN, deadline) != 0)
            return -1;
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

static int expand_label(const uint8_t secret[32], const char *label, const uint8_t *ctx,
                        size_t ctxlen, uint8_t *out, size_t outlen)
{
    uint8_t info[256];
    size_t l = strlen(label);
    size_t ll = 6 + l;
    if (2 + 1 + ll + 1 + ctxlen > sizeof(info))
        return -1;
    size_t o = 0;
    info[o++] = (uint8_t)(outlen >> 8);
    info[o++] = (uint8_t)outlen;
    info[o++] = (uint8_t)ll;
    memcpy(info + o, "tls13 ", 6);
    o += 6;
    memcpy(info + o, label, l);
    o += l;
    info[o++] = (uint8_t)ctxlen;
    if (ctxlen) {
        memcpy(info + o, ctx, ctxlen);
        o += ctxlen;
    }
    return nk_hkdf_expand_sha256(secret, info, o, out, outlen);
}

static int derive_secret_th(const uint8_t secret[32], const char *label, const uint8_t th[32],
                            uint8_t out[32])
{
    return expand_label(secret, label, th, 32, out, 32);
}

static int derive_key_iv(const uint8_t secret[32], size_t keylen, uint8_t *key, uint8_t iv[12])
{
    return expand_label(secret, "key", NULL, 0, key, keylen) == 0 &&
           expand_label(secret, "iv", NULL, 0, iv, 12) == 0
               ? 0
               : -1;
}

static void make_nonce(const uint8_t iv[12], uint64_t seq, uint8_t nonce[12])
{
    memcpy(nonce, iv, 12);
    for (int i = 0; i < 8; i++)
        nonce[11 - i] ^= (uint8_t)(seq >> (i * 8));
}

static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

/* ------------------------------------------------------------------ */
/* Active-probe fallback splice to camouflage dest                     */
/* ------------------------------------------------------------------ */

static void send_proxy_header(int dest_fd, int client_fd, int xver)
{
    if (xver != 1)
        return;
    struct sockaddr_storage src, dst;
    socklen_t slen = sizeof(src), dlen = sizeof(dst);
    if (getpeername(client_fd, (struct sockaddr *)&src, &slen) != 0 ||
        getsockname(client_fd, (struct sockaddr *)&dst, &dlen) != 0)
        return;
    char saddr[INET6_ADDRSTRLEN], daddr[INET6_ADDRSTRLEN], line[256];
    int sport = 0, dport = 0;
    const char *proto = NULL;
    if (src.ss_family == AF_INET && dst.ss_family == AF_INET) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&src;
        struct sockaddr_in *d4 = (struct sockaddr_in *)&dst;
        inet_ntop(AF_INET, &s4->sin_addr, saddr, sizeof(saddr));
        inet_ntop(AF_INET, &d4->sin_addr, daddr, sizeof(daddr));
        sport = ntohs(s4->sin_port);
        dport = ntohs(d4->sin_port);
        proto = "TCP4";
    } else if (src.ss_family == AF_INET6 && dst.ss_family == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&src;
        struct sockaddr_in6 *d6 = (struct sockaddr_in6 *)&dst;
        inet_ntop(AF_INET6, &s6->sin6_addr, saddr, sizeof(saddr));
        inet_ntop(AF_INET6, &d6->sin6_addr, daddr, sizeof(daddr));
        sport = ntohs(s6->sin6_port);
        dport = ntohs(d6->sin6_port);
        proto = "TCP6";
    }
    if (!proto)
        return;
    int n = snprintf(line, sizeof(line), "PROXY %s %s %s %d %d\r\n", proto, saddr, daddr, sport,
                     dport);
    if (n > 0 && (size_t)n < sizeof(line))
        (void)nk_write_all(dest_fd, line, (size_t)n);
}

static void fallback_splice(const nk_srv_inbound *inb, int client_fd, const uint8_t *raw,
                            size_t raw_len)
{
    if (!inb->dest_host || !*inb->dest_host || inb->dest_port <= 0) {
        close(client_fd);
        return;
    }
    char err[128];
    int dest_fd = nk_tcp_connect(inb->dest_host, inb->dest_port, 10000, err, sizeof(err));
    if (dest_fd < 0) {
        NK_LOGD("reality fallback connect %s:%d failed: %s", inb->dest_host, inb->dest_port, err);
        close(client_fd);
        return;
    }
    nk_set_nodelay(dest_fd);
    if (inb->xver > 0)
        send_proxy_header(dest_fd, client_fd, inb->xver);
    if (raw_len > 0 && nk_write_all(dest_fd, raw, raw_len) != 0) {
        close(dest_fd);
        close(client_fd);
        return;
    }

    uint8_t buf[8192];
    int c_eof = 0, d_eof = 0;
    while (!c_eof || !d_eof) {
        struct pollfd pfds[2];
        pfds[0].fd = c_eof ? -1 : client_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = d_eof ? -1 : dest_fd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        int n = poll(pfds, 2, SRV_FB_IDLE);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        if (!c_eof && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = recv(client_fd, buf, sizeof(buf), 0);
            if (r <= 0) {
                c_eof = 1;
                shutdown(dest_fd, SHUT_WR);
            } else if (nk_write_all(dest_fd, buf, (size_t)r) != 0) {
                break;
            }
        }
        if (!d_eof && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = recv(dest_fd, buf, sizeof(buf), 0);
            if (r <= 0) {
                d_eof = 1;
                shutdown(client_fd, SHUT_WR);
            } else if (nk_write_all(client_fd, buf, (size_t)r) != 0) {
                break;
            }
        }
    }
    close(dest_fd);
    close(client_fd);
}

/* ------------------------------------------------------------------ */
/* ClientHello parsing & REALITY auth verification                     */
/* ------------------------------------------------------------------ */

typedef struct {
    const uint8_t *random;
    uint8_t session_id[32]; /* Echoed after the ClientHello buffer is freed. */
    char sni[256];
    int has_tls13;
    int has_chacha;
    int has_aes128;
    uint16_t first_suite;
    int alpn_h2;
    int alpn_h1;
    int has_x25519;
    uint8_t x25519_pub[32];
    int has_hybrid;
    uint8_t hybrid_ek[NK_MLKEM768_EK];
    uint8_t hybrid_x25519[32];
} parsed_ch;

static int parse_client_hello(const uint8_t *ch, size_t len, parsed_ch *out)
{
    memset(out, 0, sizeof(*out));
    /* Handshake header(4) + legacy_version(2) + random(32) + sid_len(1) */
    if (len < 39 || ch[0] != 1)
        return -1;
    size_t hslen = rd_u24(ch + 1);
    if (4 + hslen != len)
        return -1;

    out->random = ch + 6;
    size_t sid_len = ch[38];
    if (sid_len != 32 || 39 + sid_len + 2 > len)
        return -1;
    memcpy(out->session_id, ch + 39, sid_len);

    const uint8_t *p = ch + 39 + sid_len;
    const uint8_t *end = ch + len;

    if (p + 2 > end)
        return -1;
    size_t cs_len = rd_u16(p);
    p += 2;
    if ((cs_len & 1) || p + cs_len > end)
        return -1;
    for (size_t i = 0; i < cs_len; i += 2) {
        uint16_t cs = rd_u16(p + i);
        if (cs == 0x1303) {
            out->has_chacha = 1;
            if (!out->first_suite)
                out->first_suite = 0x1303;
        } else if (cs == 0x1301) {
            out->has_aes128 = 1;
            if (!out->first_suite)
                out->first_suite = 0x1301;
        }
    }
    p += cs_len;

    if (p + 1 > end)
        return -1;
    size_t comp_len = *p++;
    if (p + comp_len + 2 > end)
        return -1;
    p += comp_len;

    size_t ext_len = rd_u16(p);
    p += 2;
    if (p + ext_len > end)
        return -1;
    const uint8_t *ee = p + ext_len;

    while (p + 4 <= ee) {
        uint16_t etype = rd_u16(p);
        size_t elen = rd_u16(p + 2);
        p += 4;
        if (p + elen > ee)
            return -1;
        if (etype == 0x0000 && elen >= 5) {
            /* server_name */
            size_t list_len = rd_u16(p);
            if (2 + list_len <= elen) {
                const uint8_t *sp = p + 2;
                const uint8_t *se = sp + list_len;
                while (sp + 3 <= se) {
                    uint8_t nt = sp[0];
                    size_t nl = rd_u16(sp + 1);
                    sp += 3;
                    if (sp + nl > se)
                        break;
                    if (nt == 0 && nl > 0 && nl < sizeof(out->sni)) {
                        memcpy(out->sni, sp, nl);
                        out->sni[nl] = '\0';
                        break;
                    }
                    sp += nl;
                }
            }
        } else if (etype == 0x002b && elen >= 3) {
            /* supported_versions */
            size_t vl = p[0];
            if (1 + vl <= elen) {
                for (size_t i = 1; i + 1 < 1 + vl; i += 2) {
                    if (rd_u16(p + i) == 0x0304)
                        out->has_tls13 = 1;
                }
            }
        } else if (etype == 0x0010 && elen >= 3) {
            /* ALPN */
            size_t al = rd_u16(p);
            if (2 + al <= elen) {
                const uint8_t *ap = p + 2;
                const uint8_t *ae = ap + al;
                while (ap < ae) {
                    size_t pl = *ap++;
                    if (ap + pl > ae)
                        break;
                    if (pl == 2 && !memcmp(ap, "h2", 2))
                        out->alpn_h2 = 1;
                    else if (pl == 8 && !memcmp(ap, "http/1.1", 8))
                        out->alpn_h1 = 1;
                    ap += pl;
                }
            }
        } else if (etype == 0x0033 && elen >= 2) {
            /* key_share */
            size_t kl = rd_u16(p);
            if (2 + kl <= elen) {
                const uint8_t *kp = p + 2;
                const uint8_t *ke = kp + kl;
                while (kp + 4 <= ke) {
                    uint16_t grp = rd_u16(kp);
                    size_t glen = rd_u16(kp + 2);
                    kp += 4;
                    if (kp + glen > ke)
                        break;
                    if (grp == 29 && glen == 32) {
                        memcpy(out->x25519_pub, kp, 32);
                        out->has_x25519 = 1;
                    } else if (grp == 4588 && glen == NK_MLKEM768_EK + 32) {
                        memcpy(out->hybrid_ek, kp, NK_MLKEM768_EK);
                        memcpy(out->hybrid_x25519, kp + NK_MLKEM768_EK, 32);
                        out->has_hybrid = 1;
                    }
                    kp += glen;
                }
            }
        }
        p += elen;
    }
    return 0;
}

static int sni_allowed(const nk_srv_inbound *inb, const char *sni)
{
    if (inb->nserver_names == 0)
        return 1;
    if (!sni || !*sni)
        return 0;
    for (size_t i = 0; i < inb->nserver_names; i++) {
        const char *pat = inb->server_names[i];
        if (!pat || !*pat)
            return 1;
        if (!strcasecmp(pat, sni))
            return 1;
        if (pat[0] == '*' && pat[1] == '.') {
            const char *suf = pat + 1; /* ".example.com" */
            size_t sl = strlen(sni), fl = strlen(suf);
            if (sl > fl && !strcasecmp(sni + sl - fl, suf))
                return 1;
        }
    }
    return 0;
}

static int shortid_allowed(const nk_srv_inbound *inb, const uint8_t sid[8])
{
    if (inb->nshort_ids == 0)
        return 1;
    for (size_t i = 0; i < inb->nshort_ids; i++) {
        uint8_t expect[8] = { 0 };
        if (inb->short_ids[i].len > 0)
            memcpy(expect, inb->short_ids[i].bytes, inb->short_ids[i].len);
        if (ct_equal(sid, expect, 8))
            return 1;
    }
    return 0;
}

int nk_srv_reality_open_session_id(const uint8_t priv[32], const uint8_t client_pub[32],
                                   const uint8_t client_random[32],
                                   const uint8_t *client_hello, size_t ch_len,
                                   uint8_t auth_key[32], uint8_t plain_out[16])
{
    if (ch_len < 71 || ch_len > SRV_CH_MAX)
        return -1;
    uint8_t shared[32], prk[32];
    if (nk_x25519_shared(shared, priv, client_pub) != 0)
        return -1;
    if (nk_hkdf_extract_sha256(client_random, 20, shared, 32, prk) != 0 ||
        nk_hkdf_expand_sha256(prk, (const uint8_t *)"REALITY", 7, auth_key, 32) != 0)
        return -1;

    uint8_t *aad = (uint8_t *)malloc(ch_len);
    if (!aad)
        return -1;
    memcpy(aad, client_hello, ch_len);
    memset(aad + 39, 0, 32);

    size_t plen = 0;
    int rc = nk_aead_open(NK_AEAD_AES256GCM, auth_key, client_random + 20, aad, ch_len,
                          client_hello + 39, 32, plain_out, &plen);
    free(aad);
    return (rc == 0 && plen == 16) ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* TLS 1.3 record framing (server side)                                */
/* ------------------------------------------------------------------ */

static int srv_write_plain_rec(int fd, uint8_t type, const uint8_t *data, size_t len)
{
    uint8_t hdr[5] = {
        type, 0x03, 0x03, (uint8_t)(len >> 8), (uint8_t)(len & 0xff)
    };
    return (nk_write_all(fd, hdr, 5) == 0 && nk_write_all(fd, data, len) == 0) ? 0 : -1;
}

static int srv_write_enc_rec(srv_reality_conn *c, int is_app, uint8_t inner_type,
                             const uint8_t *data, size_t len)
{
    while (len > 0 || inner_type == 22) {
        size_t chunk = len > 16384 ? 16384 : len;
        size_t plen = chunk + 1;
        size_t clen = plen + 16;

        c->wr_cipher[0] = 23;
        c->wr_cipher[1] = 0x03;
        c->wr_cipher[2] = 0x03;
        c->wr_cipher[3] = (uint8_t)(clen >> 8);
        c->wr_cipher[4] = (uint8_t)(clen & 0xff);

        uint8_t nonce[12];
        size_t outlen = 0;
        int rc;
        if (is_app) {
            make_nonce(c->s_ap_iv, c->s_ap_seq++, nonce);
            rc = nk_aead_ctx_seal_tls13(c->s_ap_ctx, nonce, c->wr_cipher, data, chunk,
                                        inner_type, c->wr_cipher + 5, &outlen);
        } else {
            uint8_t hs_plain[16385];
            if (chunk > 0)
                memcpy(hs_plain, data, chunk);
            hs_plain[chunk] = inner_type;
            make_nonce(c->s_hs_iv, c->s_hs_seq++, nonce);
            rc = nk_aead_seal(c->aead, c->s_hs_key, nonce, c->wr_cipher, 5, hs_plain, plen,
                              c->wr_cipher + 5, &outlen);
            nk_memzero(hs_plain, plen);
        }
        if (rc != 0 || outlen != clen)
            return -1;
        if (nk_write_all(c->fd, c->wr_cipher, 5 + clen) != 0)
            return -1;
        data += chunk;
        len -= chunk;
        if (len == 0)
            break;
    }
    return 0;
}

static int srv_read_raw_exact(srv_reality_conn *c, uint8_t *dst, size_t n)
{
    while (n > 0) {
        if (c->rd_pos == c->rd_len) {
            ssize_t r = recv(c->fd, c->rd_buf, sizeof(c->rd_buf), 0);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0)
                return -1;
            c->rd_pos = 0;
            c->rd_len = (size_t)r;
        }
        size_t avail = c->rd_len - c->rd_pos;
        size_t take = avail < n ? avail : n;
        memcpy(dst, c->rd_buf + c->rd_pos, take);
        c->rd_pos += take;
        dst += take;
        n -= take;
    }
    return 0;
}

static int srv_read_enc_rec(srv_reality_conn *c, int is_app, uint8_t *inner_type,
                            uint8_t *out, size_t *outlen)
{
    for (;;) {
        uint8_t hdr[5];
        if (srv_read_raw_exact(c, hdr, 5) != 0)
            return -1;
        size_t rlen = rd_u16(hdr + 3);
        if (rlen == 0 || rlen > SRV_MAX_REC)
            return -1;
        uint8_t enc[SRV_MAX_REC];
        if (srv_read_raw_exact(c, enc, rlen) != 0)
            return -1;
        if (hdr[0] == 20)
            continue; /* ignore middlebox ChangeCipherSpec */
        if (hdr[0] == 21)
            return -1; /* plaintext alert */
        if (hdr[0] != 23 || rlen < 17)
            return -1;

        uint8_t nonce[12];
        size_t plen = 0;
        int rc;
        if (is_app) {
            make_nonce(c->c_ap_iv, c->c_ap_seq++, nonce);
            rc = nk_aead_ctx_open(c->c_ap_ctx, nonce, hdr, 5, enc, rlen, out, &plen);
        } else {
            make_nonce(c->c_hs_iv, c->c_hs_seq++, nonce);
            rc = nk_aead_open(c->aead, c->c_hs_key, nonce, hdr, 5, enc, rlen, out, &plen);
        }
        if (rc != 0 || plen == 0)
            return -1;
        while (plen > 0 && out[plen - 1] == 0)
            plen--;
        if (plen == 0)
            return -1;
        *inner_type = out[plen - 1];
        *outlen = plen - 1;
        return 0;
    }
}

/* ------------------------------------------------------------------ */
/* Public lifecycle & accept                                           */
/* ------------------------------------------------------------------ */

nk_srv_reality_ctx *nk_srv_reality_ctx_new(const nk_srv_inbound *inb, char *err, size_t errlen)
{
    if (!inb->has_reality_priv) {
        snprintf(err, errlen, "reality: missing privateKey");
        return NULL;
    }
    nk_srv_reality_ctx *ctx = (nk_srv_reality_ctx *)calloc(1, sizeof(*ctx));
    if (!ctx) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    ctx->inb = inb;
    nk_rand_bytes(ctx->ed_seed, 32);
    nk_srv_ed25519_pubkey(ctx->ed_pub, ctx->ed_seed);
    return ctx;
}

void nk_srv_reality_ctx_free(nk_srv_reality_ctx *ctx)
{
    if (!ctx)
        return;
    memset(ctx, 0, sizeof(*ctx));
    free(ctx);
}

static int read_initial_client_hello(int fd, int timeout_ms, uint8_t *raw, size_t raw_cap,
                                     size_t *raw_len, uint8_t *ch, size_t ch_cap, size_t *ch_len)
{
    int64_t deadline = mono_ms() + (timeout_ms > 0 ? timeout_ms : 10000);
    *raw_len = 0;
    *ch_len = 0;

    size_t want_ch = 0;
    for (int recs = 0; recs < 8; recs++) {
        uint8_t hdr[5];
        if (read_exact_to(fd, hdr, 5, deadline) != 0)
            return -1;
        if (*raw_len + 5 > raw_cap)
            return -1;
        memcpy(raw + *raw_len, hdr, 5);
        *raw_len += 5;

        if (hdr[0] != 22 || hdr[1] != 0x03)
            return 0; /* not TLS handshake -> fallback with raw bytes */
        size_t rlen = rd_u16(hdr + 3);
        if (rlen == 0 || rlen > 16384 || *raw_len + rlen > raw_cap || *ch_len + rlen > ch_cap)
            return 0;

        if (read_exact_to(fd, raw + *raw_len, rlen, deadline) != 0)
            return -1;
        memcpy(ch + *ch_len, raw + *raw_len, rlen);
        *raw_len += rlen;
        *ch_len += rlen;

        if (*ch_len >= 4) {
            if (ch[0] != 1)
                return 0;
            want_ch = 4 + rd_u24(ch + 1);
            if (want_ch > ch_cap)
                return 0;
            if (*ch_len >= want_ch) {
                *ch_len = want_ch;
                return 1;
            }
        }
    }
    return 0;
}

int nk_srv_reality_accept(nk_srv_reality_ctx *ctx, int fd, int timeout_ms,
                          nk_srv_stream **out_stream, char *err, size_t errlen)
{
    *out_stream = NULL;
    uint8_t *raw = (uint8_t *)malloc(SRV_CH_MAX + 64);
    uint8_t *ch = (uint8_t *)malloc(SRV_CH_MAX);
    if (!raw || !ch) {
        free(raw);
        free(ch);
        close(fd);
        snprintf(err, errlen, "out of memory");
        return -1;
    }

    size_t raw_len = 0, ch_len = 0;
    int got_ch = read_initial_client_hello(fd, timeout_ms, raw, SRV_CH_MAX + 64, &raw_len,
                                           ch, SRV_CH_MAX, &ch_len);
    if (got_ch < 0) {
        free(raw);
        free(ch);
        close(fd);
        snprintf(err, errlen, "reality: read ClientHello failed");
        return -1;
    }

    parsed_ch pch;
    int authed = 0;
    uint8_t auth_key[32];
    uint8_t sid_plain[16];
    const uint8_t *auth_peer_pub = NULL;

    if (got_ch == 1 && parse_client_hello(ch, ch_len, &pch) == 0 && pch.has_tls13 &&
        (pch.has_chacha || pch.has_aes128) && (pch.has_x25519 || pch.has_hybrid) &&
        sni_allowed(ctx->inb, pch.sni)) {
        auth_peer_pub = pch.has_x25519 ? pch.x25519_pub : pch.hybrid_x25519;
        if (nk_srv_reality_open_session_id(ctx->inb->reality_priv, auth_peer_pub, pch.random,
                                           ch, ch_len, auth_key, sid_plain) == 0) {
            int time_ok = 1;
            if (ctx->inb->max_time_diff_ms > 0) {
                int64_t now_s = (int64_t)time(NULL);
                int64_t cli_s = (int64_t)rd_u32(sid_plain + 4);
                int64_t diff_ms = (now_s > cli_s ? now_s - cli_s : cli_s - now_s) * 1000;
                if (diff_ms > ctx->inb->max_time_diff_ms)
                    time_ok = 0;
            }
            if (time_ok && shortid_allowed(ctx->inb, sid_plain + 8))
                authed = 1;
        }
    }

    if (!authed) {
        NK_LOGD("reality: unauthenticated probe (sni=%s) -> fallback %s:%d",
                got_ch == 1 && pch.sni[0] ? pch.sni : "-",
                ctx->inb->dest_host ? ctx->inb->dest_host : "none", ctx->inb->dest_port);
        free(ch);
        fallback_splice(ctx->inb, fd, raw, raw_len);
        free(raw);
        return 0;
    }
    free(raw);

    /* Authenticated REALITY client: perform TLS 1.3 server handshake! */
    srv_reality_conn *c = (srv_reality_conn *)calloc(1, sizeof(*c));
    if (!c) {
        free(ch);
        close(fd);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    c->fd = fd;
    uint16_t suite;
    if (nk_prefer_aes()) {
        /* Server has HW AES+PCLMUL: honor client's top preference so AES-capable
         * clients negotiate HW AES-128-GCM while old phones/routers get ChaCha20. */
        suite = pch.first_suite ? pch.first_suite : (pch.has_aes128 ? 0x1301 : 0x1303);
    } else {
        suite = pch.has_chacha ? 0x1303 : 0x1301;
    }
    c->aead = suite == 0x1303 ? NK_AEAD_CHACHA20POLY1305 : NK_AEAD_AES128GCM;
    c->key_len = suite == 0x1303 ? 32 : 16;

    /* Transcript accumulator */
    size_t tr_cap = ch_len + 4096;
    uint8_t *tr = (uint8_t *)malloc(tr_cap);
    if (!tr) {
        free(ch);
        free(c);
        close(fd);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    memcpy(tr, ch, ch_len);
    size_t tr_len = ch_len;
    free(ch);

    /* Ephemeral key exchange */
    uint8_t srv_pub[32], srv_priv[32], srv_rand[32];
    nk_rand_bytes(srv_rand, 32);
    uint8_t shared[64];
    size_t shared_len = 0;
    uint8_t ks_payload[NK_MLKEM768_CT + 32];
    size_t ks_len = 0;
    uint16_t ks_group = 29;

    if (nk_x25519_keypair(srv_pub, srv_priv) != 0)
        goto fail;
    if (pch.has_hybrid) {
        uint8_t mss[32], xss[32];
        if (nk_mlkem768_encaps(ks_payload, mss, pch.hybrid_ek) != 0 ||
            nk_x25519_shared(xss, srv_priv, pch.hybrid_x25519) != 0)
            goto fail;
        memcpy(ks_payload + NK_MLKEM768_CT, srv_pub, 32);
        ks_len = NK_MLKEM768_CT + 32;
        ks_group = 4588;
        memcpy(shared, mss, 32);
        memcpy(shared + 32, xss, 32);
        shared_len = 64;
    } else {
        if (nk_x25519_shared(shared, srv_priv, pch.x25519_pub) != 0)
            goto fail;
        memcpy(ks_payload, srv_pub, 32);
        ks_len = 32;
        ks_group = 29;
        shared_len = 32;
    }

    /* Build ServerHello */
    uint8_t sh[1280];
    size_t sho = 0;
    sh[sho++] = 2; /* ServerHello */
    sho += 3;      /* len placeholder */
    sh[sho++] = 0x03;
    sh[sho++] = 0x03;
    memcpy(sh + sho, srv_rand, 32);
    sho += 32;
    sh[sho++] = 32;
    memcpy(sh + sho, pch.session_id, 32);
    sho += 32;
    sh[sho++] = (uint8_t)(suite >> 8);
    sh[sho++] = (uint8_t)(suite & 0xff);
    sh[sho++] = 0; /* compression */
    size_t ext_len = 6 + (4 + 4 + ks_len);
    sh[sho++] = (uint8_t)(ext_len >> 8);
    sh[sho++] = (uint8_t)(ext_len & 0xff);
    /* supported_versions = 0x0304 */
    sh[sho++] = 0x00; sh[sho++] = 0x2b; sh[sho++] = 0x00; sh[sho++] = 0x02;
    sh[sho++] = 0x03; sh[sho++] = 0x04;
    /* key_share */
    sh[sho++] = 0x00; sh[sho++] = 0x33;
    sh[sho++] = (uint8_t)((4 + ks_len) >> 8);
    sh[sho++] = (uint8_t)((4 + ks_len) & 0xff);
    sh[sho++] = (uint8_t)(ks_group >> 8);
    sh[sho++] = (uint8_t)(ks_group & 0xff);
    sh[sho++] = (uint8_t)(ks_len >> 8);
    sh[sho++] = (uint8_t)(ks_len & 0xff);
    memcpy(sh + sho, ks_payload, ks_len);
    sho += ks_len;
    size_t sh_body = sho - 4;
    sh[1] = (uint8_t)(sh_body >> 16);
    sh[2] = (uint8_t)(sh_body >> 8);
    sh[3] = (uint8_t)(sh_body & 0xff);

    memcpy(tr + tr_len, sh, sho);
    tr_len += sho;

    if (srv_write_plain_rec(fd, 22, sh, sho) != 0)
        goto fail;
    {
        uint8_t ccs[1] = { 1 };
        if (srv_write_plain_rec(fd, 20, ccs, 1) != 0)
            goto fail;
    }

    /* Derive handshake keys */
    uint8_t hs_secret[32], c_hs_secret[32], s_hs_secret[32];
    {
        uint8_t zeros[32] = { 0 };
        uint8_t early[32], derived[32], empty_hash[32], th[32];
        if (nk_sha256("", 0, empty_hash) != 0 ||
            nk_hkdf_extract_sha256(NULL, 0, zeros, 32, early) != 0 ||
            derive_secret_th(early, "derived", empty_hash, derived) != 0 ||
            nk_hkdf_extract_sha256(derived, 32, shared, shared_len, hs_secret) != 0 ||
            nk_sha256(tr, tr_len, th) != 0 ||
            derive_secret_th(hs_secret, "c hs traffic", th, c_hs_secret) != 0 ||
            derive_secret_th(hs_secret, "s hs traffic", th, s_hs_secret) != 0 ||
            derive_key_iv(c_hs_secret, c->key_len, c->c_hs_key, c->c_hs_iv) != 0 ||
            derive_key_iv(s_hs_secret, c->key_len, c->s_hs_key, c->s_hs_iv) != 0)
            goto fail;
    }

    /* Negotiate ALPN */
    const char *chosen_alpn = NULL;
    if (ctx->inb->network == NK_NET_GRPC) {
        if (pch.alpn_h2)
            chosen_alpn = "h2";
    } else if (ctx->inb->network == NK_NET_WS || ctx->inb->network == NK_NET_HTTPUPGRADE) {
        if (pch.alpn_h1)
            chosen_alpn = "http/1.1";
    } else if (ctx->inb->network == NK_NET_XHTTP) {
        if (pch.alpn_h2)
            chosen_alpn = "h2";
        else if (pch.alpn_h1)
            chosen_alpn = "http/1.1";
    } else {
        if (pch.alpn_h2)
            chosen_alpn = "h2";
        else if (pch.alpn_h1)
            chosen_alpn = "http/1.1";
    }

    /* Build flight: EncryptedExtensions + Certificate + CertificateVerify + Finished */
    uint8_t flight[2048];
    size_t fo = 0;

    /* 1. EncryptedExtensions */
    {
        size_t ee_start = fo;
        flight[fo++] = 8;
        fo += 3;
        if (chosen_alpn) {
            size_t al = strlen(chosen_alpn);
            size_t el = 4 + 2 + 1 + al;
            flight[fo++] = (uint8_t)(el >> 8);
            flight[fo++] = (uint8_t)(el & 0xff);
            flight[fo++] = 0x00; flight[fo++] = 0x10; /* ALPN */
            flight[fo++] = (uint8_t)((3 + al) >> 8);
            flight[fo++] = (uint8_t)((3 + al) & 0xff);
            flight[fo++] = (uint8_t)((1 + al) >> 8);
            flight[fo++] = (uint8_t)((1 + al) & 0xff);
            flight[fo++] = (uint8_t)al;
            memcpy(flight + fo, chosen_alpn, al);
            fo += al;
        } else {
            flight[fo++] = 0;
            flight[fo++] = 0;
        }
        size_t bl = fo - ee_start - 4;
        flight[ee_start + 1] = (uint8_t)(bl >> 16);
        flight[ee_start + 2] = (uint8_t)(bl >> 8);
        flight[ee_start + 3] = (uint8_t)(bl & 0xff);
    }

    /* 2. Certificate (Ed25519 cert with HMAC-SHA512(auth_key, ed_pub) signature) */
    {
        uint8_t cert_sig[64];
        if (nk_hmac_sha512(auth_key, 32, ctx->ed_pub, 32, cert_sig) != 0)
            goto fail;
        uint8_t cert_der[512];
        size_t der_len = nk_srv_build_reality_cert(cert_der, sizeof(cert_der), ctx->ed_pub,
                                                   cert_sig, pch.sni[0] ? pch.sni : "localhost");
        if (!der_len)
            goto fail;
        size_t list_len = 3 + der_len + 2;
        size_t body_len = 1 + 3 + list_len;
        flight[fo++] = 11;
        flight[fo++] = (uint8_t)(body_len >> 16);
        flight[fo++] = (uint8_t)(body_len >> 8);
        flight[fo++] = (uint8_t)(body_len & 0xff);
        flight[fo++] = 0; /* empty request context */
        flight[fo++] = (uint8_t)(list_len >> 16);
        flight[fo++] = (uint8_t)(list_len >> 8);
        flight[fo++] = (uint8_t)(list_len & 0xff);
        flight[fo++] = (uint8_t)(der_len >> 16);
        flight[fo++] = (uint8_t)(der_len >> 8);
        flight[fo++] = (uint8_t)(der_len & 0xff);
        memcpy(flight + fo, cert_der, der_len);
        fo += der_len;
        flight[fo++] = 0;
        flight[fo++] = 0; /* empty cert extensions */
    }

    /* Append EE + Certificate to transcript before signing CertificateVerify */
    if (tr_len + fo + 160 > tr_cap) {
        tr_cap = tr_len + fo + 256;
        uint8_t *ntr = (uint8_t *)realloc(tr, tr_cap);
        if (!ntr)
            goto fail;
        tr = ntr;
    }
    memcpy(tr + tr_len, flight, fo);
    tr_len += fo;

    /* 3. CertificateVerify (Ed25519 = 0x0807) */
    {
        uint8_t th_cv[32];
        if (nk_sha256(tr, tr_len, th_cv) != 0)
            goto fail;
        uint8_t cv_in[64 + 34 + 32];
        memset(cv_in, 0x20, 64);
        memcpy(cv_in + 64, "TLS 1.3, server CertificateVerify", 33);
        cv_in[64 + 33] = 0;
        memcpy(cv_in + 64 + 34, th_cv, 32);

        uint8_t cv_sig[64];
        nk_srv_ed25519_sign(cv_sig, cv_in, sizeof(cv_in), ctx->ed_seed, ctx->ed_pub);

        size_t cv_start = fo;
        flight[fo++] = 15;
        flight[fo++] = 0;
        flight[fo++] = 0;
        flight[fo++] = 68;
        flight[fo++] = 0x08;
        flight[fo++] = 0x07; /* ed25519 */
        flight[fo++] = 0x00;
        flight[fo++] = 64;
        memcpy(flight + fo, cv_sig, 64);
        fo += 64;

        memcpy(tr + tr_len, flight + cv_start, fo - cv_start);
        tr_len += fo - cv_start;
    }

    /* 4. Server Finished */
    {
        uint8_t th_fin[32], fk[32], verify[32];
        if (nk_sha256(tr, tr_len, th_fin) != 0 ||
            expand_label(s_hs_secret, "finished", NULL, 0, fk, 32) != 0 ||
            nk_hmac_sha256(fk, 32, th_fin, 32, verify) != 0)
            goto fail;
        size_t fin_start = fo;
        flight[fo++] = 20;
        flight[fo++] = 0;
        flight[fo++] = 0;
        flight[fo++] = 32;
        memcpy(flight + fo, verify, 32);
        fo += 32;

        memcpy(tr + tr_len, flight + fin_start, fo - fin_start);
        tr_len += fo - fin_start;
    }

    /* Send encrypted server flight */
    if (srv_write_enc_rec(c, 0, 22, flight, fo) != 0)
        goto fail;

    /* Derive application traffic keys (from transcript up through server Finished) */
    uint8_t th_srv_fin[32];
    {
        uint8_t zeros[32] = { 0 };
        uint8_t empty_hash[32], derived[32], master[32];
        if (nk_sha256("", 0, empty_hash) != 0 ||
            derive_secret_th(hs_secret, "derived", empty_hash, derived) != 0 ||
            nk_hkdf_extract_sha256(derived, 32, zeros, 32, master) != 0 ||
            nk_sha256(tr, tr_len, th_srv_fin) != 0 ||
            derive_secret_th(master, "c ap traffic", th_srv_fin, c->c_ap_secret) != 0 ||
            derive_secret_th(master, "s ap traffic", th_srv_fin, c->s_ap_secret) != 0 ||
            derive_key_iv(c->c_ap_secret, c->key_len, c->c_ap_key, c->c_ap_iv) != 0 ||
            derive_key_iv(c->s_ap_secret, c->key_len, c->s_ap_key, c->s_ap_iv) != 0)
            goto fail;
    }
    free(tr);
    tr = NULL;

    /* Read & verify client Finished */
    {
        uint8_t itype = 0;
        uint8_t msg[SRV_MAX_REC];
        size_t mlen = 0;
        if (srv_read_enc_rec(c, 0, &itype, msg, &mlen) != 0 || itype != 22 || mlen < 36 ||
            msg[0] != 20 || rd_u24(msg + 1) != 32) {
            snprintf(err, errlen, "reality: bad client Finished");
            goto fail;
        }
        uint8_t cfk[32], want[32];
        if (expand_label(c_hs_secret, "finished", NULL, 0, cfk, 32) != 0 ||
            nk_hmac_sha256(cfk, 32, th_srv_fin, 32, want) != 0 ||
            !ct_equal(want, msg + 4, 32)) {
            snprintf(err, errlen, "reality: client Finished MAC mismatch");
            goto fail;
        }
    }

    c->c_ap_ctx = nk_aead_ctx_new(c->aead, c->c_ap_key);
    c->s_ap_ctx = nk_aead_ctx_new(c->aead, c->s_ap_key);
    if (!c->c_ap_ctx || !c->s_ap_ctx)
        goto fail;

    nk_srv_stream *s = (nk_srv_stream *)calloc(1, sizeof(*s));
    if (!s)
        goto fail;
    s->fd = fd;
    s->kind = NK_SRV_STREAM_REALITY;
    s->impl = c;
    if (chosen_alpn)
        snprintf(s->alpn, sizeof(s->alpn), "%s", chosen_alpn);
    pthread_mutex_init(&s->wlock, NULL);
    s->wlock_init = 1;
    *out_stream = s;
    return 1;

fail:
    free(tr);
    if (c) {
        nk_aead_ctx_free(c->c_ap_ctx);
        nk_aead_ctx_free(c->s_ap_ctx);
        memset(c, 0, sizeof(*c));
        free(c);
    }
    close(fd);
    if (!err[0])
        snprintf(err, errlen, "reality: server handshake failed");
    return -1;
}

/* ------------------------------------------------------------------ */
/* Stream hooks used by server_tls.c                                   */
/* ------------------------------------------------------------------ */

static int reality_key_update(srv_reality_conn *c, int requested, nk_srv_stream *s)
{
    if (expand_label(c->c_ap_secret, "traffic upd", NULL, 0, c->c_ap_secret, 32) != 0 ||
        derive_key_iv(c->c_ap_secret, c->key_len, c->c_ap_key, c->c_ap_iv) != 0)
        return -1;
    nk_aead_ctx *new_c = nk_aead_ctx_new(c->aead, c->c_ap_key);
    if (!new_c)
        return -1;
    nk_aead_ctx_free(c->c_ap_ctx);
    c->c_ap_ctx = new_c;
    c->c_ap_seq = 0;

    if (requested) {
        pthread_mutex_lock(&s->wlock);
        uint8_t msg[5] = { 24, 0, 0, 1, 0 };
        int rc = srv_write_enc_rec(c, 1, 22, msg, sizeof(msg));
        if (rc == 0) {
            if (expand_label(c->s_ap_secret, "traffic upd", NULL, 0, c->s_ap_secret, 32) == 0 &&
                derive_key_iv(c->s_ap_secret, c->key_len, c->s_ap_key, c->s_ap_iv) == 0) {
                nk_aead_ctx *new_s = nk_aead_ctx_new(c->aead, c->s_ap_key);
                if (new_s) {
                    nk_aead_ctx_free(c->s_ap_ctx);
                    c->s_ap_ctx = new_s;
                    c->s_ap_seq = 0;
                } else {
                    rc = -1;
                }
            } else {
                rc = -1;
            }
        }
        pthread_mutex_unlock(&s->wlock);
        if (rc != 0)
            return -1;
    }
    return 0;
}

ssize_t nk_srv_reality_stream_read(nk_srv_stream *s, void *buf, size_t len)
{
    srv_reality_conn *c = (srv_reality_conn *)s->impl;
    for (;;) {
        if (c->app_pos < c->app_len) {
            size_t n = c->app_len - c->app_pos;
            if (n > len)
                n = len;
            memcpy(buf, c->app + c->app_pos, n);
            c->app_pos += n;
            return (ssize_t)n;
        }
        if (c->app_eof)
            return 0;
        uint8_t itype = 0;
        size_t n = 0;
        if (srv_read_enc_rec(c, 1, &itype, c->app, &n) != 0)
            return -1;
        if (itype == 23) {
            c->app_pos = 0;
            c->app_len = n;
        } else if (itype == 21) {
            if (n >= 2 && c->app[1] == 0) {
                c->app_eof = 1;
                return 0;
            }
            return -1;
        } else if (itype == 22) {
            size_t o = 0;
            while (o + 4 <= n) {
                uint8_t mt = c->app[o];
                size_t ml = rd_u24(c->app + o + 1);
                if (o + 4 + ml > n)
                    break;
                if (mt == 24) {
                    int req = ml >= 1 && c->app[o + 4] == 1;
                    if (reality_key_update(c, req, s) != 0)
                        return -1;
                }
                o += 4 + ml;
            }
        }
    }
}

int nk_srv_reality_stream_write(nk_srv_stream *s, const void *buf, size_t len)
{
    srv_reality_conn *c = (srv_reality_conn *)s->impl;
    return srv_write_enc_rec(c, 1, 23, (const uint8_t *)buf, len);
}

int nk_srv_reality_stream_pending(const nk_srv_stream *s)
{
    const srv_reality_conn *c = (const srv_reality_conn *)s->impl;
    return c && (c->app_pos < c->app_len || c->rd_pos < c->rd_len);
}

size_t nk_srv_reality_stream_drain_raw(nk_srv_stream *s, void *buf, size_t len)
{
    srv_reality_conn *c = (srv_reality_conn *)s->impl;
    if (!c || !buf || !len || c->rd_pos >= c->rd_len)
        return 0;
    size_t avail = c->rd_len - c->rd_pos;
    size_t take = avail < len ? avail : len;
    memcpy(buf, c->rd_buf + c->rd_pos, take);
    c->rd_pos += take;
    return take;
}

void nk_srv_reality_stream_free(nk_srv_stream *s)
{
    srv_reality_conn *c = (srv_reality_conn *)s->impl;
    if (!c)
        return;
    nk_aead_ctx_free(c->c_ap_ctx);
    nk_aead_ctx_free(c->s_ap_ctx);
    memset(c, 0, sizeof(*c));
    free(c);
    s->impl = NULL;
}
