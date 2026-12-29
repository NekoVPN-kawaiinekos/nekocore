/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* DNSTT / NoizDNS client tunnel:
 *   DNS TXT (UDP or DoH) -> KCP stream -> Noise_NK_25519_ChaChaPoly_BLAKE2s -> smux v2
 * Single owner worker thread matching hy2.c / h2mux.c: callers receive a
 * blocking socketpair descriptor per logical stream. */

#define DNSTT_MAX_FLOWS 32
#define DNSTT_POLL_PAD 8
#define DNSTT_EDNS0_SIZE 4096
#define DNSTT_INIT_POLL_MS 500
#define DNSTT_MAX_POLL_MS 10000
#define DNSTT_KCP_TICK_MS 25
#define DNSTT_NOISE_CHUNK 4096

#define SMUX_VER 2
#define SMUX_CMD_SYN 0
#define SMUX_CMD_FIN 1
#define SMUX_CMD_PSH 2
#define SMUX_CMD_NOP 3
#define SMUX_CMD_UPD 4
#define SMUX_INIT_WIN 262144u
#define SMUX_MAX_BUF (1024u * 1024u)
#define SMUX_MAX_TOTAL_RX (2u * 1024u * 1024u)
#define SMUX_UPD_THRESH 32768u
#define SMUX_MAX_FRAME 16384u
#define SMUX_KEEPALIVE_MS 10000u
#define SMUX_KEEPALIVE_TIMEOUT_MS 35000u
#define DNSTT_MAX_RX_BUF (256u * 1024u)
#define DNSTT_KCP_BACKPRESSURE 128u

/* ================================================================== */
/* Encoding: Base32 (dnstt), Base36 (noizdns), Hex                    */
/* ================================================================== */

size_t nk_dnstt_encode_base32(const uint8_t *in, size_t len, char *out, size_t cap)
{
    static const char alpha[] = "abcdefghijklmnopqrstuvwxyz234567";
    if (!cap)
        return 0;
    size_t o = 0;
    uint32_t buf = 0;
    int bits = 0;
    for (size_t i = 0; i < len; i++) {
        buf = (buf << 8) | in[i];
        bits += 8;
        while (bits >= 5) {
            if (o + 1 >= cap)
                return 0;
            bits -= 5;
            out[o++] = alpha[(buf >> bits) & 31u];
        }
    }
    if (bits > 0) {
        if (o + 1 >= cap)
            return 0;
        out[o++] = alpha[(buf << (5 - bits)) & 31u];
    }
    out[o] = '\0';
    return o;
}

ssize_t nk_dnstt_decode_base32(const char *in, uint8_t *out, size_t cap)
{
    size_t o = 0;
    uint32_t buf = 0;
    int bits = 0;
    for (const char *p = in; *p; p++) {
        char ch = *p;
        int v = -1;
        if (ch >= 'a' && ch <= 'z')
            v = ch - 'a';
        else if (ch >= 'A' && ch <= 'Z')
            v = ch - 'A';
        else if (ch >= '2' && ch <= '7')
            v = 26 + (ch - '2');
        else if (ch == '.' || ch == '=')
            continue;
        else
            return -1;
        buf = (buf << 5) | (uint32_t)v;
        bits += 5;
        if (bits >= 8) {
            if (o >= cap)
                return -1;
            bits -= 8;
            out[o++] = (uint8_t)((buf >> bits) & 0xffu);
        }
    }
    return (ssize_t)o;
}

/* Arbitrary-precision big-endian integer -> lowercase base36 (matches BigUint::to_str_radix(36)) */
size_t nk_dnstt_encode_base36(const uint8_t *in, size_t len, char *out, size_t cap)
{
    static const char alpha[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    if (!len) {
        if (cap < 2)
            return 0;
        out[0] = '0';
        out[1] = '\0';
        return 1;
    }
    uint8_t tmp[512];
    if (len > sizeof(tmp))
        return 0;
    memcpy(tmp, in, len);
    char rev[1024];
    size_t rlen = 0;

    size_t start = 0;
    while (start < len && tmp[start] == 0)
        start++;
    if (start == len) {
        if (cap < 2)
            return 0;
        out[0] = '0';
        out[1] = '\0';
        return 1;
    }
    while (start < len) {
        uint32_t rem = 0;
        for (size_t i = start; i < len; i++) {
            uint32_t cur = (rem << 8) | tmp[i];
            tmp[i] = (uint8_t)(cur / 36u);
            rem = cur % 36u;
        }
        if (rlen >= sizeof(rev))
            return 0;
        rev[rlen++] = alpha[rem];
        while (start < len && tmp[start] == 0)
            start++;
    }
    if (rlen + 1 > cap)
        return 0;
    for (size_t i = 0; i < rlen; i++)
        out[i] = rev[rlen - 1 - i];
    out[rlen] = '\0';
    return rlen;
}

ssize_t nk_dnstt_decode_base36(const char *in, uint8_t *out, size_t cap)
{
    uint8_t acc[512];
    size_t alen = 0;
    for (const char *p = in; *p; p++) {
        char ch = *p;
        if (ch == '.')
            continue;
        int v = -1;
        if (ch >= '0' && ch <= '9')
            v = ch - '0';
        else if (ch >= 'a' && ch <= 'z')
            v = 10 + (ch - 'a');
        else if (ch >= 'A' && ch <= 'Z')
            v = 10 + (ch - 'A');
        else
            return -1;
        uint32_t carry = (uint32_t)v;
        for (size_t i = 0; i < alen; i++) {
            uint32_t cur = (uint32_t)acc[i] * 36u + carry;
            acc[i] = (uint8_t)(cur & 0xffu);
            carry = cur >> 8;
        }
        while (carry > 0) {
            if (alen >= sizeof(acc))
                return -1;
            acc[alen++] = (uint8_t)(carry & 0xffu);
            carry >>= 8;
        }
    }
    if (alen == 0) {
        if (cap < 1)
            return -1;
        out[0] = 0;
        return 1;
    }
    if (alen > cap)
        return -1;
    for (size_t i = 0; i < alen; i++)
        out[i] = acc[alen - 1 - i];
    return (ssize_t)alen;
}

static size_t encode_hex(const uint8_t *in, size_t len, char *out, size_t cap)
{
    static const char hex[] = "0123456789abcdef";
    if (len * 2 + 1 > cap)
        return 0;
    for (size_t i = 0; i < len; i++) {
        out[i * 2] = hex[in[i] >> 4];
        out[i * 2 + 1] = hex[in[i] & 0x0fu];
    }
    out[len * 2] = '\0';
    return len * 2;
}

/* ================================================================== */
/* DNS TXT query builder & response parser                            */
/* ================================================================== */

size_t nk_dnstt_dns_capacity(const char *domain, int enc_mode)
{
    if (!domain || !*domain)
        return 0;
    int cap = 255 - 1;
    const char *p = domain;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen > 0)
            cap -= (int)llen + 1;
        if (!dot)
            break;
        p = dot + 1;
    }
    if (cap <= 0)
        return 0;
    cap = cap * 63 / 64;
    if (enc_mode == NK_DNSTT_ENC_HEX)
        cap = cap / 2;
    else if (enc_mode == NK_DNSTT_ENC_BASE36)
        cap = cap * 64 / 100; /* log2(36)/8 ≈ 0.646 */
    else
        cap = cap * 5 / 8; /* Base32 */
    return cap > 0 ? (size_t)cap : 0;
}

size_t nk_dnstt_effective_mtu(const char *domain, int enc_mode, int custom_mtu)
{
    size_t cap = nk_dnstt_dns_capacity(domain, enc_mode);
    size_t max_mtu = cap > 10 ? cap - 10 : 64;
    if (custom_mtu > 32 && (size_t)custom_mtu <= max_mtu)
        return (size_t)custom_mtu;
    return max_mtu;
}

ssize_t nk_dnstt_build_query(const uint8_t client_id[8], const uint8_t *kcp_pkt, size_t kcp_len,
                             int is_poll, int enc_mode, const char *domain, uint8_t *out,
                             size_t outcap)
{
    uint8_t raw[256];
    size_t rlen = 0;
    memcpy(raw, client_id, 8);
    rlen = 8;
    if (is_poll || !kcp_pkt || !kcp_len) {
        raw[rlen++] = (uint8_t)(224 + DNSTT_POLL_PAD);
        if (nk_rand_bytes(raw + rlen, DNSTT_POLL_PAD) != 0)
            return -1;
        rlen += DNSTT_POLL_PAD;
    } else {
        if (kcp_len > 240 || rlen + 2 + kcp_len > sizeof(raw))
            return -1;
        raw[rlen++] = 224;
        raw[rlen++] = (uint8_t)kcp_len;
        memcpy(raw + rlen, kcp_pkt, kcp_len);
        rlen += kcp_len;
    }

    char enc[512];
    size_t elen = 0;
    if (enc_mode == NK_DNSTT_ENC_BASE36)
        elen = nk_dnstt_encode_base36(raw, rlen, enc, sizeof(enc));
    else if (enc_mode == NK_DNSTT_ENC_HEX)
        elen = encode_hex(raw, rlen, enc, sizeof(enc));
    else
        elen = nk_dnstt_encode_base32(raw, rlen, enc, sizeof(enc));
    if (!elen)
        return -1;

    if (outcap < 64)
        return -1;
    size_t o = 0;
    uint16_t txid = (uint16_t)nk_rand32();
    out[o++] = (uint8_t)(txid >> 8);
    out[o++] = (uint8_t)(txid & 0xffu);
    out[o++] = 0x01; /* RD=1 */
    out[o++] = 0x00;
    out[o++] = 0x00;
    out[o++] = 0x01; /* QDCOUNT=1 */
    out[o++] = 0x00;
    out[o++] = 0x00; /* ANCOUNT=0 */
    out[o++] = 0x00;
    out[o++] = 0x00; /* NSCOUNT=0 */
    out[o++] = 0x00;
    out[o++] = 0x01; /* ARCOUNT=1 (EDNS0) */

    /* Chunk encoded payload into <= 63-byte DNS labels */
    for (size_t pos = 0; pos < elen;) {
        size_t chunk = elen - pos > 63 ? 63 : elen - pos;
        if (o + 1 + chunk >= outcap)
            return -1;
        out[o++] = (uint8_t)chunk;
        memcpy(out + o, enc + pos, chunk);
        o += chunk;
        pos += chunk;
    }
    /* Append tunnel domain labels */
    const char *p = domain;
    while (p && *p) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen > 0) {
            if (llen > 63 || o + 1 + llen >= outcap)
                return -1;
            out[o++] = (uint8_t)llen;
            memcpy(out + o, p, llen);
            o += llen;
        }
        if (!dot)
            break;
        p = dot + 1;
    }
    if (o + 16 >= outcap)
        return -1;
    out[o++] = 0; /* Root label */
    /* QTYPE = TXT (16), QCLASS = IN (1) */
    out[o++] = 0;
    out[o++] = 16;
    out[o++] = 0;
    out[o++] = 1;
    /* EDNS0 OPT record */
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 41;
    out[o++] = (uint8_t)(DNSTT_EDNS0_SIZE >> 8);
    out[o++] = (uint8_t)(DNSTT_EDNS0_SIZE & 0xffu);
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 0;
    out[o++] = 0;
    return (ssize_t)o;
}

static int skip_dns_name(const uint8_t *buf, size_t len, size_t *pos)
{
    int jumps = 0;
    while (*pos < len && jumps++ < 255) {
        uint8_t l = buf[(*pos)++];
        if (l == 0)
            return 0;
        if ((l & 0xc0u) == 0xc0u) {
            if (*pos >= len)
                return -1;
            (*pos)++;
            return 0;
        }
        if ((l & 0xc0u) != 0)
            return -1;
        if (*pos + l > len)
            return -1;
        *pos += l;
    }
    return -1;
}

int nk_dnstt_parse_response(const uint8_t *resp, size_t len,
                            void (*on_pkt)(const uint8_t *pkt, size_t plen, void *ctx), void *ctx)
{
    if (len < 12)
        return -1;
    uint16_t flags = ((uint16_t)resp[2] << 8) | resp[3];
    if (!(flags & 0x8000u))
        return -1;
    if ((flags & 0x000fu) != 0)
        return -1;
    uint16_t qdcount = ((uint16_t)resp[4] << 8) | resp[5];
    uint16_t ancount = ((uint16_t)resp[6] << 8) | resp[7];

    size_t pos = 12;
    for (uint16_t i = 0; i < qdcount; i++) {
        if (skip_dns_name(resp, len, &pos) != 0 || pos + 4 > len)
            return -1;
        pos += 4;
    }

    int count = 0;
    uint8_t txt[4096];
    for (uint16_t i = 0; i < ancount; i++) {
        if (skip_dns_name(resp, len, &pos) != 0 || pos + 10 > len)
            return -1;
        uint16_t qtype = ((uint16_t)resp[pos] << 8) | resp[pos + 1];
        uint16_t rdlen = ((uint16_t)resp[pos + 8] << 8) | resp[pos + 9];
        pos += 10;
        if (pos + rdlen > len)
            return -1;
        if (qtype == 16) {
            size_t end = pos + rdlen;
            size_t tlen = 0;
            while (pos < end) {
                uint8_t slen = resp[pos++];
                if (pos + slen > end || tlen + slen > sizeof(txt))
                    return -1;
                memcpy(txt + tlen, resp + pos, slen);
                tlen += slen;
                pos += slen;
            }
            size_t r = 0;
            while (r + 2 <= tlen) {
                uint16_t plen = ((uint16_t)txt[r] << 8) | txt[r + 1];
                r += 2;
                if (r + plen > tlen)
                    break;
                if (plen > 0) {
                    on_pkt(txt + r, plen, ctx);
                    count++;
                }
                r += plen;
            }
        } else {
            pos += rdlen;
        }
    }
    return count;
}

/* ================================================================== */
/* DoH worker (optional, when doh_url is configured)                  */
/* ================================================================== */

typedef struct {
    char host[256];
    char dial_ip[256];
    int port;
    int is_tls;
    char path[512];
    const char *ca_file;
    int insecure;
    int qpipe[2]; /* main -> worker: 2-byte len + DNS query */
    int rpipe[2]; /* worker -> main: 2-byte len + DNS response */
    pthread_t thread;
    int started;
} doh_worker;

static const char *doh_bootstrap_ip(const char *host)
{
    if (!strcasecmp(host, "cloudflare-dns.com") || !strcasecmp(host, "one.one.one.one"))
        return "1.1.1.1";
    if (!strcasecmp(host, "dns.google"))
        return "8.8.8.8";
    if (!strcasecmp(host, "dns.quad9.net"))
        return "9.9.9.9";
    if (!strcasecmp(host, "doh.opendns.com"))
        return "208.67.222.222";
    if (!strcasecmp(host, "doh.adguard-dns.com"))
        return "94.140.14.14";
    if (!strcasecmp(host, "doh.mullvad.net"))
        return "194.242.2.2";
    return host;
}

static int parse_doh_url(const char *url, doh_worker *w)
{
    if (!url || nk_has_ctl_or_space(url))
        return -1;
    int tls = 1;
    const char *p = url;
    if (!strncasecmp(p, "https://", 8)) {
        tls = 1;
        p += 8;
    } else if (!strncasecmp(p, "http://", 7)) {
        tls = 0;
        p += 7;
    } else {
        return -1;
    }
    const char *slash = strchr(p, '/');
    size_t auth_len = slash ? (size_t)(slash - p) : strlen(p);
    if (!auth_len || auth_len >= 256)
        return -1;
    char auth[256];
    memcpy(auth, p, auth_len);
    auth[auth_len] = '\0';
    if (nk_parse_hostport(auth, w->host, &w->port, tls ? 443 : 80) != 0)
        return -1;
    if (w->port <= 0 || w->port > 65535 || !w->host[0] || nk_has_ctl_or_space(w->host))
        return -1;
    w->is_tls = tls;
    snprintf(w->dial_ip, sizeof(w->dial_ip), "%s", doh_bootstrap_ip(w->host));
    const char *path = slash && *slash ? slash : "/dns-query";
    if (strlen(path) >= sizeof(w->path) || nk_has_ctl_or_space(path))
        return -1;
    snprintf(w->path, sizeof(w->path), "%s", path);
    return 0;
}

static void *doh_worker_main(void *arg)
{
    doh_worker *w = (doh_worker *)arg;
    nk_hconn c;
    memset(&c, 0, sizeof(c));
    c.fd = -1;
    int conn_open = 0;

    for (;;) {
        uint8_t qbuf[1500];
        ssize_t qn;
        do {
            qn = recv(w->qpipe[0], qbuf, sizeof(qbuf), 0);
        } while (qn < 0 && errno == EINTR);
        if (qn <= 0)
            break;
        size_t qlen = (size_t)qn;

        for (int attempt = 0; attempt < 2; attempt++) {
            char err[128];
            if (!conn_open) {
                nk_tls_cfg tcfg;
                memset(&tcfg, 0, sizeof(tcfg));
                tcfg.sni = w->host;
                tcfg.alpn = "http/1.1";
                tcfg.verify = !w->insecure;
                tcfg.ca_file = w->ca_file;
                if (nk_hconn_open(&c, w->dial_ip, w->port, w->is_tls ? &tcfg : NULL, 0, err,
                                  sizeof(err)) != 0)
                    break;
                struct timeval tv = { 10, 0 };
                setsockopt(c.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                setsockopt(c.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                conn_open = 1;
            }
            char host_hdr[300];
            int def_port = w->is_tls ? 443 : 80;
            int is_v6 = strchr(w->host, ':') != NULL;
            if (w->port != def_port)
                snprintf(host_hdr, sizeof(host_hdr), is_v6 ? "[%s]:%d" : "%s:%d", w->host, w->port);
            else
                snprintf(host_hdr, sizeof(host_hdr), is_v6 ? "[%s]" : "%s", w->host);
            char hdr[1024];
            int hlen = snprintf(hdr, sizeof(hdr),
                                "POST %s HTTP/1.1\r\n"
                                "Host: %s\r\n"
                                "Content-Type: application/dns-message\r\n"
                                "Accept: application/dns-message\r\n"
                                "Content-Length: %u\r\n"
                                "Connection: keep-alive\r\n\r\n",
                                w->path, host_hdr, (unsigned)qlen);
            if (hlen <= 0 || (size_t)hlen >= sizeof(hdr) ||
                nk_hconn_write(&c, hdr, (size_t)hlen, err, sizeof(err)) != 0 ||
                nk_hconn_write(&c, qbuf, qlen, err, sizeof(err)) != 0) {
                nk_hconn_close(&c);
                conn_open = 0;
                continue;
            }
            int status = nk_hconn_read_response(&c, err, sizeof(err));
            if (status != 200) {
                nk_hconn_close(&c);
                conn_open = 0;
                continue;
            }
            uint8_t rbuf[4096];
            size_t rlen = 0;
            int body_err = 0;
            for (;;) {
                ssize_t n = nk_hconn_read_body(&c, rbuf + rlen, sizeof(rbuf) - rlen);
                if (n < 0) {
                    body_err = 1;
                    break;
                }
                if (n == 0)
                    break;
                rlen += (size_t)n;
                if (rlen >= sizeof(rbuf)) {
                    uint8_t extra;
                    ssize_t more = nk_hconn_read_body(&c, &extra, 1);
                    if (more != 0)
                        body_err = 1;
                    break;
                }
            }
            if (body_err || c.conn_close) {
                nk_hconn_close(&c);
                conn_open = 0;
            }
            if (!body_err && rlen > 0 && rlen <= sizeof(rbuf))
                (void)send(w->rpipe[1], rbuf, rlen, NK_MSG_NOSIGNAL | MSG_DONTWAIT);
            break;
        }
    }
    if (conn_open)
        nk_hconn_close(&c);
    return NULL;
}

/* ================================================================== */
/* DNSTT session owner thread (UDP/DoH + KCP + Noise NK + smux v2)    */
/* ================================================================== */

typedef struct {
    int fd;
    char host[256];
    int port;
} dnstt_req;

typedef struct {
    int fd;
    uint32_t sid;
    int dead;
    uint32_t num_read, incr;
    uint32_t num_written, peer_consumed, peer_window;
    /* pending bytes to write to local socketpair */
    uint8_t *rx;
    size_t rx_cap, rx_head, rx_len;
    /* optional SOCKS5 client handshake state when protocol=dnstt (standalone) */
    int socks_stage; /* 0=none/ready, 1=wait greeting, 2=wait reply */
    char target_host[256];
    int target_port;
    uint8_t socks_buf[264];
    size_t socks_len;
} dnstt_flow;

struct nk_dnstt {
    const nk_outbound *ob;
    const char *ca_file;
    int insecure;
    int enc_mode;
    int standalone_socks; /* 1 if protocol=dnstt and inner=socks */
    uint8_t server_pub[32];
    int control[2];
    pthread_t thread;

    /* session state owned by worker thread */
    int udp_fd;
    doh_worker *doh;
    uint8_t client_id[8];
    uint16_t txids[64];
    size_t txid_pos;
    size_t txid_cnt;
    nk_kcp *kcp;
    nk_noise_nk noise;
    enum { DS_DOWN = 0, DS_NOISE_WAIT, DS_READY } state;
    uint64_t start_ms;
    uint64_t next_poll_ms;
    uint32_t poll_delay_ms;
    uint64_t handshake_deadline_ms;
    uint64_t last_rx_ms;
    uint64_t last_nop_ms;
    int pending_polls;

    /* Noise framing buffer (from KCP) */
    uint8_t *noise_rx;
    size_t noise_rx_len, noise_rx_cap;

    /* smux framing buffer (decrypted plaintext from Noise) */
    uint8_t *smux_rx;
    size_t smux_rx_len, smux_rx_cap;
    size_t total_rx_bytes;

    uint32_t next_sid;
    unsigned tx_rr;
    dnstt_flow slots[DNSTT_MAX_FLOWS];
};

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static int parse_hex32(const char *hex, uint8_t out[32])
{
    if (!hex || strlen(hex) != 64)
        return -1;
    for (int i = 0; i < 32; i++) {
        char a = hex[i * 2], b = hex[i * 2 + 1];
        int hi = a >= '0' && a <= '9' ? a - '0'
                 : (a | 32) >= 'a' && (a | 32) <= 'f' ? (a | 32) - 'a' + 10
                                                      : -1;
        int lo = b >= '0' && b <= '9' ? b - '0'
                 : (b | 32) >= 'a' && (b | 32) <= 'f' ? (b | 32) - 'a' + 10
                                                      : -1;
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int txid_valid(const nk_dnstt *d, uint16_t id)
{
    for (size_t i = 0; i < d->txid_cnt; i++) {
        if (d->txids[i] == id)
            return 1;
    }
    return 0;
}

static void send_dns_packet(nk_dnstt *d, const uint8_t *kcp_pkt, size_t kcp_len, int is_poll)
{
    uint8_t query[600];
    ssize_t qlen = nk_dnstt_build_query(d->client_id, kcp_pkt, kcp_len, is_poll, d->enc_mode,
                                        d->ob->dnstt_domain, query, sizeof(query));
    if (qlen <= 0)
        return;
    uint16_t txid = ((uint16_t)query[0] << 8) | query[1];
    d->txids[d->txid_pos] = txid;
    d->txid_pos = (d->txid_pos + 1) % (sizeof(d->txids) / sizeof(d->txids[0]));
    if (d->txid_cnt < sizeof(d->txids) / sizeof(d->txids[0]))
        d->txid_cnt++;
    if (d->doh) {
        (void)send(d->doh->qpipe[1], query, (size_t)qlen, NK_MSG_NOSIGNAL | MSG_DONTWAIT);
    } else if (d->udp_fd >= 0) {
        (void)send(d->udp_fd, query, (size_t)qlen, NK_MSG_NOSIGNAL);
    }
    if (!is_poll) {
        d->poll_delay_ms = DNSTT_INIT_POLL_MS;
        d->next_poll_ms = mono_ms() + d->poll_delay_ms;
    }
}

static int kcp_out_cb(const uint8_t *buf, size_t len, void *user)
{
    nk_dnstt *d = (nk_dnstt *)user;
    send_dns_packet(d, buf, len, 0);
    return 0;
}

static int noise_write_bytes(nk_dnstt *d, const uint8_t *plain, size_t len)
{
    while (len > 0) {
        size_t chunk = len > DNSTT_NOISE_CHUNK ? DNSTT_NOISE_CHUNK : len;
        uint8_t frame[2 + DNSTT_NOISE_CHUNK + 16];
        size_t clen = 0;
        if (nk_noise_nk_encrypt(&d->noise, plain, chunk, frame + 2, &clen) != 0)
            return -1;
        frame[0] = (uint8_t)(clen >> 8);
        frame[1] = (uint8_t)(clen & 0xffu);
        if (nk_kcp_send(d->kcp, frame, 2 + clen) != 0)
            return -1;
        plain += chunk;
        len -= chunk;
    }
    return 0;
}

static int smux_send_frame(nk_dnstt *d, uint8_t cmd, uint32_t sid, const uint8_t *data,
                           uint16_t len)
{
    uint8_t hdr[8];
    hdr[0] = SMUX_VER;
    hdr[1] = cmd;
    hdr[2] = (uint8_t)(len & 0xffu);
    hdr[3] = (uint8_t)(len >> 8);
    hdr[4] = (uint8_t)(sid & 0xffu);
    hdr[5] = (uint8_t)((sid >> 8) & 0xffu);
    hdr[6] = (uint8_t)((sid >> 16) & 0xffu);
    hdr[7] = (uint8_t)((sid >> 24) & 0xffu);
    if (len == 0)
        return noise_write_bytes(d, hdr, 8);
    uint8_t stack[8 + 4096];
    if (8u + len <= sizeof(stack)) {
        memcpy(stack, hdr, 8);
        memcpy(stack + 8, data, len);
        return noise_write_bytes(d, stack, 8u + len);
    }
    if (noise_write_bytes(d, hdr, 8) != 0)
        return -1;
    return noise_write_bytes(d, data, len);
}

static int flow_rx_push(nk_dnstt *d, dnstt_flow *f, const uint8_t *data, size_t len)
{
    if (!len)
        return 0;
    if (d->total_rx_bytes > SMUX_MAX_TOTAL_RX || len > SMUX_MAX_TOTAL_RX - d->total_rx_bytes)
        return -1;
    if (f->rx_len + len > f->rx_cap) {
        size_t ncap = f->rx_cap ? f->rx_cap : 16384;
        while (ncap < f->rx_len + len)
            ncap <<= 1;
        if (ncap > SMUX_MAX_BUF)
            return -1;
        uint8_t *nb = (uint8_t *)malloc(ncap);
        if (!nb)
            return -1;
        if (f->rx_len) {
            size_t first = f->rx_cap - f->rx_head;
            if (first > f->rx_len)
                first = f->rx_len;
            memcpy(nb, f->rx + f->rx_head, first);
            if (f->rx_len > first)
                memcpy(nb + first, f->rx, f->rx_len - first);
        }
        free(f->rx);
        f->rx = nb;
        f->rx_cap = ncap;
        f->rx_head = 0;
    }
    size_t tail = (f->rx_head + f->rx_len) % f->rx_cap;
    size_t first = f->rx_cap - tail;
    if (first > len)
        first = len;
    memcpy(f->rx + tail, data, first);
    if (len > first)
        memcpy(f->rx, data + first, len - first);
    f->rx_len += len;
    d->total_rx_bytes += len;
    return 0;
}

static void release_flow(nk_dnstt *d, dnstt_flow *f, int send_fin)
{
    if (f->fd < 0)
        return;
    if (send_fin && d->state == DS_READY && f->sid)
        (void)smux_send_frame(d, SMUX_CMD_FIN, f->sid, NULL, 0);
    if (f->rx_len)
        d->total_rx_bytes = d->total_rx_bytes >= f->rx_len ? d->total_rx_bytes - f->rx_len : 0;
    close(f->fd);
    free(f->rx);
    memset(f, 0, sizeof(*f));
    f->fd = -1;
}

static void session_reset(nk_dnstt *d)
{
    for (int i = 0; i < DNSTT_MAX_FLOWS; i++)
        release_flow(d, &d->slots[i], 0);
    if (d->doh) {
        shutdown(d->doh->qpipe[1], SHUT_WR);
        if (d->doh->started)
            pthread_join(d->doh->thread, NULL);
        close(d->doh->qpipe[1]);
        close(d->doh->qpipe[0]);
        close(d->doh->rpipe[0]);
        close(d->doh->rpipe[1]);
        free(d->doh);
        d->doh = NULL;
    }
    if (d->udp_fd >= 0) {
        close(d->udp_fd);
        d->udp_fd = -1;
    }
    nk_kcp_free(d->kcp);
    d->kcp = NULL;
    nk_noise_nk_free(&d->noise);
    d->noise_rx_len = 0;
    d->smux_rx_len = 0;
    d->total_rx_bytes = 0;
    d->state = DS_DOWN;
    d->pending_polls = 0;
    d->txid_pos = 0;
    d->txid_cnt = 0;
}

static int session_start(nk_dnstt *d)
{
    if (nk_rand_bytes(d->client_id, sizeof(d->client_id)) != 0)
        return -1;
    /* Ensure non-zero leading byte so Base36 encoding never drops a leading zero. */
    d->client_id[0] |= 0x80u;
    d->txid_pos = 0;
    d->txid_cnt = 0;
    if (d->ob->dnstt_doh && *d->ob->dnstt_doh) {
        doh_worker *w = (doh_worker *)calloc(1, sizeof(*w));
        if (!w)
            return -1;
        w->ca_file = d->ca_file;
        w->insecure = d->insecure;
        w->qpipe[0] = w->qpipe[1] = -1;
        w->rpipe[0] = w->rpipe[1] = -1;
        if (parse_doh_url(d->ob->dnstt_doh, w) != 0 ||
            socketpair(AF_UNIX, SOCK_SEQPACKET, 0, w->qpipe) != 0 ||
            socketpair(AF_UNIX, SOCK_SEQPACKET, 0, w->rpipe) != 0) {
            if (w->qpipe[0] >= 0)
                close(w->qpipe[0]);
            if (w->qpipe[1] >= 0)
                close(w->qpipe[1]);
            if (w->rpipe[0] >= 0)
                close(w->rpipe[0]);
            if (w->rpipe[1] >= 0)
                close(w->rpipe[1]);
            free(w);
            return -1;
        }
        if (d->ob->dnstt_doh_ip && *d->ob->dnstt_doh_ip)
            snprintf(w->dial_ip, sizeof(w->dial_ip), "%s", d->ob->dnstt_doh_ip);
        nk_set_nonblock(w->qpipe[1], 1);
        nk_set_nonblock(w->rpipe[0], 1);
        nk_set_nonblock(w->rpipe[1], 1);
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setstacksize(&attr, 128 * 1024);
        int rc = pthread_create(&w->thread, &attr, doh_worker_main, w);
        pthread_attr_destroy(&attr);
        if (rc != 0) {
            close(w->qpipe[0]);
            close(w->qpipe[1]);
            close(w->rpipe[0]);
            close(w->rpipe[1]);
            free(w);
            return -1;
        }
        w->started = 1;
        d->doh = w;
    } else {
        const char *res = d->ob->dnstt_resolver && *d->ob->dnstt_resolver ? d->ob->dnstt_resolver
                                                                          : d->ob->addr;
        char host[256];
        int port = 53;
        if (nk_parse_hostport(res, host, &port, 53) != 0)
            return -1;
        d->udp_fd = nk_udp_connect(host, port);
        if (d->udp_fd < 0)
            return -1;
        nk_set_nonblock(d->udp_fd, 1);
    }

    size_t mtu = nk_dnstt_effective_mtu(d->ob->dnstt_domain, d->enc_mode, d->ob->dnstt_mtu);
    d->kcp = nk_kcp_new(0, 1, (uint32_t)mtu, kcp_out_cb, d);
    if (!d->kcp)
        return -1;

    nk_noise_nk_init_client(&d->noise, d->server_pub);
    uint8_t msg1[50];
    msg1[0] = 0;
    msg1[1] = 48;
    if (nk_noise_nk_write_msg1(&d->noise, msg1 + 2) != 0)
        return -1;

    d->start_ms = mono_ms();
    d->last_rx_ms = d->start_ms;
    d->last_nop_ms = d->start_ms;
    d->poll_delay_ms = DNSTT_INIT_POLL_MS;
    d->next_poll_ms = d->start_ms + d->poll_delay_ms;
    d->handshake_deadline_ms = d->start_ms + 15000ULL;
    d->next_sid = 1;
    d->state = DS_NOISE_WAIT;

    if (nk_kcp_send(d->kcp, msg1, sizeof(msg1)) != 0)
        return -1;
    nk_kcp_update(d->kcp, 0);
    nk_kcp_flush(d->kcp);
    return 0;
}

static int open_smux_for_flow(nk_dnstt *d, dnstt_flow *f)
{
    f->sid = d->next_sid;
    d->next_sid += 2;
    f->peer_window = SMUX_INIT_WIN;
    if (smux_send_frame(d, SMUX_CMD_SYN, f->sid, NULL, 0) != 0)
        return -1;
    if (d->standalone_socks) {
        /* Send SOCKS5 no-auth greeting over the smux stream */
        static const uint8_t greet[3] = { 0x05, 0x01, 0x00 };
        f->socks_stage = 1;
        f->socks_len = 0;
        if (smux_send_frame(d, SMUX_CMD_PSH, f->sid, greet, 3) != 0)
            return -1;
        f->num_written += 3;
    }
    return 0;
}

static int handle_socks_reply(nk_dnstt *d, dnstt_flow *f, const uint8_t *data, size_t len)
{
    size_t pos = 0;
    while (pos < len && f->socks_stage != 0) {
        if (f->socks_len < sizeof(f->socks_buf))
            f->socks_buf[f->socks_len++] = data[pos++];
        else
            return -1;
        if (f->socks_stage == 1 && f->socks_len >= 2) {
            if (f->socks_buf[0] != 5 || f->socks_buf[1] != 0)
                return -1;
            /* Send SOCKS5 CONNECT request */
            uint8_t req[280];
            size_t rlen = 0;
            req[rlen++] = 5;
            req[rlen++] = 1; /* CONNECT */
            req[rlen++] = 0;
            struct in_addr v4;
            struct in6_addr v6;
            if (inet_pton(AF_INET, f->target_host, &v4) == 1) {
                req[rlen++] = 1;
                memcpy(req + rlen, &v4, 4);
                rlen += 4;
            } else if (inet_pton(AF_INET6, f->target_host, &v6) == 1) {
                req[rlen++] = 4;
                memcpy(req + rlen, &v6, 16);
                rlen += 16;
            } else {
                size_t hlen = strlen(f->target_host);
                if (hlen == 0 || hlen > 255)
                    return -1;
                req[rlen++] = 3;
                req[rlen++] = (uint8_t)hlen;
                memcpy(req + rlen, f->target_host, hlen);
                rlen += hlen;
            }
            req[rlen++] = (uint8_t)(f->target_port >> 8);
            req[rlen++] = (uint8_t)(f->target_port & 0xff);
            if (smux_send_frame(d, SMUX_CMD_PSH, f->sid, req, (uint16_t)rlen) != 0)
                return -1;
            f->num_written += (uint32_t)rlen;
            f->socks_stage = 2;
            f->socks_len = 0;
        } else if (f->socks_stage == 2 && f->socks_len >= 4) {
            if (f->socks_buf[0] != 5 || f->socks_buf[1] != 0)
                return -1;
            size_t need = 0;
            if (f->socks_buf[3] == 1)
                need = 10;
            else if (f->socks_buf[3] == 4)
                need = 22;
            else if (f->socks_buf[3] == 3)
                need = f->socks_len >= 5 ? (size_t)7 + f->socks_buf[4] : 999;
            else
                return -1;
            if (f->socks_len >= need) {
                f->socks_stage = 0;
                f->socks_len = 0;
            }
        }
    }
    if (pos > 0) {
        f->num_read += (uint32_t)pos;
        f->incr += (uint32_t)pos;
    }
    if (pos < len)
        return flow_rx_push(d, f, data + pos, len - pos);
    return 0;
}

static dnstt_flow *find_flow(nk_dnstt *d, uint32_t sid)
{
    for (int i = 0; i < DNSTT_MAX_FLOWS; i++)
        if (d->slots[i].fd >= 0 && d->slots[i].sid == sid)
            return &d->slots[i];
    return NULL;
}

static int process_smux(nk_dnstt *d)
{
    while (d->smux_rx_len >= 8) {
        uint8_t ver = d->smux_rx[0];
        uint8_t cmd = d->smux_rx[1];
        uint16_t flen = (uint16_t)d->smux_rx[2] | ((uint16_t)d->smux_rx[3] << 8);
        uint32_t sid = (uint32_t)d->smux_rx[4] | ((uint32_t)d->smux_rx[5] << 8) |
                       ((uint32_t)d->smux_rx[6] << 16) | ((uint32_t)d->smux_rx[7] << 24);
        if (ver != SMUX_VER)
            return -1;
        if (cmd != SMUX_CMD_SYN && cmd != SMUX_CMD_FIN && cmd != SMUX_CMD_PSH &&
            cmd != SMUX_CMD_NOP && cmd != SMUX_CMD_UPD)
            return -1;
        if (d->smux_rx_len < 8u + flen)
            break;
        const uint8_t *payload = d->smux_rx + 8;
        d->last_rx_ms = mono_ms();
        dnstt_flow *f = find_flow(d, sid);
        if (cmd == SMUX_CMD_PSH && f && !f->dead) {
            int rc = f->socks_stage ? handle_socks_reply(d, f, payload, flen)
                                    : flow_rx_push(d, f, payload, flen);
            if (rc != 0)
                f->dead = 1;
        } else if (cmd == SMUX_CMD_UPD && f && flen >= 8) {
            f->peer_consumed = (uint32_t)payload[0] | ((uint32_t)payload[1] << 8) |
                               ((uint32_t)payload[2] << 16) | ((uint32_t)payload[3] << 24);
            uint32_t pwin = (uint32_t)payload[4] | ((uint32_t)payload[5] << 8) |
                            ((uint32_t)payload[6] << 16) | ((uint32_t)payload[7] << 24);
            if (pwin > SMUX_MAX_BUF)
                pwin = SMUX_MAX_BUF;
            f->peer_window = pwin;
        } else if (cmd == SMUX_CMD_FIN && f) {
            f->dead = 1;
        }
        size_t total = 8u + flen;
        memmove(d->smux_rx, d->smux_rx + total, d->smux_rx_len - total);
        d->smux_rx_len -= total;
    }
    return 0;
}

static int append_buf(uint8_t **buf, size_t *len, size_t *cap, const uint8_t *src, size_t n,
                      size_t max_cap)
{
    if (!n)
        return 0;
    if (*len > max_cap || n > max_cap - *len)
        return -1;
    if (*len + n > *cap) {
        size_t ncap = *cap ? *cap : 8192;
        while (ncap < *len + n && ncap < max_cap)
            ncap = ncap > max_cap / 2 ? max_cap : ncap << 1;
        if (ncap < *len + n)
            ncap = *len + n;
        uint8_t *nb = (uint8_t *)realloc(*buf, ncap);
        if (!nb)
            return -1;
        *buf = nb;
        *cap = ncap;
    }
    memcpy(*buf + *len, src, n);
    *len += n;
    return 0;
}

static int drain_kcp_to_noise(nk_dnstt *d)
{
    uint8_t tmp[8192];
    for (;;) {
        ssize_t n = nk_kcp_recv(d->kcp, tmp, sizeof(tmp));
        if (n <= 0)
            break;
        if (append_buf(&d->noise_rx, &d->noise_rx_len, &d->noise_rx_cap, tmp, (size_t)n,
                       DNSTT_MAX_RX_BUF) != 0)
            return -1;
    }

    while (d->noise_rx_len >= 2) {
        uint16_t mlen = ((uint16_t)d->noise_rx[0] << 8) | d->noise_rx[1];
        if (d->state == DS_NOISE_WAIT && mlen != 48) {
            NK_LOGW("dnstt: invalid Noise msg2 length %u", (unsigned)mlen);
            return -1;
        }
        if (d->state == DS_READY && (mlen < 16 || mlen > DNSTT_NOISE_CHUNK + 64)) {
            NK_LOGW("dnstt: invalid Noise frame length %u", (unsigned)mlen);
            return -1;
        }
        if (d->noise_rx_len < 2u + mlen)
            break;
        if (d->state == DS_NOISE_WAIT) {
            if (nk_noise_nk_read_msg2(&d->noise, d->noise_rx + 2) != 0) {
                NK_LOGW("dnstt: Noise NK handshake failed");
                return -1;
            }
            d->state = DS_READY;
            d->last_rx_ms = mono_ms();
            d->last_nop_ms = d->last_rx_ms;
            NK_LOGD("dnstt: Noise NK handshake complete (%s)", d->ob->dnstt_domain);
            for (int i = 0; i < DNSTT_MAX_FLOWS; i++) {
                if (d->slots[i].fd >= 0 && !d->slots[i].sid) {
                    if (open_smux_for_flow(d, &d->slots[i]) != 0)
                        return -1;
                }
            }
        } else if (d->state == DS_READY) {
            uint8_t plain[DNSTT_NOISE_CHUNK + 64];
            size_t plen = 0;
            if (nk_noise_nk_decrypt(&d->noise, d->noise_rx + 2, mlen, plain, &plen) != 0) {
                NK_LOGW("dnstt: Noise decrypt failed");
                return -1;
            }
            if (append_buf(&d->smux_rx, &d->smux_rx_len, &d->smux_rx_cap, plain, plen,
                           DNSTT_MAX_RX_BUF) != 0)
                return -1;
        }
        size_t total = 2u + mlen;
        memmove(d->noise_rx, d->noise_rx + total, d->noise_rx_len - total);
        d->noise_rx_len -= total;
    }

    if (d->state == DS_READY && d->smux_rx_len > 0)
        return process_smux(d);
    return 0;
}

static void on_dns_kcp_pkt(const uint8_t *pkt, size_t plen, void *ctx)
{
    nk_dnstt *d = (nk_dnstt *)ctx;
    (void)nk_kcp_input(d->kcp, pkt, plen);
}

static int tick(nk_dnstt *d)
{
    struct pollfd pfds[DNSTT_MAX_FLOWS + 2];
    memset(pfds, 0, sizeof(pfds));
    pfds[0].fd = d->control[1];
    pfds[0].events = POLLIN;
    pfds[1].fd = d->doh ? d->doh->rpipe[0] : d->udp_fd;
    pfds[1].events = pfds[1].fd >= 0 ? POLLIN : 0;

    int kcp_can_send = d->kcp && nk_kcp_waitsnd(d->kcp) < DNSTT_KCP_BACKPRESSURE;
    for (int i = 0; i < DNSTT_MAX_FLOWS; i++) {
        dnstt_flow *f = &d->slots[i];
        pfds[i + 2].fd = f->fd;
        if (f->fd < 0)
            continue;
        if (d->state == DS_READY && f->sid && !f->socks_stage && kcp_can_send) {
            int64_t inflight = (int64_t)(uint32_t)(f->num_written - f->peer_consumed);
            if ((int64_t)f->peer_window - inflight > 0)
                pfds[i + 2].events |= POLLIN;
        }
        if (f->rx_len > 0)
            pfds[i + 2].events |= POLLOUT;
    }

    int wait = d->state == DS_DOWN ? -1 : DNSTT_KCP_TICK_MS;
    if (d->pending_polls > 0)
        wait = 0;
    if (poll(pfds, DNSTT_MAX_FLOWS + 2, wait) < 0)
        return errno == EINTR ? 0 : -1;

    if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
        dnstt_req req;
        ssize_t rn;
        do {
            rn = recv(d->control[1], &req, sizeof(req), 0);
        } while (rn < 0 && errno == EINTR);
        if (rn != (ssize_t)sizeof(req) || req.fd < 0)
            return 1;
        int placed = 0;
        for (int i = 0; i < DNSTT_MAX_FLOWS; i++) {
            if (d->slots[i].fd < 0) {
                dnstt_flow *f = &d->slots[i];
                memset(f, 0, sizeof(*f));
                f->fd = req.fd;
                snprintf(f->target_host, sizeof(f->target_host), "%s", req.host);
                f->target_port = req.port;
                placed = 1;
                if (d->state == DS_DOWN && session_start(d) != 0)
                    return -1;
                if (d->state == DS_READY && open_smux_for_flow(d, f) != 0)
                    return -1;
                break;
            }
        }
        if (!placed)
            close(req.fd);
    }

    if (d->state == DS_DOWN)
        return 0;

    /* Read DNS responses */
    if (pfds[1].revents & POLLIN) {
        int got_pkts = 0;
        if (d->doh) {
            uint8_t rbuf[4096];
            for (int iter = 0; iter < 16; iter++) {
                ssize_t n = recv(d->doh->rpipe[0], rbuf, sizeof(rbuf), 0);
                if (n <= 0)
                    break;
                int c = nk_dnstt_parse_response(rbuf, (size_t)n, on_dns_kcp_pkt, d);
                if (c > 0)
                    got_pkts += c;
            }
        } else if (d->udp_fd >= 0) {
            uint8_t rbuf[4096];
            for (int iter = 0; iter < 32; iter++) {
                ssize_t n = recv(d->udp_fd, rbuf, sizeof(rbuf), 0);
                if (n <= 0)
                    break;
                if (n < 2 || !txid_valid(d, ((uint16_t)rbuf[0] << 8) | rbuf[1]))
                    continue;
                int c = nk_dnstt_parse_response(rbuf, (size_t)n, on_dns_kcp_pkt, d);
                if (c > 0)
                    got_pkts += c;
            }
        }
        if (got_pkts > 0) {
            if (d->pending_polls < 8)
                d->pending_polls++;
            d->poll_delay_ms = DNSTT_INIT_POLL_MS;
            d->next_poll_ms = mono_ms() + d->poll_delay_ms;
        }
    }

    uint64_t now_ms = mono_ms();
    if (d->state == DS_NOISE_WAIT && now_ms >= d->handshake_deadline_ms) {
        NK_LOGW("dnstt: handshake timeout");
        return -1;
    }

    /* Update KCP & drain decrypted stream */
    nk_kcp_update(d->kcp, (uint32_t)(now_ms - d->start_ms));
    if (nk_kcp_dead(d->kcp)) {
        NK_LOGW("dnstt: KCP dead link, resetting session");
        return -1;
    }
    if (drain_kcp_to_noise(d) != 0)
        return -1;

    /* Service local socketpair flows in two passes (smux shaper priority):
     * 1) Drain RX buffers and emit control frames (UPD/FIN/NOP) first so
     *    control traffic is never starved behind bulk PSH frames.
     * 2) Fair-queue TX (PSH) round-robin across active flows. */
    int active_flows = 0;
    for (int i = 0; i < DNSTT_MAX_FLOWS; i++) {
        dnstt_flow *f = &d->slots[i];
        if (f->fd < 0)
            continue;
        active_flows++;
        short ev = pfds[i + 2].revents;
        if (ev & (POLLERR | POLLNVAL)) {
            f->dead = 1;
            if (f->rx_len) {
                d->total_rx_bytes =
                    d->total_rx_bytes >= f->rx_len ? d->total_rx_bytes - f->rx_len : 0;
                f->rx_len = 0;
            }
        }
        if (f->rx_len > 0) {
            while (f->rx_len > 0) {
                size_t chunk = f->rx_cap - f->rx_head;
                if (chunk > f->rx_len)
                    chunk = f->rx_len;
                ssize_t n = send(f->fd, f->rx + f->rx_head, chunk, NK_MSG_NOSIGNAL);
                if (n > 0) {
                    f->rx_head = (f->rx_head + (size_t)n) % f->rx_cap;
                    f->rx_len -= (size_t)n;
                    d->total_rx_bytes =
                        d->total_rx_bytes >= (size_t)n ? d->total_rx_bytes - (size_t)n : 0;
                    f->num_read += (uint32_t)n;
                    f->incr += (uint32_t)n;
                } else if (n < 0 && errno == EINTR) {
                    continue;
                } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    break;
                } else {
                    f->dead = 1;
                    d->total_rx_bytes =
                        d->total_rx_bytes >= f->rx_len ? d->total_rx_bytes - f->rx_len : 0;
                    f->rx_len = 0;
                    break;
                }
            }
            if (f->rx_len == 0 && f->rx_cap > 65536u) {
                free(f->rx);
                f->rx = NULL;
                f->rx_cap = 0;
                f->rx_head = 0;
            }
            if (!f->dead && f->incr >= SMUX_UPD_THRESH && d->state == DS_READY) {
                f->incr = 0;
                uint8_t upd[8];
                upd[0] = (uint8_t)(f->num_read & 0xffu);
                upd[1] = (uint8_t)((f->num_read >> 8) & 0xffu);
                upd[2] = (uint8_t)((f->num_read >> 16) & 0xffu);
                upd[3] = (uint8_t)((f->num_read >> 24) & 0xffu);
                upd[4] = (uint8_t)(SMUX_MAX_BUF & 0xffu);
                upd[5] = (uint8_t)((SMUX_MAX_BUF >> 8) & 0xffu);
                upd[6] = (uint8_t)((SMUX_MAX_BUF >> 16) & 0xffu);
                upd[7] = (uint8_t)((SMUX_MAX_BUF >> 24) & 0xffu);
                (void)smux_send_frame(d, SMUX_CMD_UPD, f->sid, upd, 8);
            }
        }
        if (f->dead && f->rx_len == 0)
            release_flow(d, f, 1);
    }

    /* smux v2 NOP keepalive & dead-peer detection */
    now_ms = mono_ms();
    if (d->state == DS_READY && active_flows > 0) {
        if (now_ms >= d->last_rx_ms && now_ms - d->last_rx_ms >= SMUX_KEEPALIVE_TIMEOUT_MS) {
            NK_LOGW("dnstt: smux keepalive timeout, resetting session");
            return -1;
        }
        if (now_ms >= d->last_rx_ms && now_ms - d->last_rx_ms >= SMUX_KEEPALIVE_MS &&
            now_ms >= d->last_nop_ms && now_ms - d->last_nop_ms >= SMUX_KEEPALIVE_MS) {
            d->last_nop_ms = now_ms;
            (void)smux_send_frame(d, SMUX_CMD_NOP, 0, NULL, 0);
        }
    }

    unsigned start = d->tx_rr % DNSTT_MAX_FLOWS;
    for (unsigned step = 0; step < DNSTT_MAX_FLOWS; step++) {
        int i = (int)((start + step) % DNSTT_MAX_FLOWS);
        dnstt_flow *f = &d->slots[i];
        if (f->fd < 0 || f->dead)
            continue;
        short ev = pfds[i + 2].revents;
        if ((ev & POLLIN) && d->state == DS_READY && f->sid && !f->socks_stage &&
            nk_kcp_waitsnd(d->kcp) < DNSTT_KCP_BACKPRESSURE) {
            int64_t inflight = (int64_t)(uint32_t)(f->num_written - f->peer_consumed);
            int64_t win = (int64_t)f->peer_window - inflight;
            if (win > 0) {
                size_t want = (uint64_t)win > SMUX_MAX_FRAME ? SMUX_MAX_FRAME : (size_t)win;
                uint8_t buf[SMUX_MAX_FRAME];
                ssize_t n = recv(f->fd, buf, want, 0);
                if (n > 0) {
                    if (smux_send_frame(d, SMUX_CMD_PSH, f->sid, buf, (uint16_t)n) != 0)
                        return -1;
                    f->num_written += (uint32_t)n;
                    d->tx_rr = (unsigned)(i + 1) % DNSTT_MAX_FLOWS;
                } else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                    f->dead = 1;
                    if (f->rx_len == 0)
                        release_flow(d, f, 1);
                }
            }
        }
    }

    nk_kcp_flush(d->kcp);

    /* Prompt server with poll queries (slow-start burst or exponential backoff) */
    if (d->pending_polls > 0) {
        d->pending_polls--;
        send_dns_packet(d, NULL, 0, 1);
    } else if (mono_ms() >= d->next_poll_ms) {
        send_dns_packet(d, NULL, 0, 1);
        d->poll_delay_ms = d->poll_delay_ms * 2;
        if (d->poll_delay_ms > DNSTT_MAX_POLL_MS)
            d->poll_delay_ms = DNSTT_MAX_POLL_MS;
        d->next_poll_ms = mono_ms() + d->poll_delay_ms;
    }
    return 0;
}

static void *dnstt_worker(void *arg)
{
    nk_dnstt *d = (nk_dnstt *)arg;
    for (;;) {
        int rc = tick(d);
        if (rc == 0)
            continue;
        session_reset(d);
        if (rc > 0)
            return NULL;
    }
}

nk_dnstt *nk_dnstt_new(const nk_outbound *ob, const char *ca_file, int insecure)
{
    if (!ob || !ob->dnstt_domain || !*ob->dnstt_domain || !ob->dnstt_pubkey)
        return NULL;
    nk_dnstt *d = (nk_dnstt *)calloc(1, sizeof(*d));
    if (!d)
        return NULL;
    if (parse_hex32(ob->dnstt_pubkey, d->server_pub) != 0) {
        free(d);
        return NULL;
    }
    d->ob = ob;
    d->ca_file = ca_file;
    d->insecure = insecure || ob->allow_insecure;
    d->enc_mode = ob->dnstt_enc;
    d->standalone_socks = (ob->network == NK_NET_DNSTT && (!ob->uuid || !*ob->uuid) &&
                           !ob->dnstt_raw);
    d->udp_fd = -1;
    for (int i = 0; i < DNSTT_MAX_FLOWS; i++)
        d->slots[i].fd = -1;
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, d->control) != 0) {
        free(d);
        return NULL;
    }
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 128 * 1024);
    int rc = pthread_create(&d->thread, &attr, dnstt_worker, d);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        close(d->control[0]);
        close(d->control[1]);
        free(d);
        return NULL;
    }
    return d;
}

void nk_dnstt_stop(nk_dnstt *d)
{
    if (d)
        shutdown(d->control[0], SHUT_WR);
}

void nk_dnstt_free(nk_dnstt *d)
{
    if (!d)
        return;
    nk_dnstt_stop(d);
    pthread_join(d->thread, NULL);
    close(d->control[0]);
    close(d->control[1]);
    free(d->noise_rx);
    free(d->smux_rx);
    free(d);
}

int nk_dnstt_open(nk_dnstt *d, const char *host, int port)
{
    if (!d)
        return -1;
    dnstt_req req;
    memset(&req, 0, sizeof(req));
    snprintf(req.host, sizeof(req.host), "%s", host ? host : "");
    req.port = port;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0)
        return -1;
    req.fd = pair[1];
    struct timeval limit = { 15, 0 };
    setsockopt(pair[0], SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
    if (nk_set_nonblock(req.fd, 1) ||
        send(d->control[0], &req, sizeof(req), NK_MSG_NOSIGNAL | MSG_DONTWAIT) != sizeof(req)) {
        close(pair[0]);
        close(pair[1]);
        return -1;
    }
    return pair[0];
}
