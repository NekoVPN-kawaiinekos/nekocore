/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif

#if defined(NK_TLS_MBEDTLS)
#include <mbedtls/build_info.h>
#endif
#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#elif defined(__linux__) && (defined(__aarch64__) || defined(__arm__)) && \
      (!defined(__ANDROID__) || __ANDROID_API__ >= 21)
#include <sys/auxv.h>
#define NK_ARM_AUXV 1
#endif

int nk_cpu_has_aes_hw(void)
{
    /* GCM needs polynomial multiplication as well as accelerated AES. */
#if (defined(__x86_64__) || defined(__i386__)) && (!defined(NK_TLS_MBEDTLS) || defined(MBEDTLS_AESNI_C))
    unsigned a, b, c, d;
    return __get_cpuid(1, &a, &b, &c, &d) && (c & bit_AES) && (c & bit_PCLMUL);
#elif defined(NK_ARM_AUXV) && (!defined(NK_TLS_MBEDTLS) || defined(MBEDTLS_AESCE_C))
#if defined(__aarch64__)
    const unsigned long flags = getauxval(AT_HWCAP);
    return (flags & (1ul << 3)) && (flags & (1ul << 4)); /* AES, PMULL */
#elif defined(AT_HWCAP2)
    return (getauxval(AT_HWCAP2) & 3ul) == 3ul;
#else
    return 0;
#endif
#else
    return 0;
#endif
}

int nk_cpu_has_avx2(void)
{
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    unsigned a, b, c, d;
    if (!__get_cpuid(1, &a, &b, &c, &d))
        return 0;
    /* Require OSXSAVE (bit 27) and AVX (bit 28) */
    if (!(c & (1u << 27)) || !(c & (1u << 28)))
        return 0;
    /* Verify OS saves XMM (bit 1) + YMM (bit 2) via XGETBV(0) */
    unsigned xcr0_lo = 0, xcr0_hi = 0;
    __asm__ __volatile__("xgetbv" : "=a"(xcr0_lo), "=d"(xcr0_hi) : "c"(0));
    if ((xcr0_lo & 0x6u) != 0x6u)
        return 0;
    if (!__get_cpuid_count(7, 0, &a, &b, &c, &d))
        return 0;
    return (b & (1u << 5)) != 0; /* AVX2 */
#else
    return 0;
#endif
}

int nk_cpu_has_neon(void)
{
#if defined(__aarch64__)
    return 1;
#elif defined(NK_ARM_AUXV) && defined(__arm__)
    return (getauxval(AT_HWCAP) & (1ul << 12)) != 0; /* HWCAP_NEON */
#elif defined(__ARM_NEON)
    return 1;
#else
    return 0;
#endif
}

int nk_prefer_aes(void)
{
    const char *chacha = getenv("NEKOCORE_PREFER_CHACHA");
    return !(chacha && !strcmp(chacha, "1")) && nk_cpu_has_aes_hw();
}

static int b64val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '-' || c == '+')
        return 62;
    if (c == '_' || c == '/')
        return 63;
    return -1;
}

int nk_base64_decode(nk_arena *a, const char *in, size_t inlen, char **out, size_t *outlen)
{
    size_t cap = inlen / 4 * 3 + 4;
    unsigned char *buf = (unsigned char *)nk_arena_alloc(a, cap + 1);
    if (!buf)
        return -1;
    size_t o = 0;
    uint32_t acc = 0;
    int nbits = 0;
    for (size_t i = 0; i < inlen; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '=' )
            break;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            continue;
        int v = b64val(c);
        if (v < 0)
            return -1;
        acc = (acc << 6) | v;
        nbits += 6;
        if (nbits >= 8) {
            nbits -= 8;
            buf[o++] = (unsigned char)((acc >> nbits) & 0xFF);
        }
    }
    buf[o] = '\0';
    *out = (char *)buf;
    if (outlen)
        *outlen = o;
    return 0;
}

int nk_base64_url_decode(const char *in, size_t inlen, uint8_t *out, size_t cap, size_t *outlen)
{
    size_t o = 0;
    uint32_t acc = 0;
    int nbits = 0;
    for (size_t i = 0; i < inlen; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '=')
            break;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            continue;
        int v = b64val(c);
        if (v < 0)
            return -1;
        acc = (acc << 6) | v;
        nbits += 6;
        if (nbits >= 8) {
            nbits -= 8;
            if (o >= cap)
                return -1;
            out[o++] = (uint8_t)((acc >> nbits) & 0xFF);
        }
    }
    if (outlen)
        *outlen = o;
    return 0;
}

int nk_base64_encode_std(const void *in, size_t len, char *out, size_t cap)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const uint8_t *d = (const uint8_t *)in;
    if (len > ((SIZE_MAX - 1) / 4) * 3)
        return -1;
    size_t need = ((len / 3) + (len % 3 ? 1 : 0)) * 4;
    if (need > (size_t)INT_MAX || need + 1 > cap)
        return -1;
    size_t o = 0, i = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)d[i] << 16) | ((uint32_t)d[i + 1] << 8) | d[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = tbl[v & 63];
        i += 3;
    }
    if (len - i == 1) {
        uint32_t v = (uint32_t)d[i] << 16;
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    } else if (len - i == 2) {
        uint32_t v = ((uint32_t)d[i] << 16) | ((uint32_t)d[i + 1] << 8);
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = '=';
    }
    out[o] = '\0';
    return (int)o;
}

char *nk_base64_url_encode(nk_arena *a, const uint8_t *data, size_t len)
{
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (len > (SIZE_MAX - 2) / 4)
        return NULL;
    size_t olen = (len * 4 + 2) / 3;
    char *out = (char *)nk_arena_alloc(a, olen + 1);
    if (!out)
        return NULL;
    size_t o = 0, i = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8) | data[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = tbl[v & 63];
        i += 3;
    }
    if (len - i == 1) {
        uint32_t v = (uint32_t)data[i] << 16;
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
    } else if (len - i == 2) {
        uint32_t v = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8);
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
    }
    out[o] = '\0';
    return out;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int percent_decode(nk_arena *a, const char *in, size_t inlen, char **out,
                          size_t *outlen, int form)
{
    char *buf = (char *)nk_arena_alloc(a, inlen + 1);
    if (!buf)
        return -1;
    size_t o = 0;
    for (size_t i = 0; i < inlen; i++) {
        char c = in[i];
        if (c == '%' && i + 2 < inlen) {
            int h = hexval(in[i + 1]);
            int l = hexval(in[i + 2]);
            if (h >= 0 && l >= 0) {
                buf[o++] = (char)((h << 4) | l);
                i += 2;
                continue;
            }
        }
        if (!form && c == '%')
            return -1;
        if (form && c == '+')
            c = ' ';
        buf[o++] = c;
    }
    buf[o] = '\0';
    *out = buf;
    if (outlen)
        *outlen = o;
    return 0;
}

int nk_url_decode(nk_arena *a, const char *in, size_t inlen, char **out, size_t *outlen)
{
    return percent_decode(a, in, inlen, out, outlen, 1);
}

char *nk_uri_userinfo(nk_arena *a, const char *raw)
{
    size_t n;
    char *result;
    if (!raw || percent_decode(a, raw, strlen(raw), &result, &n, 0) || strlen(result) != n)
        return NULL;
    return result;
}

char *nk_url_encode(nk_arena *a, const char *in, size_t inlen)
{
    static const char hex[] = "0123456789ABCDEF";
    if (inlen > (SIZE_MAX - 1) / 3)
        return NULL;
    char *buf = (char *)nk_arena_alloc(a, inlen * 3 + 1);
    if (!buf)
        return NULL;
    size_t o = 0;
    for (size_t i = 0; i < inlen; i++) {
        unsigned char c = (unsigned char)in[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '.' || c == '_' || c == '~') {
            buf[o++] = (char)c;
        } else {
            buf[o++] = '%';
            buf[o++] = hex[c >> 4];
            buf[o++] = hex[c & 15];
        }
    }
    buf[o] = '\0';
    return buf;
}

/* Strip IPv6 brackets for getaddrinfo and VLESS, while leaving the
 * authority intact for HTTP Host. A bare IPv6 literal has no port. */
int nk_parse_hostport(const char *s, char host[256], int *port, int def_port)
{
    if (!s || !*s || strpbrk(s, " \t\r\n/@?#"))
        return -1;
    const char *end = s + strlen(s);
    const char *digits = NULL;
    int ipv6 = 0;
    if (*s == '[') {
        end = strchr(++s, ']');
        if (!end || (end[1] && end[1] != ':'))
            return -1;
        if (end[1])
            digits = end + 2;
        ipv6 = 1;
    } else {
        const char *colon = strchr(s, ':');
        if (strpbrk(s, "[]"))
            return -1;
        if (colon && !strchr(colon + 1, ':')) {
            end = colon;
            digits = colon + 1;
        } else if (colon) {
            ipv6 = 1;
        }
    }
    size_t n = (size_t)(end - s);
    if (!n || n >= 256)
        return -1;
    memcpy(host, s, n);
    host[n] = '\0';
    struct in6_addr ip;
    if (ipv6 && inet_pton(AF_INET6, host, &ip) != 1)
        return -1;
    *port = def_port;
    if (digits) {
        int value = 0;
        for (; *digits; digits++) {
            if (*digits < '0' || *digits > '9')
                return -1;
            value = value * 10 + (*digits - '0');
            if (value > 65535)
                return -1;
        }
        if (!value)
            return -1;
        *port = value;
    }
    return 0;
}

int nk_uuid_parse(const char *text, uint8_t out[16])
{
    if (!text || !out)
        return -1;
    int vals[32];
    int n = 0;
    for (const char *p = text; *p; p++) {
        if (*p == '-')
            continue;
        int h = hexval(*p);
        if (h < 0 || n >= 32)
            return -1;
        vals[n++] = h;
    }
    if (n != 32)
        return -1;
    for (int i = 0; i < 16; i++)
        out[i] = (uint8_t)((vals[i * 2] << 4) | vals[i * 2 + 1]);
    return 0;
}

static pthread_mutex_t g_urandom_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_urandom_fd = -1;

static int read_urandom_exact(uint8_t *p, size_t len)
{
    pthread_mutex_lock(&g_urandom_lock);
    if (g_urandom_fd < 0) {
        int flags = O_RDONLY;
#ifdef O_CLOEXEC
        flags |= O_CLOEXEC;
#endif
        int fd;
        do {
            fd = open("/dev/urandom", flags);
        } while (fd < 0 && errno == EINTR);
        if (fd >= 0) {
#ifndef O_CLOEXEC
            int f = fcntl(fd, F_GETFD);
            if (f >= 0)
                fcntl(fd, F_SETFD, f | FD_CLOEXEC);
#endif
            g_urandom_fd = fd;
        }
    }
    int fd = g_urandom_fd;
    pthread_mutex_unlock(&g_urandom_lock);
    if (fd < 0)
        return -1;

    while (len > 0) {
        ssize_t r = read(fd, p, len);
        if (r > 0) {
            p += r;
            len -= (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR)
            continue;
        return -1;
    }
    return 0;
}

int nk_rand_bytes(void *buf, size_t len)
{
    if (len == 0)
        return 0;
    if (!buf)
        return -1;
    uint8_t *p = (uint8_t *)buf;
#if defined(__linux__) && defined(SYS_getrandom)
    while (len > 0) {
        ssize_t r = syscall(SYS_getrandom, p, len, 0);
        if (r > 0) {
            p += r;
            len -= (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0 && errno == ENOSYS)
            break;
        return -1;
    }
    if (len == 0)
        return 0;
#endif
    return read_urandom_exact(p, len);
}

int nk_uuid_generate(char out[37])
{
    uint8_t b[16];
    if (nk_rand_bytes(b, sizeof(b)) != 0)
        return -1;
    b[6] = (uint8_t)((b[6] & 0x0F) | 0x40);
    b[8] = (uint8_t)((b[8] & 0x3F) | 0x80);
    snprintf(out, 37,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
             b[13], b[14], b[15]);
    return 0;
}

uint32_t nk_rand32(void)
{
    uint32_t v = 0;
    if (nk_rand_bytes(&v, sizeof(v)) != 0)
        abort();
    return v;
}

int nk_range_rand(int from, int to)
{
    if (to <= from)
        return from;
    uint64_t span = (uint64_t)((int64_t)to - (int64_t)from) + 1ULL;
    if (span > (uint64_t)UINT32_MAX + 1ULL) {
        uint64_t r = ((uint64_t)nk_rand32() << 32) | nk_rand32();
        return (int)((int64_t)from + (int64_t)(r % span));
    }
    if (span == (uint64_t)UINT32_MAX + 1ULL)
        return (int)((int64_t)from + (int64_t)nk_rand32());
    uint32_t s = (uint32_t)span;
    uint32_t limit = UINT32_MAX - (UINT32_MAX % s);
    uint32_t r;
    do {
        r = nk_rand32();
    } while (r >= limit);
    return (int)((int64_t)from + (int64_t)(r % s));
}

void nk_memzero(void *buf, size_t len)
{
    if (!buf || !len)
        return;
    volatile unsigned char *p = (volatile unsigned char *)buf;
    while (len--)
        *p++ = 0;
}

int nk_ct_memcmp(const void *a, const void *b, size_t len)
{
    const volatile unsigned char *pa = (const volatile unsigned char *)a;
    const volatile unsigned char *pb = (const volatile unsigned char *)b;
    unsigned char diff = 0;
    for (size_t i = 0; i < len; i++)
        diff |= (unsigned char)(pa[i] ^ pb[i]);
    return diff != 0;
}

int nk_has_ctl(const char *s)
{
    if (!s)
        return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20u || *p == 0x7fu)
            return 1;
    }
    return 0;
}

int nk_has_ctl_or_space(const char *s)
{
    if (!s)
        return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p <= 0x20u || *p == 0x7fu)
            return 1;
    }
    return 0;
}
