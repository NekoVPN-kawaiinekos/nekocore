#include "nk_internal.h"

#include <fcntl.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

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
    int acc = 0, nbits = 0;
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
    int acc = 0, nbits = 0;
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
    size_t need = (len + 2) / 3 * 4;
    if (need + 1 > cap)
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

int nk_url_decode(nk_arena *a, const char *in, size_t inlen, char **out, size_t *outlen)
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
        if (c == '+')
            c = ' ';
        buf[o++] = c;
    }
    buf[o] = '\0';
    *out = buf;
    if (outlen)
        *outlen = o;
    return 0;
}

char *nk_url_encode(nk_arena *a, const char *in, size_t inlen)
{
    static const char hex[] = "0123456789ABCDEF";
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

int nk_parse_hostport(const char *s, char **host, int *port, int def_port, nk_arena *a)
{
    if (!s || !*s)
        return -1;
    const char *h = s;
    const char *p = NULL;
    if (*s == '[') {
        const char *close = strchr(s, ']');
        if (!close)
            return -1;
        h = s + 1;
        if (close[1] == ':')
            p = close + 2;
        *host = nk_arena_strndup(a, h, (size_t)(close - h));
    } else {
        const char *colon = strrchr(s, ':');
        if (colon && strchr(s, ':') == colon) {
            p = colon + 1;
            *host = nk_arena_strndup(a, s, (size_t)(colon - s));
        } else {
            *host = nk_arena_strdup(a, s);
        }
    }
    *port = def_port;
    if (p && *p) {
        char *end = NULL;
        long v = strtol(p, &end, 10);
        if (!end || *end || v <= 0 || v > 65535)
            return -1;
        *port = (int)v;
    }
    return *host ? 0 : -1;
}

int nk_uuid_parse(const char *text, uint8_t out[16])
{
    int vals[32];
    int n = 0;
    for (const char *p = text; *p && n < 32; p++) {
        if (*p == '-')
            continue;
        int h = hexval(*p);
        if (h < 0)
            return -1;
        vals[n++] = h;
    }
    if (n != 32)
        return -1;
    for (int i = 0; i < 16; i++)
        out[i] = (uint8_t)((vals[i * 2] << 4) | vals[i * 2 + 1]);
    return 0;
}

void nk_rand_bytes(void *buf, size_t len)
{
    int flags = O_RDONLY;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open("/dev/urandom", flags);
    if (fd >= 0) {
        size_t got = 0;
        while (got < len) {
            ssize_t r = read(fd, (char *)buf + got, len - got);
            if (r <= 0)
                break;
            got += (size_t)r;
        }
        close(fd);
        if (got == len)
            return;
    }
    /* Fallback for odd environments. */
    static uint64_t seed;
    if (!seed)
        seed = (uint64_t)time(NULL) ^ (uint64_t)(uintptr_t)&seed;
    for (size_t i = 0; i < len; i++) {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        ((uint8_t *)buf)[i] = (uint8_t)seed;
    }
}

int nk_uuid_generate(char out[37])
{
    uint8_t b[16];
    nk_rand_bytes(b, sizeof(b));
    b[6] = (uint8_t)((b[6] & 0x0F) | 0x40);
    b[8] = (uint8_t)((b[8] & 0x3F) | 0x80);
    snprintf(out, 37,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
             b[13], b[14], b[15]);
    return 0;
}

static pthread_once_t rand_once = PTHREAD_ONCE_INIT;

static void rand_init(void)
{
    unsigned seed = 0;
    nk_rand_bytes(&seed, sizeof(seed));
    srand(seed);
}

uint32_t nk_rand32(void)
{
    pthread_once(&rand_once, rand_init);
    return ((uint32_t)rand() << 16) ^ (uint32_t)rand();
}

int nk_range_rand(int from, int to)
{
    if (to <= from)
        return from;
    return from + (int)(nk_rand32() % (uint32_t)(to - from + 1));
}
