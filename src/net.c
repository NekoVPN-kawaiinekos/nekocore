/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static int protect_outbound(int fd);


int nk_set_nonblock(int fd, int on)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0)
        return -1;
    fl = on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
    return fcntl(fd, F_SETFL, fl);
}

int nk_set_nodelay(int fd)
{
    int one = 1;
    return setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

void nk_set_tcp_keepalive(int fd)
{
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
#ifdef TCP_KEEPIDLE
    int idle = 30;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
#elif defined(TCP_KEEPALIVE)
    int idle = 30;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &idle, sizeof(idle));
#endif
#ifdef TCP_KEEPINTVL
    int intvl = 10;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
#endif
#ifdef TCP_KEEPCNT
    int cnt = 3;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#endif
#if defined(__linux__) && defined(TCP_USER_TIMEOUT)
    /* Fail dead NAT / cellular sockets in 20s instead of Linux's ~15m retry tail. */
    unsigned int uto = 20000;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &uto, sizeof(uto));
#endif
}

void nk_set_tcp_window_clamp(int fd, int clamp)
{
#if defined(__linux__) && defined(TCP_WINDOW_CLAMP)
    if (clamp > 0)
        (void)setsockopt(fd, IPPROTO_TCP, TCP_WINDOW_CLAMP, &clamp, sizeof(clamp));
#else
    (void)fd;
    (void)clamp;
#endif
}

static pthread_mutex_t tcp_cc_lock = PTHREAD_MUTEX_INITIALIZER;
static char default_tcp_cc[16] = "auto";
#if defined(__linux__) && defined(TCP_CONGESTION)
/* 0 = unprobed, 1 = bbr2, 2 = bbr, 3 = unavailable (keep kernel default) */
static int auto_tcp_cc_state = 0;
#endif

int nk_tcp_cc_valid(const char *algo)
{
    if (!algo || !*algo)
        return 0;
    size_t n = 0;
    for (; algo[n]; n++) {
        unsigned char c = (unsigned char)algo[n];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '_' || c == '-';
        if (!ok || n >= 15)
            return 0;
    }
    return n > 0;
}

void nk_set_default_tcp_cc(const char *algo)
{
    pthread_mutex_lock(&tcp_cc_lock);
    if (!algo || !*algo) {
        snprintf(default_tcp_cc, sizeof(default_tcp_cc), "auto");
    } else if (nk_tcp_cc_valid(algo)) {
        snprintf(default_tcp_cc, sizeof(default_tcp_cc), "%s", algo);
    }
    pthread_mutex_unlock(&tcp_cc_lock);
}

int nk_set_tcp_congestion(int fd, const char *algo)
{
    char name[16];
    if (algo && *algo) {
        if (!nk_tcp_cc_valid(algo)) {
            errno = EINVAL;
            return -1;
        }
        snprintf(name, sizeof(name), "%s", algo);
    } else {
        pthread_mutex_lock(&tcp_cc_lock);
        snprintf(name, sizeof(name), "%s", default_tcp_cc);
        pthread_mutex_unlock(&tcp_cc_lock);
    }

    if (!strcasecmp(name, "default") || !strcasecmp(name, "system"))
        return 0;

#if defined(__linux__) && defined(TCP_CONGESTION)
    if (!strcasecmp(name, "auto")) {
        int st = __atomic_load_n(&auto_tcp_cc_state, __ATOMIC_ACQUIRE);
        if (st == 3)
            return 0;
        if (st == 1) {
            (void)setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, "bbr2", 4);
            return 0;
        }
        if (st == 2) {
            (void)setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, "bbr", 3);
            return 0;
        }
        if (setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, "bbr2", 4) == 0) {
            __atomic_store_n(&auto_tcp_cc_state, 1, __ATOMIC_RELEASE);
            NK_LOGD("tcp cc: auto-selected bbr2");
            return 0;
        }
        if (errno == EBADF || errno == ENOTSOCK)
            return -1;
        if (setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, "bbr", 3) == 0) {
            __atomic_store_n(&auto_tcp_cc_state, 2, __ATOMIC_RELEASE);
            NK_LOGD("tcp cc: auto-selected bbr");
            return 0;
        }
        if (errno == EBADF || errno == ENOTSOCK)
            return -1;
        __atomic_store_n(&auto_tcp_cc_state, 3, __ATOMIC_RELEASE);
        NK_LOGD("tcp cc: bbr unavailable (%s), keeping system default", strerror(errno));
        return 0;
    }

    if (setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, name, (socklen_t)strlen(name)) == 0)
        return 0;
    NK_LOGD("tcp cc: setsockopt(%s) failed: %s", name, strerror(errno));
    return -1;
#else
    (void)fd;
    if (!strcasecmp(name, "auto"))
        return 0;
    errno = ENOTSUP;
    return -1;
#endif
}

void nk_set_tcp_notsent_lowat(int fd, uint32_t bytes)
{
#if defined(__linux__) && defined(TCP_NOTSENT_LOWAT)
    if (bytes > 0)
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &bytes, sizeof(bytes));
#else
    (void)fd;
    (void)bytes;
#endif
}

#define DNS_CACHE_TTL 60
typedef struct {
    struct addrinfo *list;
    unsigned ttl;
    int custom;
} resolved_addrs;

static void free_resolved(resolved_addrs *ra)
{
    if (!ra->list)
        return;
    if (!ra->custom) {
        freeaddrinfo(ra->list);
    } else {
        struct addrinfo *ai = ra->list;
        while (ai) {
            struct addrinfo *next = ai->ai_next;
            free(ai->ai_addr);
            free(ai);
            ai = next;
        }
    }
    ra->list = NULL;
    ra->custom = 0;
}

#ifdef NK_ANDROID_MUSL
/* Android has no /etc/resolv.conf, so musl's getaddrinfo() cannot resolve
 * hostnames on its own. Fall back to a direct UDP A-record query when
 * getaddrinfo() fails (honoring optional NEKOCORE_DNS before public fallbacks). */
static int dns_encode_qname(const char *host, uint8_t *out, size_t cap)
{
    size_t pos = 0;
    const char *p = host;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0 || len > 63 || pos + 1 + len >= cap)
            return -1;
        out[pos++] = (uint8_t)len;
        memcpy(out + pos, p, len);
        pos += len;
        if (!dot)
            break;
        p = dot + 1;
        if (!*p)
            break;
    }
    if (pos >= cap)
        return -1;
    out[pos++] = 0;
    return (int)pos;
}

static int dns_skip_name(const uint8_t *pkt, size_t len, size_t *off)
{
    size_t i = *off;
    int jumps = 0;
    while (i < len) {
        uint8_t b = pkt[i];
        if (b == 0) {
            *off = i + 1;
            return 0;
        }
        if ((b & 0xc0) == 0xc0) {
            if (i + 1 >= len || ++jumps > 16)
                return -1;
            *off = i + 2;
            return 0;
        }
        if ((b & 0xc0) != 0)
            return -1;
        i += 1u + b;
    }
    return -1;
}

static int dns_query_server(const char *server_ip, const char *host, int port, int socktype,
                            resolved_addrs *out)
{
    struct sockaddr_in srv;
    memset(&srv, 0, sizeof(srv));
    srv.sin_family = AF_INET;
    srv.sin_port = htons(53);
    if (inet_pton(AF_INET, server_ip, &srv.sin_addr) != 1)
        return -1;

    uint8_t req[512];
    memset(req, 0, 12);
    if (nk_rand_bytes(req, 2) != 0)
        return -1;
    req[2] = 0x01; /* RD */
    req[5] = 1;    /* QDCOUNT = 1 */
    int qlen = dns_encode_qname(host, req + 12, sizeof(req) - 16);
    if (qlen < 0)
        return -1;
    size_t rlen = 12u + (size_t)qlen;
    req[rlen++] = 0; req[rlen++] = 1; /* QTYPE = A */
    req[rlen++] = 0; req[rlen++] = 1; /* QCLASS = IN */

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    if (protect_outbound(fd) != 0 || connect(fd, (struct sockaddr *)&srv, sizeof(srv)) != 0) {
        close(fd);
        return -1;
    }

    uint8_t resp[512];
    ssize_t got = -1;
    for (int attempt = 0; attempt < 2; attempt++) {
        if (send(fd, req, rlen, NK_MSG_NOSIGNAL) != (ssize_t)rlen)
            continue;
        struct pollfd pfd = { fd, POLLIN, 0 };
        int pr;
        do {
            pr = poll(&pfd, 1, 1500);
        } while (pr < 0 && errno == EINTR);
        if (pr <= 0)
            continue;
        do {
            got = recv(fd, resp, sizeof(resp), 0);
        } while (got < 0 && errno == EINTR);
        if (got >= (ssize_t)rlen && resp[0] == req[0] && resp[1] == req[1] &&
            (resp[2] & 0x80) && !(resp[2] & 0x02) &&
            resp[4] == 0 && resp[5] == 1 &&
            memcmp(resp + 12, req + 12, rlen - 12) == 0)
            break;
        got = -1;
    }
    close(fd);
    if (got < 12 || (resp[3] & 0x0f) != 0)
        return -1;

    uint16_t qdcount = (uint16_t)((resp[4] << 8) | resp[5]);
    uint16_t ancount = (uint16_t)((resp[6] << 8) | resp[7]);
    size_t off = 12;
    for (uint16_t i = 0; i < qdcount; i++) {
        if (dns_skip_name(resp, (size_t)got, &off) != 0 || off + 4 > (size_t)got)
            return -1;
        off += 4;
    }
    struct addrinfo *head = NULL, *tail = NULL;
    for (uint16_t i = 0; i < ancount && off < (size_t)got; i++) {
        if (dns_skip_name(resp, (size_t)got, &off) != 0 || off + 10 > (size_t)got)
            break;
        uint16_t rtype = (uint16_t)((resp[off] << 8) | resp[off + 1]);
        uint16_t rclass = (uint16_t)((resp[off + 2] << 8) | resp[off + 3]);
        /* Cache no longer than any A or CNAME in the response. */
        if (rclass == 1 && (rtype == 1 || rtype == 5)) {
            uint32_t ttl;
            memcpy(&ttl, resp + off + 4, sizeof(ttl));
            ttl = ntohl(ttl);
            if (ttl < out->ttl)
                out->ttl = ttl;
        }
        uint16_t rdlen = (uint16_t)((resp[off + 8] << 8) | resp[off + 9]);
        off += 10;
        if (off + rdlen > (size_t)got)
            break;
        if (rtype == 1 && rclass == 1 && rdlen == 4) {
            struct addrinfo *ai = (struct addrinfo *)calloc(1, sizeof(*ai));
            struct sockaddr_in *sin = (struct sockaddr_in *)calloc(1, sizeof(*sin));
            if (ai && sin) {
                sin->sin_family = AF_INET;
                sin->sin_port = htons((uint16_t)port);
                memcpy(&sin->sin_addr, resp + off, 4);
                ai->ai_family = AF_INET;
                ai->ai_socktype = socktype;
                ai->ai_addr = (struct sockaddr *)sin;
                ai->ai_addrlen = sizeof(*sin);
                if (!head)
                    head = tail = ai;
                else {
                    tail->ai_next = ai;
                    tail = ai;
                }
            } else {
                free(ai);
                free(sin);
            }
        }
        off += rdlen;
    }
    if (!head)
        return -1;
    out->list = head;
    out->custom = 1;
    return 0;
}

static int resolve_udp_fallback(const char *host, int port, int socktype, resolved_addrs *out)
{
    const char *env = getenv("NEKOCORE_DNS");
    if (env && *env) {
        char buf[128];
        snprintf(buf, sizeof(buf), "%s", env);
        char *save = NULL;
        for (char *tok = strtok_r(buf, ", ", &save); tok; tok = strtok_r(NULL, ", ", &save)) {
            if (dns_query_server(tok, host, port, socktype, out) == 0)
                return 0;
        }
    }
    static const char *defaults[] = { "1.1.1.1", "8.8.8.8" };
    for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); i++) {
        if (dns_query_server(defaults[i], host, port, socktype, out) == 0)
            return 0;
    }
    return -1;
}
#endif

static int resolve(const char *host, int port, resolved_addrs *res, int socktype, char *err,
                   size_t errlen)
{
    res->list = NULL;
    res->ttl = DNS_CACHE_TTL;
    res->custom = 0;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = socktype;
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%d", port);
    int rc = getaddrinfo(host, pbuf, &hints, &res->list);
    if (rc == 0)
        return 0;
#ifdef NK_ANDROID_MUSL
    if (resolve_udp_fallback(host, port, socktype, res) == 0)
        return 0;
#endif
    snprintf(err, errlen, "resolve %s: %s", host, gai_strerror(rc));
    return -1;
}

int nk_tcp_listen(const char *host, int port, char *err, size_t errlen)
{
    resolved_addrs res;
    if (resolve(host, port, &res, SOCK_STREAM, err, errlen) != 0)
        return -1;
    int fd = -1;
    for (struct addrinfo *ai = res.list; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        (void)nk_set_tcp_congestion(fd, NULL);
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 128) == 0)
            break;
        close(fd);
        fd = -1;
    }
    free_resolved(&res);
    if (fd < 0)
        snprintf(err, errlen, "listen %s:%d: %s", host, port, strerror(errno));
    return fd;
}

/* Android 4.x cannot exclude an entire package from a VPN. The CLI
 * installs this hook before starting workers. Each outbound socket must be
 * protected by the owning VpnService before it can connect. */
static int protect_socket = -1;
static uint32_t outbound_mark = 0;
static pthread_mutex_t protect_lock = PTHREAD_MUTEX_INITIALIZER;

void nk_set_protect_socket(int fd)
{
    pthread_mutex_lock(&protect_lock);
    protect_socket = fd;
    pthread_mutex_unlock(&protect_lock);
}

void nk_set_outbound_mark(uint32_t mark)
{
    __atomic_store_n(&outbound_mark, mark, __ATOMIC_RELAXED);
}

int nk_control_notify_ready(int control)
{
    if (control < 0)
        return 0;
    pthread_mutex_lock(&protect_lock);
    int rc = nk_write_all(control, "\1", 1);
    pthread_mutex_unlock(&protect_lock);
    return rc;
}

static uint64_t net_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

int nk_protect_fd(int fd)
{
    return protect_outbound(fd);
}

static int protect_outbound(int fd)
{
#if defined(__linux__) && defined(SO_MARK)
    uint32_t mark = __atomic_load_n(&outbound_mark, __ATOMIC_RELAXED);
    if (mark != 0) {
        if (setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) != 0) {
            NK_LOGW("SO_MARK 0x%x: %s", mark, strerror(errno));
            return -1;
        }
    }
#endif
    pthread_mutex_lock(&protect_lock);
    int ps = protect_socket;
    if (ps < 0) {
        pthread_mutex_unlock(&protect_lock);
        return 0;
    }
    union {
        struct cmsghdr align;
        unsigned char bytes[CMSG_SPACE(sizeof(int))];
    } ancillary = { 0 };
    unsigned char request = 2, reply = 0;
    struct iovec iov = { &request, 1 };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
                          .msg_control = ancillary.bytes, .msg_controllen = sizeof(ancillary) };
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));

    ssize_t sn;
    do {
        sn = sendmsg(ps, &msg, NK_MSG_NOSIGNAL);
    } while (sn < 0 && errno == EINTR);
    int ok = 0;
    if (sn == 1) {
        uint64_t deadline = net_mono_ms() + 5000ULL;
        int pr = 0;
        for (;;) {
            uint64_t now = net_mono_ms();
            if (now >= deadline) {
                pr = 0;
                break;
            }
            struct pollfd pfd = { ps, POLLIN, 0 };
            pr = poll(&pfd, 1, (int)(deadline - now));
            if (pr < 0 && errno == EINTR)
                continue;
            break;
        }
        if (pr > 0) {
            ssize_t rn;
            do {
                rn = recv(ps, &reply, 1, 0);
            } while (rn < 0 && errno == EINTR);
            if (rn == 1)
                ok = 1;
        }
    }
    if (!ok) {
        /* Do not let a late acknowledgement authorize the next socket. */
        shutdown(ps, SHUT_RDWR);
        reply = 0;
    }
    pthread_mutex_unlock(&protect_lock);
    return reply == 1 ? 0 : -1;
}

/* Cache successful destinations. TCP retains one alternate from the same
 * DNS answer so the cached path can still race a stalled first address. */
#define DNS_CACHE_CAP 128

typedef struct {
    union {
        struct sockaddr sa;
        struct sockaddr_in v4;
        struct sockaddr_in6 v6;
    } addr;
    socklen_t len;
} dns_target;

typedef struct {
    dns_target primary, backup;
    uint64_t used;
} dns_choices;

typedef struct {
    char *host;
    int port, socktype;
    dns_choices choices;
    uint64_t expires;
} dns_entry;

static dns_entry g_dns_cache[DNS_CACHE_CAP];
static uint64_t g_dns_tick;
static pthread_mutex_t g_dns_lock = PTHREAD_MUTEX_INITIALIZER;

static int parse_literal_addr(const char *host, int port, struct sockaddr_storage *out,
                              socklen_t *outlen)
{
    struct in_addr v4;
    if (inet_pton(AF_INET, host, &v4) == 1) {
        struct sockaddr_in *in = (struct sockaddr_in *)out;
        memset(in, 0, sizeof(*in));
        in->sin_family = AF_INET;
        in->sin_port = htons((uint16_t)port);
        in->sin_addr = v4;
        *outlen = sizeof(*in);
        return 0;
    }
    struct in6_addr v6;
    if (inet_pton(AF_INET6, host, &v6) == 1) {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)out;
        memset(in6, 0, sizeof(*in6));
        in6->sin6_family = AF_INET6;
        in6->sin6_port = htons((uint16_t)port);
        in6->sin6_addr = v6;
        *outlen = sizeof(*in6);
        return 0;
    }
    return -1;
}

static dns_entry *dns_find(const char *host, int port, int socktype)
{
    for (int i = 0; i < DNS_CACHE_CAP; i++) {
        dns_entry *e = &g_dns_cache[i];
        if (e->port == port && e->socktype == socktype && e->host && !strcmp(e->host, host))
            return e;
    }
    return NULL;
}

static int dns_cache_lookup(const char *host, int port, int socktype, dns_choices *out)
{
    pthread_mutex_lock(&g_dns_lock);
    dns_entry *e = dns_find(host, port, socktype);
    int found = e && e->expires > net_mono_ms();
    if (found) {
        e->choices.used = ++g_dns_tick;
        *out = e->choices;
    }
    pthread_mutex_unlock(&g_dns_lock);
    return found ? 0 : -1;
}

static void dns_cache_store(const char *host, int port, int socktype, const struct addrinfo *winner,
                            const struct addrinfo *list, uint64_t expires)
{
    uint64_t now = net_mono_ms();
    dns_choices choices = { 0 };
    if (expires <= now || strlen(host) > 255 || winner->ai_addrlen > sizeof(choices.primary.addr))
        return;
    memcpy(&choices.primary.addr, winner->ai_addr, winner->ai_addrlen);
    choices.primary.len = winner->ai_addrlen;
    for (const struct addrinfo *ai = list; ai; ai = ai->ai_next) {
        if ((ai->ai_family != AF_INET && ai->ai_family != AF_INET6) ||
            ai->ai_addrlen > sizeof(choices.backup.addr) ||
            (ai->ai_addrlen == winner->ai_addrlen &&
             !memcmp(ai->ai_addr, winner->ai_addr, ai->ai_addrlen)))
            continue;
        /* Prefer another address family, then a different IP on this one. */
        if (choices.backup.len && ai->ai_family == winner->ai_family)
            continue;
        memcpy(&choices.backup.addr, ai->ai_addr, ai->ai_addrlen);
        choices.backup.len = ai->ai_addrlen;
        if (ai->ai_family != winner->ai_family)
            break;
    }
    char *copy = strdup(host);
    if (!copy)
        return;
    pthread_mutex_lock(&g_dns_lock);
    dns_entry *e = dns_find(host, port, socktype);
    if (!e) {
        e = g_dns_cache;
        for (int i = 0; i < DNS_CACHE_CAP; ++i) {
            dns_entry *slot = &g_dns_cache[i];
            if (slot->expires <= now) {
                e = slot;
                break;
            }
            if (slot->choices.used < e->choices.used)
                e = slot;
        }
    }
    free(e->host);
    e->host = copy;
    e->port = port;
    e->socktype = socktype;
    choices.used = ++g_dns_tick;
    e->choices = choices;
    e->expires = expires;
    pthread_mutex_unlock(&g_dns_lock);
}

/* A late result must not overwrite a newer lookup or extend the DNS TTL. */
static void dns_cache_feedback(const char *host, int port, int socktype, uint64_t used, int promote)
{
    pthread_mutex_lock(&g_dns_lock);
    dns_entry *e = dns_find(host, port, socktype);
    if (e && e->choices.used == used) {
        if (promote) {
            dns_target old = e->choices.primary;
            e->choices.primary = e->choices.backup;
            e->choices.backup = old;
        } else {
            e->expires = 0;
        }
    }
    pthread_mutex_unlock(&g_dns_lock);
}

static int udp_connect_addr(const struct sockaddr *addr, socklen_t len)
{
    int fd = socket(addr->sa_family, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    if (!protect_outbound(fd) && !connect(fd, addr, len) && !nk_set_nonblock(fd, 1))
        return fd;
    close(fd);
    return -1;
}

int nk_udp_connect(const char *host, int port)
{
    struct sockaddr_storage ss;
    socklen_t len;
    if (!parse_literal_addr(host, port, &ss, &len))
        return udp_connect_addr((struct sockaddr *)&ss, len);
    dns_choices cached;
    if (!dns_cache_lookup(host, port, SOCK_DGRAM, &cached)) {
        int fd = udp_connect_addr(&cached.primary.addr.sa, cached.primary.len);
        if (fd >= 0)
            return fd;
        dns_cache_feedback(host, port, SOCK_DGRAM, cached.used, 0);
    }
    resolved_addrs res;
    char err[128];
    if (resolve(host, port, &res, SOCK_DGRAM, err, sizeof(err)))
        return -1;
    uint64_t expires = net_mono_ms() + res.ttl * 1000u;
    int fd = -1;
    for (struct addrinfo *ai = res.list; ai; ai = ai->ai_next) {
        fd = udp_connect_addr(ai->ai_addr, ai->ai_addrlen);
        if (fd >= 0) {
            dns_cache_store(host, port, SOCK_DGRAM, ai, NULL, expires);
            break;
        }
    }
    free_resolved(&res);
    return fd;
}

static int tcp_connect_addr(const struct sockaddr *addr, socklen_t addrlen, int timeout_ms,
                            int *last_errno, int fastopen)
{
    uint64_t deadline = timeout_ms > 0 ? net_mono_ms() + (uint64_t)timeout_ms : 0;
    int fd = socket(addr->sa_family, SOCK_STREAM, 0);
    if (fd < 0) {
        *last_errno = errno;
        return -1;
    }
    if (protect_outbound(fd) != 0) {
        *last_errno = EACCES;
        close(fd);
        return -2;
    }
    if (nk_set_nonblock(fd, 1) != 0) {
        *last_errno = errno;
        close(fd);
        return -1;
    }
    (void)nk_set_tcp_congestion(fd, NULL);
#if defined(__linux__) && defined(TCP_FASTOPEN_CONNECT)
    /* Only clients guaranteed to write first may defer SYN until send. */
    if (fastopen)
        setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, &fastopen, sizeof(fastopen));
#endif
    int rc = connect(fd, addr, addrlen);
    if (rc == 0) {
        if (nk_set_nonblock(fd, 0) != 0) {
            *last_errno = errno;
            close(fd);
            return -1;
        }
        return fd;
    }
    if (errno == EINPROGRESS || errno == EINTR) {
        for (;;) {
            int rem = -1;
            if (timeout_ms >= 0) {
                uint64_t now = net_mono_ms();
                if (now >= deadline) {
                    rc = 0;
                    break;
                }
                uint64_t diff = deadline - now;
                rem = diff > (uint64_t)INT_MAX ? INT_MAX : (int)diff;
            }
            struct pollfd pfd = { fd, POLLOUT, 0 };
            rc = poll(&pfd, 1, rem);
            if (rc < 0 && errno == EINTR)
                continue;
            break;
        }
        if (rc > 0) {
            int soerr = 0;
            socklen_t slen = sizeof(soerr);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0) {
                *last_errno = errno;
            } else if (soerr == 0) {
                if (nk_set_nonblock(fd, 0) != 0) {
                    *last_errno = errno;
                    close(fd);
                    return -1;
                }
                return fd;
            } else {
                *last_errno = soerr;
            }
        } else {
            *last_errno = rc == 0 ? ETIMEDOUT : errno;
        }
    } else {
        *last_errno = errno;
    }
    close(fd);
    return -1;
}

/* RFC 8305 Happy Eyeballs: interleave address families and stagger non-blocking
 * dials every 250 ms so a blackholed IPv6 route falls back to IPv4 quickly. */
#define HE_MAX_CANDS 8
#define HE_STAGGER_MS 250ULL

static int tcp_connect_race(struct addrinfo *list, int timeout_ms, int *last_errno, int fastopen,
                            struct addrinfo **won)
{
    struct addrinfo *v4[HE_MAX_CANDS], *v6[HE_MAX_CANDS], *cands[HE_MAX_CANDS];
    size_t n4 = 0, n6 = 0, nc = 0;
    int first_fam = list ? list->ai_family : AF_UNSPEC;
    for (struct addrinfo *ai = list; ai; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET6 && n6 < HE_MAX_CANDS)
            v6[n6++] = ai;
        else if (ai->ai_family == AF_INET && n4 < HE_MAX_CANDS)
            v4[n4++] = ai;
    }
    size_t i4 = 0, i6 = 0;
    int pick6 = (first_fam == AF_INET6);
    while (nc < HE_MAX_CANDS && (i4 < n4 || i6 < n6)) {
        if (pick6 && i6 < n6)
            cands[nc++] = v6[i6++];
        else if (!pick6 && i4 < n4)
            cands[nc++] = v4[i4++];
        else if (i6 < n6)
            cands[nc++] = v6[i6++];
        else if (i4 < n4)
            cands[nc++] = v4[i4++];
        pick6 = !pick6;
    }
    if (nc == 0)
        return -1;
    if (nc == 1) {
        int fd = tcp_connect_addr(cands[0]->ai_addr, cands[0]->ai_addrlen, timeout_ms, last_errno,
                                  fastopen);
        if (fd >= 0)
            *won = cands[0];
        return fd;
    }

    int fds[HE_MAX_CANDS];
    for (size_t i = 0; i < HE_MAX_CANDS; i++)
        fds[i] = -1;

    uint64_t now = net_mono_ms();
    uint64_t deadline = timeout_ms > 0 ? now + (uint64_t)timeout_ms : 0;
    uint64_t next_launch = now;
    size_t launched = 0, active = 0;
    int winner = -1;
    size_t winner_idx = 0;

    for (;;) {
        now = net_mono_ms();
        if (launched && timeout_ms >= 0 && now >= deadline) {
            *last_errno = ETIMEDOUT;
            break;
        }
        while (launched < nc && (active == 0 || now >= next_launch)) {
            struct addrinfo *ai = cands[launched];
            int fd = socket(ai->ai_family, SOCK_STREAM, 0);
            if (fd < 0) {
                *last_errno = errno;
                launched++;
                continue;
            }
            if (protect_outbound(fd) != 0) {
                *last_errno = EACCES;
                close(fd);
                for (size_t k = 0; k < launched; k++)
                    if (fds[k] >= 0)
                        close(fds[k]);
                return -2;
            }
            if (nk_set_nonblock(fd, 1) != 0) {
                *last_errno = errno;
                close(fd);
                launched++;
                continue;
            }
            (void)nk_set_tcp_congestion(fd, NULL);
#if defined(__linux__) && defined(TCP_FASTOPEN_CONNECT)
            if (fastopen)
                setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, &fastopen, sizeof(fastopen));
#endif
            int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
            if (rc == 0) {
                winner = fd;
                winner_idx = launched;
                break;
            }
            if (errno == EINPROGRESS || errno == EINTR) {
                fds[launched] = fd;
                active++;
                launched++;
                next_launch = now + HE_STAGGER_MS;
                break;
            }
            *last_errno = errno;
            close(fd);
            launched++;
        }
        if (winner >= 0)
            break;
        if (active == 0)
            break;
        /* Android's socket protection handshake can itself take time. */
        now = net_mono_ms();
        if (timeout_ms >= 0 && now >= deadline) {
            *last_errno = ETIMEDOUT;
            break;
        }

        struct pollfd pfds[HE_MAX_CANDS];
        size_t map[HE_MAX_CANDS];
        nfds_t nfds = 0;
        for (size_t i = 0; i < launched; i++) {
            if (fds[i] >= 0) {
                pfds[nfds].fd = fds[i];
                pfds[nfds].events = POLLOUT;
                pfds[nfds].revents = 0;
                map[nfds] = i;
                nfds++;
            }
        }
        int wait_ms = -1;
        if (timeout_ms >= 0) {
            uint64_t diff = deadline > now ? deadline - now : 0;
            wait_ms = diff > (uint64_t)INT_MAX ? INT_MAX : (int)diff;
        }
        if (launched < nc) {
            uint64_t sdiff = next_launch > now ? next_launch - now : 0;
            if (wait_ms < 0 || sdiff < (uint64_t)wait_ms)
                wait_ms = (int)sdiff;
        }
        int pr = poll(pfds, nfds, wait_ms);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            *last_errno = errno;
            break;
        }
        if (pr == 0)
            continue;
        for (nfds_t j = 0; j < nfds; j++) {
            if (!pfds[j].revents)
                continue;
            size_t idx = map[j];
            int soerr = 0;
            socklen_t slen = sizeof(soerr);
            if (getsockopt(fds[idx], SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0) {
                winner = fds[idx];
                winner_idx = idx;
                fds[idx] = -1;
                break;
            }
            *last_errno = soerr ? soerr : ECONNREFUSED;
            close(fds[idx]);
            fds[idx] = -1;
            active--;
        }
        if (winner >= 0)
            break;
    }

    for (size_t i = 0; i < HE_MAX_CANDS; i++) {
        if (fds[i] >= 0)
            close(fds[i]);
    }
    if (winner >= 0) {
        if (nk_set_nonblock(winner, 0) != 0) {
            *last_errno = errno;
            close(winner);
            return -1;
        }
        *won = cands[winner_idx];
    }
    return winner;
}

static int tcp_connect(const char *host, int port, int timeout_ms, char *err, size_t errlen,
                       int fastopen)
{
    int last_errno = 0;
    struct sockaddr_storage ss;
    socklen_t slen = 0;

    if (parse_literal_addr(host, port, &ss, &slen) == 0) {
        int fd = tcp_connect_addr((const struct sockaddr *)&ss, slen, timeout_ms, &last_errno, fastopen);
        if (fd >= 0) {
            nk_set_nodelay(fd);
            nk_set_tcp_keepalive(fd);
            return fd;
        }
        snprintf(err, errlen, "connect %s:%d: %s", host, port, strerror(last_errno));
        return -1;
    }

    struct addrinfo *won = NULL;
    dns_choices cached;
    uint64_t deadline = 0;
    if (dns_cache_lookup(host, port, SOCK_STREAM, &cached) == 0) {
        struct addrinfo backup = { .ai_family = cached.backup.addr.sa.sa_family,
                                   .ai_addr = &cached.backup.addr.sa,
                                   .ai_addrlen = cached.backup.len };
        struct addrinfo primary = { .ai_family = cached.primary.addr.sa.sa_family,
                                    .ai_addr = &cached.primary.addr.sa,
                                    .ai_addrlen = cached.primary.len,
                                    .ai_next = cached.backup.len ? &backup : NULL };
        if (timeout_ms > 0)
            deadline = net_mono_ms() + (uint64_t)timeout_ms;
        int fd = tcp_connect_race(&primary, timeout_ms, &last_errno, fastopen, &won);
        if (fd >= 0) {
            if (won == &backup)
                dns_cache_feedback(host, port, SOCK_STREAM, cached.used, 1);
            nk_set_nodelay(fd);
            nk_set_tcp_keepalive(fd);
            return fd;
        }
        if (fd == -2) {
            snprintf(err, errlen, "connect %s:%d: %s", host, port, strerror(last_errno));
            return -1;
        }
        dns_cache_feedback(host, port, SOCK_STREAM, cached.used, 0);
        if (deadline && net_mono_ms() >= deadline) {
            snprintf(err, errlen, "connect %s:%d: %s", host, port, strerror(ETIMEDOUT));
            return -1;
        }
    }

    resolved_addrs res;
    if (resolve(host, port, &res, SOCK_STREAM, err, errlen) != 0)
        return -1;

    uint64_t now = net_mono_ms();
    if (deadline) {
        if (now >= deadline) {
            free_resolved(&res);
            snprintf(err, errlen, "connect %s:%d: %s", host, port, strerror(ETIMEDOUT));
            return -1;
        }
        timeout_ms = (int)(deadline - now);
    }
    uint64_t expires = now + res.ttl * 1000u;
    int fd = tcp_connect_race(res.list, timeout_ms, &last_errno, fastopen, &won);
    if (fd >= 0) {
        dns_cache_store(host, port, SOCK_STREAM, won, res.list, expires);
    } else if (fd == -2) {
        fd = -1;
    }
    free_resolved(&res);
    if (fd < 0)
        snprintf(err, errlen, "connect %s:%d: %s", host, port, strerror(last_errno));
    else {
        nk_set_nodelay(fd);
        nk_set_tcp_keepalive(fd);
    }
    return fd;
}

int nk_tcp_connect(const char *host, int port, int timeout_ms, char *err, size_t errlen)
{
    return tcp_connect(host, port, timeout_ms, err, errlen, 0);
}

int nk_tcp_connect_http(const char *host, int port, int timeout_ms, char *err, size_t errlen)
{
    const char *opt = getenv("NEKOCORE_TFO");
    return tcp_connect(host, port, timeout_ms, err, errlen, opt && !strcmp(opt, "1"));
}

int nk_write_all(int fd, const void *buf, size_t len)
{
    const unsigned char *p = (const unsigned char *)buf;
    while (len) {
        ssize_t w = send(fd, p, len, NK_MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == 0)
            return -1;
        p += w;
        len -= (size_t)w;
    }
    return 0;
}

int nk_fd_write_all(int fd, const void *buf, size_t len)
{
    const unsigned char *p = (const unsigned char *)buf;
    while (len) {
        ssize_t w = write(fd, p, len);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == 0)
            return -1;
        p += w;
        len -= (size_t)w;
    }
    return 0;
}

int nk_read_full(int fd, void *buf, size_t len)
{
    unsigned char *p = (unsigned char *)buf;
    while (len) {
        ssize_t r = recv(fd, p, len, 0);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            return -1;
        p += r;
        len -= (size_t)r;
    }
    return 0;
}
