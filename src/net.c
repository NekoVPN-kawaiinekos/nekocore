#include "nk_internal.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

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

static int resolve(const char *host, int port, struct addrinfo **res, int socktype, char *err,
                   size_t errlen)
{
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = socktype;
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%d", port);
    int rc = getaddrinfo(host, pbuf, &hints, res);
    if (rc != 0) {
        snprintf(err, errlen, "resolve %s: %s", host, gai_strerror(rc));
        return -1;
    }
    return 0;
}

int nk_tcp_listen(const char *host, int port, char *err, size_t errlen)
{
    struct addrinfo *res = NULL;
    if (resolve(host, port, &res, SOCK_STREAM, err, errlen) != 0)
        return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0)
            continue;
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 128) == 0)
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0)
        snprintf(err, errlen, "listen %s:%d: %s", host, port, strerror(errno));
    return fd;
}

/* Android 4.x cannot exclude an entire package from a VPN. The CLI
 * installs this hook before starting workers. Each outbound socket must be
 * protected by the owning VpnService before it can connect. */
static int protect_socket = -1;
static pthread_mutex_t protect_lock = PTHREAD_MUTEX_INITIALIZER;

void nk_set_protect_socket(int fd)
{
    protect_socket = fd;
}

static int protect_outbound(int fd)
{
    if (protect_socket < 0)
        return 0;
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

    struct pollfd pfd = { protect_socket, POLLIN, 0 };
    pthread_mutex_lock(&protect_lock);
    if (sendmsg(protect_socket, &msg, NK_MSG_NOSIGNAL) != 1 ||
        poll(&pfd, 1, 5000) <= 0 || recv(protect_socket, &reply, 1, 0) != 1) {
        /* Do not let a late acknowledgement authorize the next socket. */
        shutdown(protect_socket, SHUT_RDWR);
    }
    pthread_mutex_unlock(&protect_lock);
    return reply == 1 ? 0 : -1;
}

#ifdef NK_HY2
int nk_udp_connect(const char *host, int port)
{
    struct addrinfo *res;
    char err[128];
    if (resolve(host, port, &res, SOCK_DGRAM, err, sizeof(err)))
        return -1;
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, SOCK_DGRAM, 0);
        if (fd < 0)
            continue;
        if (!protect_outbound(fd) && !connect(fd, ai->ai_addr, ai->ai_addrlen) &&
            !nk_set_nonblock(fd, 1))
            break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}
#endif

/* Small thread-safe DNS cache for outbound server hostnames (60s TTL). */
#define DNS_CACHE_CAP 8
#define DNS_CACHE_TTL 60

typedef struct {
    char host[256];
    int port;
    int socktype;
    struct sockaddr_storage addr;
    socklen_t addrlen;
    time_t expires;
} dns_entry;

static dns_entry g_dns_cache[DNS_CACHE_CAP];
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

static int dns_cache_lookup(const char *host, int port, int socktype, struct sockaddr_storage *out,
                            socklen_t *outlen)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int found = 0;
    pthread_mutex_lock(&g_dns_lock);
    for (int i = 0; i < DNS_CACHE_CAP; i++) {
        dns_entry *e = &g_dns_cache[i];
        if (e->expires > ts.tv_sec && e->port == port && e->socktype == socktype &&
            !strcmp(e->host, host)) {
            *out = e->addr;
            *outlen = e->addrlen;
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_dns_lock);
    return found ? 0 : -1;
}

static void dns_cache_store(const char *host, int port, int socktype, const struct sockaddr *addr,
                            socklen_t addrlen)
{
    if (!host || strlen(host) >= sizeof(g_dns_cache[0].host) || addrlen > sizeof(struct sockaddr_storage))
        return;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    pthread_mutex_lock(&g_dns_lock);
    int slot = 0;
    time_t oldest = g_dns_cache[0].expires;
    for (int i = 0; i < DNS_CACHE_CAP; i++) {
        dns_entry *e = &g_dns_cache[i];
        if (e->port == port && e->socktype == socktype && !strcmp(e->host, host)) {
            slot = i;
            break;
        }
        if (e->expires <= ts.tv_sec) {
            slot = i;
            break;
        }
        if (e->expires < oldest) {
            oldest = e->expires;
            slot = i;
        }
    }
    dns_entry *e = &g_dns_cache[slot];
    snprintf(e->host, sizeof(e->host), "%s", host);
    e->port = port;
    e->socktype = socktype;
    memcpy(&e->addr, addr, addrlen);
    e->addrlen = addrlen;
    e->expires = ts.tv_sec + DNS_CACHE_TTL;
    pthread_mutex_unlock(&g_dns_lock);
}

static void dns_cache_invalidate(const char *host, int port, int socktype)
{
    pthread_mutex_lock(&g_dns_lock);
    for (int i = 0; i < DNS_CACHE_CAP; i++) {
        dns_entry *e = &g_dns_cache[i];
        if (e->port == port && e->socktype == socktype && !strcmp(e->host, host))
            e->expires = 0;
    }
    pthread_mutex_unlock(&g_dns_lock);
}

static int tcp_connect_addr(const struct sockaddr *addr, socklen_t addrlen, int timeout_ms,
                            int *last_errno)
{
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
    nk_set_nonblock(fd, 1);
    int rc = connect(fd, addr, addrlen);
    if (rc == 0) {
        nk_set_nonblock(fd, 0);
        return fd;
    }
    if (errno == EINPROGRESS) {
        struct pollfd pfd = { fd, POLLOUT, 0 };
        rc = poll(&pfd, 1, timeout_ms);
        if (rc > 0) {
            int soerr = 0;
            socklen_t slen = sizeof(soerr);
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen);
            if (soerr == 0) {
                nk_set_nonblock(fd, 0);
                return fd;
            }
            *last_errno = soerr;
        } else {
            *last_errno = rc == 0 ? ETIMEDOUT : errno;
        }
    } else {
        *last_errno = errno;
    }
    close(fd);
    return -1;
}

int nk_tcp_connect(const char *host, int port, int timeout_ms, char *err, size_t errlen)
{
    int last_errno = 0;
    struct sockaddr_storage ss;
    socklen_t slen = 0;

    if (parse_literal_addr(host, port, &ss, &slen) == 0) {
        int fd = tcp_connect_addr((const struct sockaddr *)&ss, slen, timeout_ms, &last_errno);
        if (fd >= 0) {
            nk_set_nodelay(fd);
            return fd;
        }
        snprintf(err, errlen, "connect %s:%d: %s", host, port, strerror(last_errno));
        return -1;
    }

    if (dns_cache_lookup(host, port, SOCK_STREAM, &ss, &slen) == 0) {
        int fd = tcp_connect_addr((const struct sockaddr *)&ss, slen, timeout_ms, &last_errno);
        if (fd >= 0) {
            nk_set_nodelay(fd);
            return fd;
        }
        if (fd == -2) {
            snprintf(err, errlen, "connect %s:%d: %s", host, port, strerror(last_errno));
            return -1;
        }
        dns_cache_invalidate(host, port, SOCK_STREAM);
    }

    struct addrinfo *res = NULL;
    if (resolve(host, port, &res, SOCK_STREAM, err, errlen) != 0)
        return -1;

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = tcp_connect_addr(ai->ai_addr, ai->ai_addrlen, timeout_ms, &last_errno);
        if (fd >= 0) {
            dns_cache_store(host, port, SOCK_STREAM, ai->ai_addr, ai->ai_addrlen);
            break;
        }
        if (fd == -2) {
            fd = -1;
            break;
        }
    }
    freeaddrinfo(res);
    if (fd < 0)
        snprintf(err, errlen, "connect %s:%d: %s", host, port, strerror(last_errno));
    else
        nk_set_nodelay(fd);
    return fd;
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
