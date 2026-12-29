/* SPDX-License-Identifier: MPL-2.0 */
/* GNU ld wrappers keep the test offline and make 60 seconds pass instantly. */
#include "nk_internal.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

static int queries;
static time_t clock_offset;
static int stalled[2], stall_primary, primary_attempts;

int __real_getaddrinfo(const char *, const char *, const struct addrinfo *, struct addrinfo **);
int __real_clock_gettime(clockid_t, struct timespec *);
int __real_connect(int, const struct sockaddr *, socklen_t);

int __wrap_getaddrinfo(const char *host, const char *service, const struct addrinfo *hints,
                       struct addrinfo **out)
{
    __atomic_add_fetch(&queries, 1, __ATOMIC_RELAXED);
    if (strcmp(host, "handoff.test") && strcmp(host, "single.test"))
        return __real_getaddrinfo("127.0.0.1", service, hints, out);
    int rc = __real_getaddrinfo("127.0.0.2", service, hints, out);
    if (rc == 0 && !strcmp(host, "handoff.test")) {
        rc = __real_getaddrinfo("127.0.0.1", service, hints, &(*out)->ai_next);
        if (rc != 0)
            freeaddrinfo(*out);
    }
    return rc;
}

/* Model a network change without contacting an external host. Both IPs
 * initially reach one listener. Later the first address never responds. */
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (addr->sa_family == AF_INET &&
        ((const struct sockaddr_in *)addr)->sin_addr.s_addr == htonl(0x7f000002)) {
        primary_attempts++;
        if (stall_primary) {
            /* The read end of an open pipe never signals POLLOUT. */
            if (dup2(stalled[0], fd) < 0)
                abort();
            errno = EINPROGRESS;
            return -1;
        }
        struct sockaddr_in local = *(const struct sockaddr_in *)addr;
        local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        return __real_connect(fd, (const struct sockaddr *)&local, sizeof(local));
    }
    return __real_connect(fd, addr, len);
}

int __wrap_clock_gettime(clockid_t clock, struct timespec *ts)
{
    int rc = __real_clock_gettime(clock, ts);
    if (!rc && clock == CLOCK_MONOTONIC)
        ts->tv_sec += clock_offset;
    return rc;
}

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "failed: %s\n", #expr); exit(1); } } while (0)

static void query(int id)
{
    char host[64];
    snprintf(host, sizeof(host), "cache-%d.test", id);
    int fd = nk_udp_connect(host, 12345);
    CHECK(fd >= 0);
    close(fd);
}

static void *reader(void *unused)
{
    for (int i = 0; i < 128; ++i)
        query(0);
    return NULL;
}

int main(void)
{
    for (int i = 0; i < 128; i++)
        query(i);
    CHECK(queries == 128);
    query(0);
    query(128);
    query(0);
    CHECK(queries == 129);
    query(1);
    CHECK(queries == 130);
    pthread_t workers[4];
    for (int i = 0; i < 4; ++i)
        CHECK(!pthread_create(&workers[i], NULL, reader, NULL));
    for (int i = 0; i < 4; ++i)
        CHECK(!pthread_join(workers[i], NULL));
    CHECK(queries == 130);
    clock_offset += 61;
    query(0);
    CHECK(queries == 131);

    char err[128];
    int listener = nk_tcp_listen("127.0.0.1", 0, err, sizeof(err));
    CHECK(listener >= 0);
    struct sockaddr_in local;
    socklen_t len = sizeof(local);
    CHECK(!getsockname(listener, (struct sockaddr *)&local, &len));
    int port = ntohs(local.sin_port);
    int before = queries;
    for (int i = 0; i < 2; ++i) {
        int fd = nk_tcp_connect("cache-tcp.test", port, 2000, err, sizeof(err));
        CHECK(fd >= 0);
        int accepted = accept(listener, NULL, NULL);
        CHECK(accepted >= 0);
        close(accepted);
        close(fd);
    }
    CHECK(queries == before + 1);
    close(listener);
    CHECK(nk_tcp_connect("cache-tcp.test", port, 2000, err, sizeof(err)) < 0);
    CHECK(queries == before + 2);

    listener = nk_tcp_listen("127.0.0.1", 0, err, sizeof(err));
    CHECK(listener >= 0);
    CHECK(!getsockname(listener, (struct sockaddr *)&local, &len));
    port = ntohs(local.sin_port);
    CHECK(!pipe(stalled));
    before = queries;
    const int attempts[] = {1, 2, 2, 3};
    for (int i = 0; i < 4; i++) {
        if (i == 1)
            clock_offset += 55;
        if (i == 3)
            clock_offset += 6;
        stall_primary = i == 1 || i == 2;
        int fd = nk_tcp_connect("handoff.test", port, 1500, err, sizeof(err));
        CHECK(fd >= 0);
        CHECK(queries == before + (i == 3 ? 2 : 1)); /* Promotion must keep the original TTL. */
        CHECK(primary_attempts == attempts[i]);
        int accepted = accept(listener, NULL, NULL);
        CHECK(accepted >= 0);
        close(accepted);
        close(fd);
    }
    /* A cached single address must not restart the entire dial timeout. */
    before = queries;
    int single = nk_tcp_connect("single.test", port, 1500, err, sizeof(err));
    CHECK(single >= 0);
    int accepted = accept(listener, NULL, NULL);
    CHECK(accepted >= 0);
    close(accepted);
    close(single);
    stall_primary = 1;
    CHECK(nk_tcp_connect("single.test", port, 50, err, sizeof(err)) < 0);
    CHECK(queries == before + 1);
    close(stalled[0]);
    close(stalled[1]);
    close(listener);
    puts("DNS cache LRU, concurrent hits, expiry, handoff and failed connect ok");
    return 0;
}
