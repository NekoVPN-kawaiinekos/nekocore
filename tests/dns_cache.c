/* SPDX-License-Identifier: MPL-2.0 */
/* GNU ld wrappers keep the test offline and make 60 seconds pass instantly. */
#include "nk_internal.h"
#include <arpa/inet.h>
#include <netdb.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

static int queries;
static time_t clock_offset;

int __real_getaddrinfo(const char *, const char *, const struct addrinfo *, struct addrinfo **);
int __real_clock_gettime(clockid_t, struct timespec *);

int __wrap_getaddrinfo(const char *host, const char *service, const struct addrinfo *hints,
                       struct addrinfo **out)
{
    __atomic_add_fetch(&queries, 1, __ATOMIC_RELAXED);
    return __real_getaddrinfo("127.0.0.1", service, hints, out);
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
    puts("DNS cache LRU, concurrent hits, expiry and failed connect ok");
    return 0;
}
