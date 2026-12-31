/* SPDX-License-Identifier: MPL-2.0 */
/* A single owner for established, bidirectional socket pairs. Handshakes and
 * DNS never run here. Only a short write allocates per-direction storage. */
#include "nk_internal.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/epoll.h>
#if !defined(__ANDROID__) || __ANDROID_API__ >= 28
#define NK_SPLICE 1
#endif
#endif

#define CHUNK 16384

typedef struct {
    int fd, eof;
    short events;
    uint8_t *pending;
    size_t off, len;
} endpoint;

struct nk_evloop {
    nk_traffic *traffic;
    int queue[2], pipefd[2], epfd;
    unsigned count;
    endpoint *ends;
    struct pollfd *pf;
    pthread_t owner;
    void (*done)(void *);
    void *arg;
    uint8_t buf[CHUNK];
};

#ifdef __linux__
static int option(const char *name)
{
    const char *s = getenv(name);
    return s && !strcmp(s, "1");
}

#endif

static void disable_splice(nk_evloop *loop)
{
    if (loop->pipefd[0] >= 0) {
        close(loop->pipefd[0]);
        close(loop->pipefd[1]);
        loop->pipefd[0] = loop->pipefd[1] = -1;
    }
}

static int retryable(void)
{
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

#ifdef NK_SPLICE
static int splice_unavailable(void)
{
    return errno == EINVAL || errno == ENOSYS || errno == EOPNOTSUPP || errno == EPERM;
}

/* Return bytes consumed, 0 on EOF, -1 on error, -2 for ordinary recv.
 * The shared pipe must be empty before serving a different stream. */
static ssize_t transfer_pipe(nk_evloop *loop, endpoint *src, int dest)
{
    int *p = loop->pipefd;
    unsigned flags = SPLICE_F_MOVE | SPLICE_F_NONBLOCK;
    ssize_t n = splice(src->fd, NULL, p[1], NULL, CHUNK, flags);
    if (n < 0 && splice_unavailable()) {
        disable_splice(loop);
        return -2;
    }
    if (n <= 0)
        return n;
    ssize_t sent = splice(p[0], NULL, dest, NULL, (size_t)n, flags);
    if (sent == n)
        return n;
    /* Drain this pair's bytes even on a peer reset. A socket error must
     * not disable splice for every other connection in the runtime. */
    int unsupported = sent < 0 && splice_unavailable();
    int failed = sent < 0 && !retryable() && !unsupported;
    size_t left = (size_t)(n - (sent > 0 ? sent : 0));
    src->pending = malloc(left);
    if (!src->pending || read(p[0], src->pending, left) != (ssize_t)left) {
        disable_splice(loop);
        errno = EIO;
        return -1;
    }
    if (failed)
        return -1;
    src->len = left;
    if (unsupported)
        disable_splice(loop);
    return n;
}
#endif

static int pump(nk_evloop *loop, endpoint *src, int dest)
{
    if (src->len) {
        ssize_t sent = send(dest, src->pending + src->off, src->len, NK_MSG_NOSIGNAL);
        if (sent < 0)
            return retryable() ? 0 : -1;
        src->off += (size_t)sent;
        src->len -= (size_t)sent;
        if (!src->len) {
            free(src->pending);
            src->pending = NULL;
            src->off = 0;
        }
        return 0;
    }
    ssize_t n = -2;
#ifdef NK_SPLICE
    if (loop->pipefd[0] >= 0)
        n = transfer_pipe(loop, src, dest);
#endif
    if (n == -2) {
        n = recv(src->fd, loop->buf, CHUNK, 0);
        if (n > 0) {
            ssize_t sent = send(dest, loop->buf, (size_t)n, NK_MSG_NOSIGNAL);
            if (sent < 0) {
                if (!retryable())
                    return -1;
                sent = 0;
            }
            if (sent < n) {
                src->len = (size_t)(n - sent);
                src->pending = malloc(src->len);
                if (!src->pending)
                    return -1;
                memcpy(src->pending, loop->buf + sent, src->len);
            }
        }
    }
    /* Each pair stores the client first. Count input once, including splice,
     * before any pending bytes are retried. */
    if (n > 0)
        nk_count(loop->traffic, (src - loop->ends) & 1, (size_t)n);
    if (n < 0 && !retryable())
        return -1;
    if (!n) {
        src->eof = 1;
        shutdown(dest, SHUT_WR);
    }
    return 0;
}

static void interest(nk_evloop *loop, unsigned i, short events)
{
    endpoint *e = &loop->ends[i];
    if (e->events == events)
        return;
#ifdef __linux__
    if (loop->epfd >= 0) {
        int op = !events ? EPOLL_CTL_DEL : e->events ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
        struct epoll_event ev = {.events = (uint32_t)events, .data.u32 = i};
        if (epoll_ctl(loop->epfd, op, e->fd, &ev)) {
            close(loop->epfd);
            loop->epfd = -1;
        }
    }
#endif
    e->events = events;
    loop->pf[i] = (struct pollfd){events ? e->fd : -1, events, 0};
}

static void release(nk_evloop *loop, unsigned base)
{
    for (unsigned i = base; i < base + 2; ++i) {
        endpoint *e = &loop->ends[i];
        close(e->fd);
        free(e->pending);
        *e = (endpoint){.fd = -1};
        loop->pf[i].fd = -1;
    }
    loop->done(loop->arg);
}

static void ready(nk_evloop *loop, unsigned i, unsigned events)
{
    endpoint *a = &loop->ends[i], *b = &loop->ends[i ^ 1];
    if (a->fd < 0)
        return;
    if ((events & (POLLERR | POLLNVAL)) ||
        ((events & (POLLOUT | POLLHUP)) && b->len && pump(loop, b, a->fd)) ||
        ((events & (POLLIN | POLLHUP)) && !a->len && !a->eof && pump(loop, a, b->fd)) ||
        (a->eof && b->eof)) {
        release(loop, i & ~1u);
        return;
    }
    interest(loop, i, (!a->eof && !a->len ? POLLIN : 0) | (b->len ? POLLOUT : 0));
    interest(loop, i ^ 1, (!b->eof && !b->len ? POLLIN : 0) | (a->len ? POLLOUT : 0));
}

static int accept_pairs(nk_evloop *loop)
{
    int fds[2];
    for (;;) {
        ssize_t n = read(loop->queue[0], fds, sizeof(fds));
        if (n < 0 && retryable())
            return 0;
        if (n != sizeof(fds))
            return -1;
        unsigned i = 0;
        while (i < loop->count && loop->ends[i].fd >= 0)
            i += 2;
        if (i == loop->count || nk_set_nonblock(fds[0], 1) || nk_set_nonblock(fds[1], 1)) {
            close(fds[0]);
            close(fds[1]);
            loop->done(loop->arg);
            continue;
        }
        loop->ends[i].fd = fds[0];
        loop->ends[i + 1].fd = fds[1];
        interest(loop, i, POLLIN);
        interest(loop, i + 1, POLLIN);
    }
}

static void *run(void *arg)
{
    nk_evloop *loop = arg;
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &mask, NULL);
#ifdef NK_SPLICE
    if (!option("NEKOCORE_NO_SPLICE") && pipe2(loop->pipefd, O_NONBLOCK | O_CLOEXEC))
        loop->pipefd[0] = -1;
#endif
#ifdef __linux__
    if (!option("NEKOCORE_POLL"))
        loop->epfd = epoll_create(1);
#endif
    unsigned q = loop->count;
    loop->ends[q].fd = loop->queue[0];
    interest(loop, q, POLLIN);
    for (;;) {
        int incoming = 0;
#ifdef __linux__
        if (loop->epfd >= 0) {
            struct epoll_event batch[64];
            int n = epoll_wait(loop->epfd, batch, 64, -1);
            if (n < 0 && errno != EINTR) {
                close(loop->epfd);
                loop->epfd = -1;
            }
            for (int j = 0; j < n; ++j) {
                unsigned i = batch[j].data.u32;
                if (i == q)
                    incoming = 1;
                else
                    ready(loop, i, batch[j].events);
            }
        } else
#endif
        {
            if (poll(loop->pf, q + 1, -1) < 0)
                continue;
            for (unsigned i = 0; i < q; ++i)
                if (loop->pf[i].revents)
                    ready(loop, i, loop->pf[i].revents);
            incoming = loop->pf[q].revents;
        }
        /* Never reuse a slot while stale events from this batch remain. */
        if (incoming && accept_pairs(loop))
            break;
    }
    for (unsigned i = 0; i < q; i += 2)
        if (loop->ends[i].fd >= 0)
            release(loop, i);
    disable_splice(loop);
    if (loop->epfd >= 0)
        close(loop->epfd);
    return NULL;
}

nk_evloop *nk_evloop_new(int limit, void (*done)(void *), void *arg, nk_traffic *traffic)
{
    if (limit < 1 || limit > 65536)
        return NULL;
    nk_evloop *loop = calloc(1, sizeof(*loop));
    if (!loop)
        return NULL;
    loop->count = (unsigned)limit * 2;
    loop->traffic = traffic;
    loop->done = done;
    loop->arg = arg;
    loop->epfd = loop->pipefd[0] = -1;
    loop->ends = calloc(loop->count + 1, sizeof(*loop->ends));
    loop->pf = calloc(loop->count + 1, sizeof(*loop->pf));
    if (!loop->ends || !loop->pf || pipe(loop->queue))
        goto fail;
    for (unsigned i = 0; i <= loop->count; ++i)
        loop->ends[i].fd = loop->pf[i].fd = -1;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 96 * 1024);
    int rc = nk_set_nonblock(loop->queue[0], 1) || nk_set_nonblock(loop->queue[1], 1) ||
             pthread_create(&loop->owner, &attr, run, loop);
    pthread_attr_destroy(&attr);
    if (!rc)
        return loop;
    close(loop->queue[0]);
    close(loop->queue[1]);
fail:
    free(loop->ends);
    free(loop->pf);
    free(loop);
    return NULL;
}

int nk_evloop_submit(nk_evloop *loop, int client, int remote)
{
    int fds[] = {client, remote};
    return write(loop->queue[1], fds, sizeof(fds)) == sizeof(fds) ? 0 : -1;
}

void nk_evloop_free(nk_evloop *loop)
{
    if (!loop)
        return;
    close(loop->queue[1]);
    pthread_join(loop->owner, NULL);
    close(loop->queue[0]);
    free(loop->ends);
    free(loop->pf);
    free(loop);
}
