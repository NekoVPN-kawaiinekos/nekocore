/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"

#include <errno.h>
#include <poll.h>
#include <stddef.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* Runtime dynamic client table, per-user/inbound/outbound traffic counters,
 * active connection registry, and local Unix-domain HTTP/JSON control API
 * for Remnawave node (remnanode) integration. */

#define USER_BUCKETS 256
#define MAX_IPS_PER_USER 32

typedef struct {
    char ip[48];
    int active;
    int64_t last_seen;
} user_ip_entry;

typedef struct user_stat {
    char email[128];
    uint64_t uplink;
    uint64_t downlink;
    int active_conns;
    user_ip_entry ips[MAX_IPS_PER_USER];
    size_t nips;
    struct user_stat *next;
} user_stat;

struct nk_srv_stats {
    pthread_mutex_t mu;
    user_stat *buckets[USER_BUCKETS];
    nk_srv_active_conn *conns_head;
};

static uint32_t hash_str(const char *s)
{
    uint32_t h = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= *p;
        h *= 16777619u;
    }
    return h;
}

nk_srv_stats *nk_srv_stats_new(void)
{
    nk_srv_stats *st = (nk_srv_stats *)calloc(1, sizeof(*st));
    if (!st)
        return NULL;
    pthread_mutex_init(&st->mu, NULL);
    return st;
}

void nk_srv_stats_free(nk_srv_stats *st)
{
    if (!st)
        return;
    for (size_t i = 0; i < USER_BUCKETS; i++) {
        user_stat *u = st->buckets[i];
        while (u) {
            user_stat *nxt = u->next;
            free(u);
            u = nxt;
        }
    }
    pthread_mutex_destroy(&st->mu);
    free(st);
}

static user_stat *stats_get_user_locked(nk_srv_stats *st, const char *email, int create)
{
    if (!email || !*email)
        return NULL;
    uint32_t b = hash_str(email) & (USER_BUCKETS - 1);
    for (user_stat *u = st->buckets[b]; u; u = u->next) {
        if (!strcmp(u->email, email))
            return u;
    }
    if (!create)
        return NULL;
    user_stat *u = (user_stat *)calloc(1, sizeof(*u));
    if (!u)
        return NULL;
    snprintf(u->email, sizeof(u->email), "%s", email);
    u->next = st->buckets[b];
    st->buckets[b] = u;
    return u;
}

void nk_srv_stats_add_traffic(nk_srv_stats *st, nk_srv_inbound *inb, nk_srv_outbound *ob,
                              const char *email, uint64_t up, uint64_t down)
{
    if (inb) {
        if (up)
            __atomic_fetch_add(&inb->uplink, up, __ATOMIC_RELAXED);
        if (down)
            __atomic_fetch_add(&inb->downlink, down, __ATOMIC_RELAXED);
    }
    if (ob) {
        if (up)
            __atomic_fetch_add(&ob->uplink, up, __ATOMIC_RELAXED);
        if (down)
            __atomic_fetch_add(&ob->downlink, down, __ATOMIC_RELAXED);
    }
    if (st && email && *email && (up || down)) {
        pthread_mutex_lock(&st->mu);
        user_stat *u = stats_get_user_locked(st, email, 1);
        if (u) {
            u->uplink += up;
            u->downlink += down;
        }
        pthread_mutex_unlock(&st->mu);
    }
}

void nk_srv_conn_register(nk_srv_stats *st, nk_srv_active_conn *node, const char *email,
                          const char *client_ip, int client_fd, int remote_fd)
{
    memset(node, 0, sizeof(*node));
    if (email && *email)
        snprintf(node->email, sizeof(node->email), "%s", email);
    if (client_ip && *client_ip)
        snprintf(node->client_ip, sizeof(node->client_ip), "%s", client_ip);
    node->client_fd = client_fd;
    node->remote_fd = remote_fd;
    if (!st)
        return;

    pthread_mutex_lock(&st->mu);
    node->next = st->conns_head;
    if (st->conns_head)
        st->conns_head->prev = node;
    st->conns_head = node;

    user_stat *u = stats_get_user_locked(st, node->email, 1);
    if (u) {
        u->active_conns++;
        if (node->client_ip[0]) {
            int64_t now = (int64_t)time(NULL);
            int found = 0;
            for (size_t i = 0; i < u->nips; i++) {
                if (!strcmp(u->ips[i].ip, node->client_ip)) {
                    u->ips[i].active++;
                    u->ips[i].last_seen = now;
                    found = 1;
                    break;
                }
            }
            if (!found && u->nips < MAX_IPS_PER_USER) {
                snprintf(u->ips[u->nips].ip, sizeof(u->ips[0].ip), "%s", node->client_ip);
                u->ips[u->nips].active = 1;
                u->ips[u->nips].last_seen = now;
                u->nips++;
            }
        }
    }
    pthread_mutex_unlock(&st->mu);
}

void nk_srv_conn_unregister(nk_srv_stats *st, nk_srv_active_conn *node)
{
    if (!st)
        return;
    pthread_mutex_lock(&st->mu);
    if (node->prev)
        node->prev->next = node->next;
    else if (st->conns_head == node)
        st->conns_head = node->next;
    if (node->next)
        node->next->prev = node->prev;
    node->prev = node->next = NULL;

    user_stat *u = stats_get_user_locked(st, node->email, 0);
    if (u) {
        if (u->active_conns > 0)
            u->active_conns--;
        if (node->client_ip[0]) {
            for (size_t i = 0; i < u->nips; i++) {
                if (!strcmp(u->ips[i].ip, node->client_ip)) {
                    if (u->ips[i].active > 0)
                        u->ips[i].active--;
                    u->ips[i].last_seen = (int64_t)time(NULL);
                    break;
                }
            }
        }
    }
    pthread_mutex_unlock(&st->mu);
}

int nk_srv_drop_user(nk_srv_stats *st, const char *email)
{
    if (!st || !email || !*email)
        return 0;
    int dropped = 0;
    pthread_mutex_lock(&st->mu);
    for (nk_srv_active_conn *c = st->conns_head; c; c = c->next) {
        if (!strcmp(c->email, email)) {
            if (c->drop_flag)
                __atomic_store_n(c->drop_flag, 1, __ATOMIC_RELEASE);
            if (c->remote_fd >= 0)
                shutdown(c->remote_fd, SHUT_RDWR);
            if (c->client_fd >= 0)
                shutdown(c->client_fd, SHUT_RDWR);
            dropped++;
        }
    }
    pthread_mutex_unlock(&st->mu);
    return dropped;
}

int nk_srv_drop_ip(nk_srv_stats *st, const char *ip)
{
    if (!st || !ip || !*ip)
        return 0;
    int dropped = 0;
    pthread_mutex_lock(&st->mu);
    for (nk_srv_active_conn *c = st->conns_head; c; c = c->next) {
        if (!strcmp(c->client_ip, ip)) {
            if (c->drop_flag)
                __atomic_store_n(c->drop_flag, 1, __ATOMIC_RELEASE);
            if (c->remote_fd >= 0)
                shutdown(c->remote_fd, SHUT_RDWR);
            if (c->client_fd >= 0)
                shutdown(c->client_fd, SHUT_RDWR);
            dropped++;
        }
    }
    pthread_mutex_unlock(&st->mu);
    return dropped;
}

/* ------------------------------------------------------------------ */
/* Dynamic per-inbound client table (thread-safe rwlock)               */
/* ------------------------------------------------------------------ */

int nk_srv_inbound_add_client(nk_srv_inbound *inb, const uint8_t uuid[16], const char *email)
{
    if (!inb)
        return -1;
    if (inb->clients_lock_init)
        pthread_rwlock_wrlock(&inb->clients_lock);

    /* Update in place if same email or same uuid already exists */
    for (size_t i = 0; i < inb->nclients; i++) {
        int same_email = email && *email && inb->clients[i].email &&
                         !strcmp(inb->clients[i].email, email);
        int same_uuid = memcmp(inb->clients[i].uuid, uuid, 16) == 0;
        if (same_email || same_uuid) {
            memcpy(inb->clients[i].uuid, uuid, 16);
            if (email && *email) {
                free(inb->clients[i].email);
                inb->clients[i].email = strdup(email);
            }
            if (inb->clients_lock_init)
                pthread_rwlock_unlock(&inb->clients_lock);
            return 0;
        }
    }

    if (inb->nclients == inb->clients_cap) {
        size_t ncap = inb->clients_cap ? inb->clients_cap * 2 : 16;
        nk_srv_client *nc = (nk_srv_client *)realloc(inb->clients, ncap * sizeof(*nc));
        if (!nc) {
            if (inb->clients_lock_init)
                pthread_rwlock_unlock(&inb->clients_lock);
            return -1;
        }
        inb->clients = nc;
        inb->clients_cap = ncap;
    }
    memset(&inb->clients[inb->nclients], 0, sizeof(nk_srv_client));
    memcpy(inb->clients[inb->nclients].uuid, uuid, 16);
    inb->clients[inb->nclients].email = (email && *email) ? strdup(email) : NULL;
    inb->nclients++;

    if (inb->clients_lock_init)
        pthread_rwlock_unlock(&inb->clients_lock);
    return 0;
}

int nk_srv_inbound_add_auth_client(nk_srv_inbound *inb, const char *auth, const char *email)
{
    if (!inb || !auth || !*auth)
        return -1;
    if (inb->clients_lock_init)
        pthread_rwlock_wrlock(&inb->clients_lock);

    for (size_t i = 0; i < inb->nclients; i++) {
        int same_email = email && *email && inb->clients[i].email &&
                         !strcmp(inb->clients[i].email, email);
        int same_auth = inb->clients[i].auth && !strcmp(inb->clients[i].auth, auth);
        if (same_email || same_auth) {
            char *na = strdup(auth);
            if (!na) {
                if (inb->clients_lock_init)
                    pthread_rwlock_unlock(&inb->clients_lock);
                return -1;
            }
            free(inb->clients[i].auth);
            inb->clients[i].auth = na;
            if (email && *email) {
                free(inb->clients[i].email);
                inb->clients[i].email = strdup(email);
            }
            if (inb->clients_lock_init)
                pthread_rwlock_unlock(&inb->clients_lock);
            return 0;
        }
    }

    if (inb->nclients == inb->clients_cap) {
        size_t ncap = inb->clients_cap ? inb->clients_cap * 2 : 16;
        nk_srv_client *nc = (nk_srv_client *)realloc(inb->clients, ncap * sizeof(*nc));
        if (!nc) {
            if (inb->clients_lock_init)
                pthread_rwlock_unlock(&inb->clients_lock);
            return -1;
        }
        inb->clients = nc;
        inb->clients_cap = ncap;
    }
    memset(&inb->clients[inb->nclients], 0, sizeof(nk_srv_client));
    inb->clients[inb->nclients].auth = strdup(auth);
    inb->clients[inb->nclients].email = (email && *email) ? strdup(email) : NULL;
    if (!inb->clients[inb->nclients].auth) {
        free(inb->clients[inb->nclients].email);
        if (inb->clients_lock_init)
            pthread_rwlock_unlock(&inb->clients_lock);
        return -1;
    }
    inb->nclients++;

    if (inb->clients_lock_init)
        pthread_rwlock_unlock(&inb->clients_lock);
    return 0;
}

int nk_srv_inbound_remove_client(nk_srv_inbound *inb, const char *email)
{
    if (!inb || !email || !*email)
        return 0;
    int removed = 0;
    if (inb->clients_lock_init)
        pthread_rwlock_wrlock(&inb->clients_lock);

    for (size_t i = 0; i < inb->nclients; ) {
        if (inb->clients[i].email && !strcmp(inb->clients[i].email, email)) {
            free(inb->clients[i].auth);
            free(inb->clients[i].email);
            inb->clients[i] = inb->clients[inb->nclients - 1];
            inb->nclients--;
            removed = 1;
        } else {
            i++;
        }
    }

    if (inb->clients_lock_init)
        pthread_rwlock_unlock(&inb->clients_lock);
    return removed;
}

void nk_srv_inbound_free_clients(nk_srv_inbound *inb)
{
    if (!inb)
        return;
    for (size_t i = 0; i < inb->nclients; i++) {
        free(inb->clients[i].auth);
        free(inb->clients[i].email);
    }
    free(inb->clients);
    inb->clients = NULL;
    inb->nclients = inb->clients_cap = 0;
    if (inb->clients_lock_init) {
        pthread_rwlock_destroy(&inb->clients_lock);
        inb->clients_lock_init = 0;
    }
}

/* ------------------------------------------------------------------ */
/* Minimal growable JSON string builder                                */
/* ------------------------------------------------------------------ */

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    int err;
} sbuf;

static void sb_reserve(sbuf *sb, size_t extra)
{
    if (sb->err)
        return;
    if (sb->len + extra + 1 <= sb->cap)
        return;
    size_t ncap = sb->cap ? sb->cap * 2 : 1024;
    while (ncap < sb->len + extra + 1)
        ncap *= 2;
    char *nb = (char *)realloc(sb->buf, ncap);
    if (!nb) {
        sb->err = 1;
        return;
    }
    sb->buf = nb;
    sb->cap = ncap;
}

static void sb_append(sbuf *sb, const char *s)
{
    size_t n = strlen(s);
    sb_reserve(sb, n);
    if (sb->err)
        return;
    memcpy(sb->buf + sb->len, s, n);
    sb->len += n;
    sb->buf[sb->len] = '\0';
}

static void sb_printf(sbuf *sb, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0)
        return;
    sb_reserve(sb, (size_t)need);
    if (sb->err)
        return;
    va_start(ap, fmt);
    vsnprintf(sb->buf + sb->len, sb->cap - sb->len, fmt, ap);
    va_end(ap);
    sb->len += (size_t)need;
}

static void sb_json_str(sbuf *sb, const char *s)
{
    sb_append(sb, "\"");
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        if (*p == '"' || *p == '\\') {
            sb_reserve(sb, 2);
            if (!sb->err) {
                sb->buf[sb->len++] = '\\';
                sb->buf[sb->len++] = (char)*p;
                sb->buf[sb->len] = '\0';
            }
        } else if (*p < 0x20) {
            sb_printf(sb, "\\u%04x", *p);
        } else {
            sb_reserve(sb, 1);
            if (!sb->err) {
                sb->buf[sb->len++] = (char)*p;
                sb->buf[sb->len] = '\0';
            }
        }
    }
    sb_append(sb, "\"");
}

/* ------------------------------------------------------------------ */
/* Unix-domain HTTP/JSON control API                                   */
/* ------------------------------------------------------------------ */

static void send_json_resp(int fd, int status, const char *body, size_t len)
{
    const char *st = status == 200 ? "OK" : status == 400 ? "Bad Request" : "Not Found";
    char hdr[256];
    int hn = snprintf(hdr, sizeof(hdr),
                      "HTTP/1.1 %d %s\r\n"
                      "Content-Type: application/json\r\n"
                      "Content-Length: %zu\r\n"
                      "Connection: close\r\n\r\n",
                      status, st, len);
    if (hn > 0)
        (void)nk_write_all(fd, hdr, (size_t)hn);
    if (len > 0)
        (void)nk_write_all(fd, body, len);
}

static nk_srv_inbound *find_inbound(nk_srv_cfg *cfg, const char *tag)
{
    if (!tag || !*tag)
        return NULL;
    for (size_t i = 0; i < cfg->ninbounds; i++) {
        if (cfg->inbounds[i].tag && !strcmp(cfg->inbounds[i].tag, tag))
            return &cfg->inbounds[i];
    }
    return NULL;
}

static void read_proc_mem(uint64_t *rss_bytes, uint64_t *vsize_bytes)
{
    *rss_bytes = 0;
    *vsize_bytes = 0;
    FILE *f = fopen("/proc/self/statm", "r");
    if (!f)
        return;
    unsigned long size_pages = 0, rss_pages = 0;
    if (fscanf(f, "%lu %lu", &size_pages, &rss_pages) == 2) {
        long ps = sysconf(_SC_PAGESIZE);
        if (ps <= 0)
            ps = 4096;
        *rss_bytes = (uint64_t)rss_pages * (uint64_t)ps;
        *vsize_bytes = (uint64_t)size_pages * (uint64_t)ps;
    }
    fclose(f);
}

static void api_handle_request(nk_srv_cfg *cfg, int fd)
{
    char head[8192];
    size_t used = 0;
    size_t hdr_end = 0;
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    while (used < sizeof(head) - 1) {
        ssize_t n = recv(fd, head + used, sizeof(head) - 1 - used, 0);
        if (n <= 0)
            return;
        used += (size_t)n;
        head[used] = '\0';
        char *e = strstr(head, "\r\n\r\n");
        if (e) {
            hdr_end = (size_t)(e - head) + 4;
            break;
        }
    }
    if (!hdr_end)
        return;

    /* Parse request line */
    char *eol = strstr(head, "\r\n");
    if (!eol)
        return;
    *eol = '\0';
    char *sp1 = strchr(head, ' ');
    if (!sp1)
        return;
    *sp1 = '\0';
    char *sp2 = strchr(sp1 + 1, ' ');
    if (!sp2)
        return;
    *sp2 = '\0';
    const char *method = head;
    const char *full_path = sp1 + 1;

    /* Content-Length */
    long long cl = 0;
    char *p = eol + 2;
    while (p < head + hdr_end) {
        char *le = strstr(p, "\r\n");
        if (!le || le == p)
            break;
        *le = '\0';
        if (!strncasecmp(p, "Content-Length:", 15))
            cl = strtoll(p + 15, NULL, 10);
        p = le + 2;
    }

    char *body = NULL;
    size_t blen = 0;
    if (cl > 0 && cl <= 8 * 1024 * 1024) {
        body = (char *)malloc((size_t)cl + 1);
        if (!body)
            return;
        size_t already = used - hdr_end;
        if (already > (size_t)cl)
            already = (size_t)cl;
        if (already > 0)
            memcpy(body, head + hdr_end, already);
        blen = already;
        while (blen < (size_t)cl) {
            ssize_t n = recv(fd, body + blen, (size_t)cl - blen, 0);
            if (n <= 0) {
                free(body);
                return;
            }
            blen += (size_t)n;
        }
        body[blen] = '\0';
    }

    /* Split path and query */
    char path[512];
    const char *q = strchr(full_path, '?');
    size_t plen = q ? (size_t)(q - full_path) : strlen(full_path);
    if (plen >= sizeof(path))
        plen = sizeof(path) - 1;
    memcpy(path, full_path, plen);
    path[plen] = '\0';
    int reset = q && (strstr(q, "reset=true") != NULL || strstr(q, "reset=1") != NULL);

    sbuf sb = { 0 };

    if (!strcmp(method, "GET") && !strcmp(path, "/sys/stats")) {
        uint64_t rss = 0, vsize = 0;
        read_proc_mem(&rss, &vsize);
        int64_t up = (int64_t)time(NULL) - cfg->start_time_s;
        if (up < 0)
            up = 0;
        int conns = cfg->active_conns_ptr
                        ? __atomic_load_n(cfg->active_conns_ptr, __ATOMIC_ACQUIRE)
                        : 0;
        sb_printf(&sb,
                  "{\"numGoroutine\":%d,\"numGC\":0,\"alloc\":%llu,\"totalAlloc\":%llu,"
                  "\"sys\":%llu,\"mallocs\":0,\"frees\":0,\"liveObjects\":%d,"
                  "\"pauseTotalNs\":0,\"uptime\":%lld}",
                  conns + (int)cfg->ninbounds + 1,
                  (unsigned long long)rss, (unsigned long long)rss,
                  (unsigned long long)vsize, conns, (long long)up);
        send_json_resp(fd, 200, sb.buf, sb.len);
    } else if (!strcmp(method, "GET") && !strcmp(path, "/stats/users")) {
        sb_append(&sb, "{\"users\":[");
        int first = 1;
        pthread_mutex_lock(&cfg->stats->mu);
        for (size_t b = 0; b < USER_BUCKETS; b++) {
            for (user_stat *u = cfg->stats->buckets[b]; u; u = u->next) {
                uint64_t up = u->uplink;
                uint64_t dn = u->downlink;
                if (reset) {
                    u->uplink = 0;
                    u->downlink = 0;
                }
                if (up == 0 && dn == 0)
                    continue;
                if (!first)
                    sb_append(&sb, ",");
                first = 0;
                sb_append(&sb, "{\"username\":");
                sb_json_str(&sb, u->email);
                sb_printf(&sb, ",\"uplink\":%llu,\"downlink\":%llu}",
                          (unsigned long long)up, (unsigned long long)dn);
            }
        }
        pthread_mutex_unlock(&cfg->stats->mu);
        sb_append(&sb, "]}");
        send_json_resp(fd, 200, sb.buf, sb.len);
    } else if (!strcmp(method, "GET") && !strcmp(path, "/stats/inbounds")) {
        sb_append(&sb, "{\"inbounds\":[");
        for (size_t i = 0; i < cfg->ninbounds; i++) {
            nk_srv_inbound *inb = &cfg->inbounds[i];
            uint64_t up = reset ? __atomic_exchange_n(&inb->uplink, 0, __ATOMIC_RELAXED)
                                : __atomic_load_n(&inb->uplink, __ATOMIC_RELAXED);
            uint64_t dn = reset ? __atomic_exchange_n(&inb->downlink, 0, __ATOMIC_RELAXED)
                                : __atomic_load_n(&inb->downlink, __ATOMIC_RELAXED);
            if (i > 0)
                sb_append(&sb, ",");
            sb_append(&sb, "{\"inbound\":");
            sb_json_str(&sb, inb->tag);
            sb_printf(&sb, ",\"uplink\":%llu,\"downlink\":%llu}",
                      (unsigned long long)up, (unsigned long long)dn);
        }
        sb_append(&sb, "]}");
        send_json_resp(fd, 200, sb.buf, sb.len);
    } else if (!strcmp(method, "GET") && !strcmp(path, "/stats/outbounds")) {
        sb_append(&sb, "{\"outbounds\":[");
        for (size_t i = 0; i < cfg->noutbounds; i++) {
            nk_srv_outbound *ob = &cfg->outbounds[i];
            uint64_t up = reset ? __atomic_exchange_n(&ob->uplink, 0, __ATOMIC_RELAXED)
                                : __atomic_load_n(&ob->uplink, __ATOMIC_RELAXED);
            uint64_t dn = reset ? __atomic_exchange_n(&ob->downlink, 0, __ATOMIC_RELAXED)
                                : __atomic_load_n(&ob->downlink, __ATOMIC_RELAXED);
            if (i > 0)
                sb_append(&sb, ",");
            sb_append(&sb, "{\"outbound\":");
            sb_json_str(&sb, ob->tag);
            sb_printf(&sb, ",\"uplink\":%llu,\"downlink\":%llu}",
                      (unsigned long long)up, (unsigned long long)dn);
        }
        sb_append(&sb, "]}");
        send_json_resp(fd, 200, sb.buf, sb.len);
    } else if (!strcmp(method, "GET") && !strcmp(path, "/stats/online")) {
        sb_append(&sb, "{\"users\":[");
        int first = 1;
        pthread_mutex_lock(&cfg->stats->mu);
        for (size_t b = 0; b < USER_BUCKETS; b++) {
            for (user_stat *u = cfg->stats->buckets[b]; u; u = u->next) {
                if (u->active_conns <= 0 && u->nips == 0)
                    continue;
                if (!first)
                    sb_append(&sb, ",");
                first = 0;
                sb_append(&sb, "{\"username\":");
                sb_json_str(&sb, u->email);
                sb_printf(&sb, ",\"online\":%s,\"ips\":{", u->active_conns > 0 ? "true" : "false");
                int ip_first = 1;
                for (size_t k = 0; k < u->nips; k++) {
                    if (!ip_first)
                        sb_append(&sb, ",");
                    ip_first = 0;
                    sb_json_str(&sb, u->ips[k].ip);
                    sb_printf(&sb, ":%lld", (long long)u->ips[k].last_seen);
                }
                sb_append(&sb, "}}");
            }
        }
        pthread_mutex_unlock(&cfg->stats->mu);
        sb_append(&sb, "]}");
        send_json_resp(fd, 200, sb.buf, sb.len);
    } else if (!strcmp(method, "GET") && !strncmp(path, "/stats/online/", 14)) {
        nk_arena *ua = nk_arena_new(256);
        char *uname = NULL;
        size_t ulen = 0;
        const char *raw_u = path + 14;
        if (nk_url_decode(ua, raw_u, strlen(raw_u), &uname, &ulen) != 0 || !uname)
            uname = (char *)raw_u;
        pthread_mutex_lock(&cfg->stats->mu);
        user_stat *u = stats_get_user_locked(cfg->stats, uname, 0);
        sb_printf(&sb, "{\"online\":%s,\"ips\":{", (u && u->active_conns > 0) ? "true" : "false");
        if (u) {
            for (size_t k = 0; k < u->nips; k++) {
                if (k > 0)
                    sb_append(&sb, ",");
                sb_json_str(&sb, u->ips[k].ip);
                sb_printf(&sb, ":%lld", (long long)u->ips[k].last_seen);
            }
            if (reset) {
                size_t keep = 0;
                for (size_t k = 0; k < u->nips; k++) {
                    if (u->ips[k].active > 0)
                        u->ips[keep++] = u->ips[k];
                }
                u->nips = keep;
            }
        }
        pthread_mutex_unlock(&cfg->stats->mu);
        sb_append(&sb, "}}");
        nk_arena_free(ua);
        send_json_resp(fd, 200, sb.buf, sb.len);
    } else if (!strcmp(method, "POST") && body && !strcmp(path, "/handler/users/add")) {
        nk_arena *ja = nk_arena_new(4096);
        nk_error jerr = { { 0 } };
        nk_json *root = nk_json_parse(ja, body, blen, NULL, &jerr);
        const nk_json *list = nk_json_get(root, "users");
        int added = 0, failed = 0;
        if (list && list->type == NK_JSON_ARRAY) {
            for (size_t i = 0; i < list->u.array.count; i++) {
                const nk_json *it = nk_json_at(list, i);
                const char *tag = nk_json_string(nk_json_get(it, "tag"), NULL);
                const char *uname = nk_json_string(nk_json_get(it, "username"), NULL);
                const char *uuid_s = nk_json_string(nk_json_get(it, "uuid"), NULL);
                const char *auth_s = nk_json_string(nk_json_get(it, "auth"), NULL);
                if (!auth_s || !*auth_s)
                    auth_s = nk_json_string(nk_json_get(it, "password"), NULL);
                if (!auth_s || !*auth_s)
                    auth_s = uuid_s;
                nk_srv_inbound *inb = find_inbound(cfg, tag);
                if (!inb) {
                    failed++;
                    continue;
                }
                if (inb->protocol == NK_SRV_PROTO_HY2) {
                    if (!auth_s || !*auth_s ||
                        nk_srv_inbound_add_auth_client(inb, auth_s, uname) != 0)
                        failed++;
                    else
                        added++;
                } else {
                    uint8_t uuid[16];
                    if (!uuid_s || nk_uuid_parse(uuid_s, uuid) != 0 ||
                        nk_srv_inbound_add_client(inb, uuid, uname) != 0)
                        failed++;
                    else
                        added++;
                }
            }
        }
        nk_arena_free(ja);
        sb_printf(&sb, "{\"ok\":true,\"added\":%d,\"failed\":%d}", added, failed);
        send_json_resp(fd, 200, sb.buf, sb.len);
    } else if (!strcmp(method, "POST") && body && !strcmp(path, "/handler/users/remove")) {
        nk_arena *ja = nk_arena_new(4096);
        nk_error jerr = { { 0 } };
        nk_json *root = nk_json_parse(ja, body, blen, NULL, &jerr);
        const nk_json *list = nk_json_get(root, "users");
        int removed = 0;
        if (list && list->type == NK_JSON_ARRAY) {
            for (size_t i = 0; i < list->u.array.count; i++) {
                const nk_json *it = nk_json_at(list, i);
                const char *tag = nk_json_string(nk_json_get(it, "tag"), NULL);
                const char *uname = nk_json_string(nk_json_get(it, "username"), NULL);
                if (!uname)
                    continue;
                if (tag && *tag) {
                    nk_srv_inbound *inb = find_inbound(cfg, tag);
                    if (inb)
                        removed += nk_srv_inbound_remove_client(inb, uname);
                } else {
                    for (size_t k = 0; k < cfg->ninbounds; k++)
                        removed += nk_srv_inbound_remove_client(&cfg->inbounds[k], uname);
                }
            }
        }
        nk_arena_free(ja);
        sb_printf(&sb, "{\"ok\":true,\"removed\":%d}", removed);
        send_json_resp(fd, 200, sb.buf, sb.len);
    } else if (!strcmp(method, "POST") && body && !strcmp(path, "/handler/drop-users")) {
        nk_arena *ja = nk_arena_new(1024);
        nk_error jerr = { { 0 } };
        nk_json *root = nk_json_parse(ja, body, blen, NULL, &jerr);
        const nk_json *list = nk_json_get(root, "users");
        int dropped = 0;
        if (list && list->type == NK_JSON_ARRAY) {
            for (size_t i = 0; i < list->u.array.count; i++) {
                const char *uname = nk_json_string(nk_json_at(list, i), NULL);
                dropped += nk_srv_drop_user(cfg->stats, uname);
            }
        }
        nk_arena_free(ja);
        sb_printf(&sb, "{\"ok\":true,\"dropped\":%d}", dropped);
        send_json_resp(fd, 200, sb.buf, sb.len);
    } else if (!strcmp(method, "POST") && body && !strcmp(path, "/handler/drop-ips")) {
        nk_arena *ja = nk_arena_new(1024);
        nk_error jerr = { { 0 } };
        nk_json *root = nk_json_parse(ja, body, blen, NULL, &jerr);
        const nk_json *list = nk_json_get(root, "ips");
        int dropped = 0;
        if (list && list->type == NK_JSON_ARRAY) {
            for (size_t i = 0; i < list->u.array.count; i++) {
                const char *ip = nk_json_string(nk_json_at(list, i), NULL);
                dropped += nk_srv_drop_ip(cfg->stats, ip);
            }
        }
        nk_arena_free(ja);
        sb_printf(&sb, "{\"ok\":true,\"dropped\":%d}", dropped);
        send_json_resp(fd, 200, sb.buf, sb.len);
    } else if (!strcmp(method, "POST") && body && !strcmp(path, "/handler/outbounds/remove")) {
        nk_arena *ja = nk_arena_new(512);
        nk_error jerr = { { 0 } };
        nk_json *root = nk_json_parse(ja, body, blen, NULL, &jerr);
        const char *tag = nk_json_string(nk_json_get(root, "tag"), NULL);
        int found = 0;
        if (tag && *tag) {
            for (size_t i = 0; i < cfg->noutbounds; i++) {
                if (cfg->outbounds[i].tag && !strcmp(cfg->outbounds[i].tag, tag)) {
                    cfg->outbounds[i].disabled = 1;
                    found = 1;
                }
            }
        }
        nk_arena_free(ja);
        sb_printf(&sb, "{\"ok\":true,\"removed\":%d}", found);
        send_json_resp(fd, 200, sb.buf, sb.len);
    } else {
        static const char nf[] = "{\"ok\":false,\"error\":\"not found\"}";
        send_json_resp(fd, 404, nf, sizeof(nf) - 1);
    }

    free(sb.buf);
    free(body);
}

typedef struct {
    nk_srv_cfg *cfg;
    int lfd;
    char path[108];
    int is_abstract;
    volatile int *stop;
} api_server_arg;

static void *api_loop(void *arg)
{
    api_server_arg *aa = (api_server_arg *)arg;
    while (!nk_is_stopped((const int *)aa->stop)) {
        struct pollfd p = { aa->lfd, POLLIN, 0 };
        int pr = poll(&p, 1, 300);
        if (pr <= 0)
            continue;
        int cfd = accept(aa->lfd, NULL, NULL);
        if (cfd < 0)
            continue;
        api_handle_request(aa->cfg, cfd);
        close(cfd);
    }
    close(aa->lfd);
    if (!aa->is_abstract && aa->path[0])
        unlink(aa->path);
    free(aa);
    return NULL;
}

int nk_srv_api_start(nk_srv_cfg *cfg, const char *socket_path, volatile int *stop,
                     pthread_t *tid_out, char *err, size_t errlen)
{
    if (!socket_path || !*socket_path)
        return -1;
    int is_abstract = socket_path[0] == '@';
    const char *name = is_abstract ? socket_path + 1 : socket_path;
    size_t nlen = strlen(name);
    if (nlen == 0 || nlen >= sizeof(((struct sockaddr_un *)0)->sun_path) - 1) {
        snprintf(err, errlen, "api socket path too long");
        return -1;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        snprintf(err, errlen, "api socket: %s", strerror(errno));
        return -1;
    }

    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    socklen_t slen;
    if (is_abstract) {
        sun.sun_path[0] = '\0';
        memcpy(sun.sun_path + 1, name, nlen);
        slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + nlen);
    } else {
        unlink(name);
        memcpy(sun.sun_path, name, nlen);
        slen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + nlen + 1);
    }

    if (bind(fd, (struct sockaddr *)&sun, slen) != 0 || listen(fd, 64) != 0) {
        snprintf(err, errlen, "api bind/listen %s: %s", socket_path, strerror(errno));
        close(fd);
        return -1;
    }

    api_server_arg *aa = (api_server_arg *)calloc(1, sizeof(*aa));
    if (!aa) {
        close(fd);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    aa->cfg = cfg;
    aa->lfd = fd;
    aa->is_abstract = is_abstract;
    if (!is_abstract)
        snprintf(aa->path, sizeof(aa->path), "%s", name);
    aa->stop = stop;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    int rc = pthread_create(tid_out, &attr, api_loop, aa);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        close(fd);
        free(aa);
        snprintf(err, errlen, "api thread create failed");
        return -1;
    }
    NK_LOGI("[api] listening on unix:%s", socket_path);
    return 0;
}
