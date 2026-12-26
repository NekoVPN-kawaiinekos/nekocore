/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <stdint.h>

typedef struct nk_arena_block {
    struct nk_arena_block *next;
    size_t used;
    size_t cap;
    size_t pad; /* keeps sizeof(nk_arena_block) aligned to 16 on 32- and 64-bit */
    /* data follows */
} nk_arena_block;

struct nk_arena {
    nk_arena_block *head;
    size_t block_size;
};

#define NK_ARENA_MIN_BLOCK 4096u
#define NK_ARENA_ALIGN 16u

static nk_arena_block *arena_block_new(size_t cap)
{
    if (cap > SIZE_MAX - sizeof(nk_arena_block))
        return NULL;
    nk_arena_block *b = (nk_arena_block *)malloc(sizeof(*b) + cap);
    if (!b)
        return NULL;
    b->next = NULL;
    b->used = 0;
    b->cap = cap;
    return b;
}

nk_arena *nk_arena_new(size_t block_size)
{
    nk_arena *a = (nk_arena *)calloc(1, sizeof(*a));
    if (!a)
        return NULL;
    a->block_size = block_size ? block_size : 65536;
    a->head = arena_block_new(a->block_size);
    if (!a->head) {
        free(a);
        return NULL;
    }
    return a;
}

void nk_arena_free(nk_arena *a)
{
    if (!a)
        return;
    nk_arena_block *b = a->head;
    while (b) {
        nk_arena_block *next = b->next;
        free(b);
        b = next;
    }
    free(a);
}

void *nk_arena_alloc(nk_arena *a, size_t size)
{
    if (!a || size == 0 || size > SIZE_MAX - (NK_ARENA_ALIGN - 1) - sizeof(nk_arena_block))
        return NULL;
    size = (size + (NK_ARENA_ALIGN - 1)) & ~(size_t)(NK_ARENA_ALIGN - 1);

    nk_arena_block *b = a->head;
    if (!b || b->cap - b->used < size) {
        size_t cap = a->block_size;
        if (cap < size)
            cap = size;
        nk_arena_block *nb = arena_block_new(cap);
        if (!nb)
            return NULL;
        if (size > a->block_size && a->head) {
            nb->next = a->head->next;
            a->head->next = nb;
        } else {
            nb->next = a->head;
            a->head = nb;
        }
        b = nb;
    }
    void *p = (char *)(b + 1) + b->used;
    b->used += size;
    return p;
}

void *nk_arena_calloc(nk_arena *a, size_t size)
{
    void *p = nk_arena_alloc(a, size);
    if (p)
        memset(p, 0, size);
    return p;
}

char *nk_arena_strndup(nk_arena *a, const char *s, size_t n)
{
    if (!a || n == SIZE_MAX)
        return NULL;
    char *p = (char *)nk_arena_alloc(a, n + 1);
    if (!p)
        return NULL;
    if (n)
        memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

char *nk_arena_strdup(nk_arena *a, const char *s)
{
    return s ? nk_arena_strndup(a, s, strlen(s)) : NULL;
}

char *nk_arena_printf(nk_arena *a, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0)
        return NULL;
    char *p = (char *)nk_arena_alloc(a, (size_t)n + 1);
    if (!p)
        return NULL;
    va_start(ap, fmt);
    vsnprintf(p, (size_t)n + 1, fmt, ap);
    va_end(ap);
    return p;
}

void nk_err_set(nk_error *err, const char *fmt, ...)
{
    if (!err)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err->message, sizeof(err->message), fmt, ap);
    va_end(ap);
}
