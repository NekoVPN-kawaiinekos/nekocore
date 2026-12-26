/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

static int g_level = NK_LOG_INFO;

void nk_log_set_level(int level)
{
    __atomic_store_n(&g_level, level, __ATOMIC_RELAXED);
}

int nk_log_level(void)
{
    return __atomic_load_n(&g_level, __ATOMIC_RELAXED);
}

void nk_log(int level, const char *fmt, ...)
{
    static const char *names[] = { "E", "W", "I", "D" };
    if (level > __atomic_load_n(&g_level, __ATOMIC_RELAXED))
        return;
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    size_t len = (size_t)n < sizeof(msg) ? (size_t)n : sizeof(msg) - 1;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)msg[i];
        if (c < 0x20 || c == 0x7f)
            msg[i] = ' ';
    }
    msg[len] = '\0';
    flockfile(stderr);
    fprintf(stderr, "[%s] %s\n", names[level < 0 ? 0 : (level > 3 ? 3 : level)], msg);
    funlockfile(stderr);
}
