/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

static int g_level = NK_LOG_INFO;

void nk_log_set_level(int level)
{
    g_level = level;
}

int nk_log_level(void)
{
    return g_level;
}

void nk_log(int level, const char *fmt, ...)
{
    static const char *names[] = { "E", "W", "I", "D" };
    if (level > g_level)
        return;
    fprintf(stderr, "[%s] ", names[level < 0 ? 0 : (level > 3 ? 3 : level)]);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}
