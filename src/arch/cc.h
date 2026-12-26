/* SPDX-License-Identifier: MPL-2.0 */
#ifndef NK_LWIP_ARCH_CC_H
#define NK_LWIP_ARCH_CC_H

/* Minimal lwIP platform header for POSIX-ish targets (Linux, Android).
 * lwIP's arch.h supplies the integer types from <stdint.h>; we only need
 * diagnostics and the endianness hint. */

#include "lwipopts.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef BYTE_ORDER
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define BYTE_ORDER BIG_ENDIAN
#else
#define BYTE_ORDER LITTLE_ENDIAN
#endif
#endif

#ifdef NDEBUG
#define LWIP_NOASSERT
#endif

#define LWIP_PLATFORM_DIAG(x) do { printf x; } while (0)
#define LWIP_PLATFORM_ASSERT(x) \
    do { \
        fprintf(stderr, "lwIP assertion \"%s\" at %s:%d\n", x, __FILE__, __LINE__); \
        abort(); \
    } while (0)

#endif
