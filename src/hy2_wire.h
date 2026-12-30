/* SPDX-License-Identifier: MPL-2.0 */
#ifndef NK_HY2_WIRE_H
#define NK_HY2_WIRE_H
#include "nk_internal.h"

#define HY2_AUTH_CAP 2048
size_t hy2_auth_request(uint8_t buf[HY2_AUTH_CAP], const char *auth, uint64_t rx_bps);
int hy2_auth_reply(const uint8_t *buf, size_t len, int *udp, uint64_t *remote_rx, int *remote_auto);
size_t hy2_tcp_request(uint8_t *buf, const char *address);
int hy2_tcp_reply(const uint8_t *buf, size_t len);
size_t hy2_put_address(uint8_t *buf, const char *address);
int hy2_get_address(const uint8_t *buf, size_t len);
#endif
