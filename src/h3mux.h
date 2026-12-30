/* SPDX-License-Identifier: MPL-2.0 */
#ifndef NK_H3MUX_H
#define NK_H3MUX_H

#include "nk_internal.h"

typedef struct nk_h3mux nk_h3mux;
typedef struct nk_h3mux_stream nk_h3mux_stream;

/* Returns 1 if an ALPN string specifies HTTP/3-only ("h3"). */
int nk_alpn_is_h3(const char *alpn);

/* Returns 1 if a comma-separated ALPN list contains "h3". */
int nk_alpn_has_h3(const char *alpn);

#ifdef NK_HY2
nk_h3mux *nk_h3mux_new(const nk_outbound *ob, const nk_tls_cfg *tls, int max_conns);
void nk_h3mux_stop(nk_h3mux *m);
void nk_h3mux_free(nk_h3mux *m);
nk_h3mux_stream *nk_h3mux_open_head(nk_h3mux *m, const char *head, size_t head_len,
                                    int has_body, int discard_body, char *err, size_t errlen);
int nk_h3mux_wait_headers(nk_h3mux_stream *s, char *err, size_t errlen);
int nk_h3mux_stream_retryable(const nk_h3mux_stream *s);
int nk_h3mux_poll_done(nk_h3mux_stream *s, int wait, char *err, size_t errlen);
int nk_h3mux_begin_down(nk_h3mux_stream *s, char *err, size_t errlen);
ssize_t nk_h3mux_read(nk_h3mux_stream *s, void *buf, size_t len);
int nk_h3mux_write_end(nk_h3mux_stream *s, const void *data, size_t len, int end_stream,
                       char *err, size_t errlen);
void nk_h3mux_abort(nk_h3mux_stream *s);
void nk_h3mux_close(nk_h3mux_stream *s);
#endif

#endif /* NK_H3MUX_H */
