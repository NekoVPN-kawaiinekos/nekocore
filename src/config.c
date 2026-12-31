/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"
#include "hy2_brutal.h"

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <strings.h>

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static const char *jstr(const nk_json *o, const char *key)
{
    return nk_json_string(nk_json_get(o, key), NULL);
}

static char *jstr_dup(nk_arena *a, const nk_json *o, const char *key)
{
    const char *s = jstr(o, key);
    return s ? nk_arena_strdup(a, s) : NULL;
}

static void jrange(const nk_json *v, int *from, int *to)
{
    if (!v)
        return;
    if (v->type == NK_JSON_NUMBER) {
        *from = *to = nk_json_int(v, 0);
    } else if (v->type == NK_JSON_STRING && v->u.string.ptr) {
        const char *s = v->u.string.ptr;
        char *end = NULL;
        long lo = strtol(s, &end, 10);
        if (end && *end == '-') {
            long hi = strtol(end + 1, NULL, 10);
            *from = (int)lo;
            *to = (int)hi;
        } else if (end && *end == '\0') {
            *from = *to = (int)lo;
        }
    } else if (v->type == NK_JSON_ARRAY && v->u.array.count >= 1) {
        *from = nk_json_int(nk_json_at(v, 0), 0);
        *to = v->u.array.count > 1 ? nk_json_int(nk_json_at(v, 1), *from) : *from;
    } else if (v->type == NK_JSON_OBJECT) {
        int f = nk_json_int(nk_json_get(v, "from"), 0);
        int t = nk_json_int(nk_json_get(v, "to"), 0);
        if (f)
            *from = f;
        if (t)
            *to = t;
    }
}

static char *json_join_alpn(nk_arena *a, const nk_json *arr)
{
    if (!arr || arr->type != NK_JSON_ARRAY || arr->u.array.count == 0)
        return NULL;
    size_t total = 0;
    for (size_t i = 0; i < arr->u.array.count; i++) {
        const char *s = nk_json_string(nk_json_at(arr, i), NULL);
        if (s)
            total += strlen(s) + 1;
    }
    char *out = (char *)nk_arena_alloc(a, total + 1);
    if (!out)
        return NULL;
    out[0] = '\0';
    for (size_t i = 0; i < arr->u.array.count; i++) {
        const char *s = nk_json_string(nk_json_at(arr, i), NULL);
        if (!s)
            continue;
        if (out[0])
            strcat(out, ",");
        strcat(out, s);
    }
    return out;
}

/* ------------------------------------------------------------------ */
/* XHTTP settings                                                      */
/* ------------------------------------------------------------------ */

static int http_method_valid(const char *s)
{
    if (!s || !*s)
        return 0;
    size_t n = 0;
    for (; s[n]; n++) {
        unsigned char c = (unsigned char)s[n];
        if (n >= 16)
            return 0;
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                 c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' || c == '+';
        if (!ok)
            return 0;
    }
    return 1;
}

static void merge_headers(nk_outbound *ob, nk_arena *a, const nk_json *h)
{
    if (!h || h->type != NK_JSON_OBJECT || !h->u.object.count)
        return;
    size_t cap = ob->nheaders + h->u.object.count;
    nk_kv *next = (nk_kv *)nk_arena_calloc(a, cap * sizeof(nk_kv));
    if (!next)
        return;
    size_t n = 0;
    for (size_t i = 0; i < ob->nheaders; i++)
        next[n++] = ob->headers[i];
    for (size_t i = 0; i < h->u.object.count; i++) {
        const char *k = nk_json_string(h->u.object.keys[i], NULL);
        const char *val = nk_json_string(h->u.object.values[i], NULL);
        if (!k || !*k || !val || nk_has_ctl_or_space(k) || strchr(k, ':') || nk_has_ctl(val))
            continue;
        size_t j;
        for (j = 0; j < n; j++) {
            if (!strcasecmp(next[j].key, k)) {
                char *vdup = nk_arena_strdup(a, val);
                if (vdup)
                    next[j].value = vdup;
                break;
            }
        }
        if (j == n) {
            char *kdup = nk_arena_strdup(a, k);
            char *vdup = nk_arena_strdup(a, val);
            if (!kdup || !vdup)
                continue;
            next[n].key = kdup;
            next[n].value = vdup;
            n++;
        }
    }
    ob->headers = next;
    ob->nheaders = n;
}

static int parse_xhttp(nk_outbound *ob, nk_arena *a, const nk_json *xs, nk_error *err);
static int parse_finalmask_tcp(nk_outbound *ob, const nk_json *fm);
static void parse_tls_frag_fields(nk_tcp_frag_spec *f, const nk_json *obj);
static int vless_security(const char *sec);

static void parse_tls_ech(nk_outbound *ob, nk_arena *a, const nk_json *ts)
{
    if (!ts || ts->type != NK_JSON_OBJECT)
        return;
    const char *ecl = jstr(ts, "echConfigList");
    if (ecl && *ecl) {
        ob->ech_config = nk_arena_strdup(a, ecl);
        return;
    }
    const nk_json *ech = nk_json_get(ts, "ech");
    if (ech && ech->type == NK_JSON_OBJECT && nk_json_bool(nk_json_get(ech, "enabled"), 1)) {
        const nk_json *cj = nk_json_get(ech, "config");
        const char *cp = jstr(ech, "config_path");
        const char *qsn = jstr(ech, "query_server_name");
        if (cj && cj->type == NK_JSON_STRING) {
            const char *s = jstr(ech, "config");
            if (s && *s) {
                ob->ech_config = nk_arena_strdup(a, s);
                return;
            }
        } else if (cj && cj->type == NK_JSON_ARRAY && cj->u.array.count > 0) {
            size_t tot = 0;
            for (size_t i = 0; i < cj->u.array.count; i++) {
                size_t l = 0;
                if (nk_json_string(nk_json_at(cj, i), &l))
                    tot += l + 1;
            }
            char *joined = (char *)nk_arena_alloc(a, tot + 1);
            if (joined) {
                size_t o = 0;
                for (size_t i = 0; i < cj->u.array.count; i++) {
                    size_t l = 0;
                    const char *s = nk_json_string(nk_json_at(cj, i), &l);
                    if (s) {
                        memcpy(joined + o, s, l);
                        o += l;
                        joined[o++] = '\n';
                    }
                }
                joined[o] = '\0';
                ob->ech_config = joined;
                return;
            }
        } else if (cp && *cp) {
            FILE *cf = fopen(cp, "rb");
            if (cf) {
                fseek(cf, 0, SEEK_END);
                long sz = ftell(cf);
                rewind(cf);
                if (sz > 0 && sz <= 65536) {
                    char *buf = (char *)nk_arena_alloc(a, (size_t)sz + 1);
                    if (buf) {
                        size_t got = fread(buf, 1, (size_t)sz, cf);
                        buf[got] = '\0';
                        ob->ech_config = buf;
                    }
                }
                fclose(cf);
                if (ob->ech_config)
                    return;
            }
        }
        if (qsn && *qsn && !nk_has_ctl_or_space(qsn))
            ob->ech_config = nk_arena_strdup(a, qsn);
        else
            ob->ech_config = nk_arena_strdup(a, "auto");
        return;
    }
    const char *fq = jstr(ts, "echForceQuery");
    if (fq && (!strcasecmp(fq, "full") || !strcasecmp(fq, "half")))
        ob->ech_config = nk_arena_strdup(a, "auto");
}

static int parse_download_settings(nk_outbound *ob, nk_arena *a, const nk_json *ds, nk_error *err)
{
    if (ds->type != NK_JSON_OBJECT)
        return -1;
    const char *net = jstr(ds, "network");
    if (nk_json_get(ds, "network") && (!net || (strcmp(net, "xhttp") && strcmp(net, "splithttp"))))
        return -1;
    nk_outbound *dl = (nk_outbound *)nk_arena_calloc(a, sizeof(*dl));
    if (!dl)
        return -1;
    dl->tag = nk_arena_strdup(a, "download");
    dl->addr = jstr_dup(a, ds, "address");
    if (!dl->addr || !*dl->addr)
        dl->addr = ob->addr;
    dl->port = nk_json_int(nk_json_get(ds, "port"), ob->port > 0 ? ob->port : 443);
    if (dl->port < 1 || dl->port > 65535 || !dl->addr || nk_has_ctl_or_space(dl->addr))
        return -1;
    dl->uuid = ob->uuid;
    dl->network = NK_NET_XHTTP;

    const char *sec = jstr(ds, "security");
    dl->security = sec && *sec ? vless_security(sec) : ob->security;
    if (dl->security < 0 || (!sec && nk_json_get(ds, "security")) ||
        parse_finalmask_tcp(dl, nk_json_get(ds, "finalmask")) < 0)
        return -1;
    parse_tls_frag_fields(&dl->tcp_frag, ds);
    parse_tls_frag_fields(&dl->tcp_frag, nk_json_get(ds, "sockopt"));

    const nk_json *ts = nk_json_get(ds, "tlsSettings");
    if (ts && ts->type == NK_JSON_OBJECT) {
        dl->sni = jstr_dup(a, ts, "serverName");
        dl->alpn = json_join_alpn(a, nk_json_get(ts, "alpn"));
        dl->allow_insecure = nk_json_bool(nk_json_get(ts, "allowInsecure"), 0);
        const char *mv = jstr(ts, "maxVersion");
        if (mv && (!strcmp(mv, "1.2") || !strcasecmp(mv, "TLS1.2") || !strcasecmp(mv, "TLSv1.2")))
            dl->tls_max12 = 1;
        dl->fingerprint = jstr_dup(a, ts, "fingerprint");
        parse_tls_ech(dl, a, ts);
    }
    const nk_json *rs = nk_json_get(ds, "realitySettings");
    if (rs && rs->type == NK_JSON_OBJECT) {
        dl->sni = jstr_dup(a, rs, "serverName");
        dl->r_pubkey = jstr_dup(a, rs, "publicKey");
        if (!dl->r_pubkey || !*dl->r_pubkey)
            dl->r_pubkey = jstr_dup(a, rs, "password");
        dl->r_shortid = jstr_dup(a, rs, "shortId");
        dl->r_spiderx = jstr_dup(a, rs, "spiderX");
        dl->fingerprint = jstr_dup(a, rs, "fingerprint");
        dl->alpn = json_join_alpn(a, nk_json_get(rs, "alpn"));
    }

    const nk_json *dxs = nk_json_get(ds, "xhttpSettings");
    if (!dxs)
        dxs = nk_json_get(ds, "splithttpSettings");
    if (parse_xhttp(dl, a, dxs, err) < 0 || dl->dl_ob)
        return -1;
    if (!dl->xp_path)
        dl->xp_path = ob->xp_path ? ob->xp_path : (char *)"/";
    if (!dl->xp_host)
        dl->xp_host = ob->xp_host;
    if (!dl->sess_placement)
        dl->sess_placement = ob->sess_placement;
    if (!dl->sess_key)
        dl->sess_key = ob->sess_key;
    ob->dl_ob = dl;
    ob->separate_download = 1;
    return 0;
}

static int xhttp_apply(nk_outbound *ob, nk_arena *a, const nk_json *x, nk_error *err)
{
    if (!x || x->type != NK_JSON_OBJECT)
        return -1;

    const char *s;
    if ((s = jstr(x, "mode")) && !nk_has_ctl_or_space(s))
        ob->xp_mode = nk_arena_strdup(a, s);
    if ((s = jstr(x, "host")) && !nk_has_ctl_or_space(s))
        ob->xp_host = nk_arena_strdup(a, s);
    if ((s = jstr(x, "path")) && !nk_has_ctl_or_space(s))
        ob->xp_path = nk_arena_strdup(a, s);
    if ((s = jstr(x, "uplinkHTTPMethod")) && http_method_valid(s))
        ob->up_method = nk_arena_strdup(a, s);
    if ((s = jstr(x, "downlinkHTTPMethod")) && http_method_valid(s))
        ob->down_method = nk_arena_strdup(a, s);
    if ((s = jstr(x, "uplinkDataPlacement")) && !nk_has_ctl_or_space(s))
        ob->up_placement = nk_arena_strdup(a, s);
    if ((s = jstr(x, "uplinkDataKey")) && !nk_has_ctl_or_space(s))
        ob->up_key = nk_arena_strdup(a, s);
    if (((s = jstr(x, "sessionIDPlacement")) || (s = jstr(x, "sessionPlacement"))) &&
        !nk_has_ctl_or_space(s))
        ob->sess_placement = nk_arena_strdup(a, s);
    if (((s = jstr(x, "sessionIDKey")) || (s = jstr(x, "sessionKey"))) && !nk_has_ctl_or_space(s))
        ob->sess_key = nk_arena_strdup(a, s);
    if ((s = jstr(x, "seqPlacement")) && !nk_has_ctl_or_space(s))
        ob->seq_placement = nk_arena_strdup(a, s);
    if ((s = jstr(x, "seqKey")) && !nk_has_ctl_or_space(s))
        ob->seq_key = nk_arena_strdup(a, s);
    if ((s = jstr(x, "xPaddingPlacement")) && !nk_has_ctl_or_space(s))
        ob->pad_placement = nk_arena_strdup(a, s);
    if ((s = jstr(x, "xPaddingKey")) && !nk_has_ctl_or_space(s))
        ob->pad_key = nk_arena_strdup(a, s);
    if ((s = jstr(x, "xPaddingHeader")) && !nk_has_ctl_or_space(s) && !strchr(s, ':'))
        ob->pad_header = nk_arena_strdup(a, s);
    if ((s = jstr(x, "xPaddingMethod")) && !nk_has_ctl_or_space(s))
        ob->pad_method = nk_arena_strdup(a, s);

    const nk_json *v;
    if ((v = nk_json_get(x, "xPaddingObfsMode")))
        ob->pad_obfs = nk_json_bool(v, 0);
    if ((v = nk_json_get(x, "noGRPCHeader")))
        ob->no_grpc_header = nk_json_bool(v, 0);
    if ((v = nk_json_get(x, "downloadSettings")) && v->type != NK_JSON_NULL &&
        parse_download_settings(ob, a, v, err) < 0) {
        nk_err_set(err, "invalid XHTTP downloadSettings");
        return -1;
    }

    int from = 0, to = 0;
    if ((v = nk_json_get(x, "xPaddingBytes"))) {
        from = to = 0;
        jrange(v, &from, &to);
        if (to > 0) {
            ob->pad_from = from;
            ob->pad_to = to;
        }
    }
    if ((v = nk_json_get(x, "scMaxEachPostBytes"))) {
        from = to = 0;
        jrange(v, &from, &to);
        if (to > 0)
            ob->sc_max_post = to;
    }
    if ((v = nk_json_get(x, "scMinPostsIntervalMs"))) {
        from = to = 0;
        jrange(v, &from, &to);
        if (from > 0 || to > 0) {
            ob->sc_min_ms = from > 0 ? from : to;
            ob->sc_min_ms_to = to >= ob->sc_min_ms ? to : ob->sc_min_ms;
        }
    }
    if ((v = nk_json_get(x, "uplinkChunkSize"))) {
        from = to = 0;
        jrange(v, &from, &to);
        if (to > 0)
            ob->up_chunk = to;
    }

    const nk_json *xm = nk_json_get(x, "xmux");
    if (xm && xm->type == NK_JSON_OBJECT) {
        int ka = nk_json_int(nk_json_get(xm, "hKeepAlivePeriod"), 0);
        if (ka != 0)
            ob->xmux_keepalive_sec = ka;
        if ((v = nk_json_get(xm, "maxConnections"))) {
            from = to = 0;
            jrange(v, &from, &to);
            int mc = to > 0 ? to : from;
            if (mc > 0)
                ob->xmux_max_conns = mc > 8 ? 8 : mc;
        }
        if ((v = nk_json_get(xm, "hMaxRequestTimes"))) {
            from = to = 0;
            jrange(v, &from, &to);
            if (to > 0) {
                ob->xmux_max_req_from = from > 0 ? from : to;
                ob->xmux_max_req_to = to >= ob->xmux_max_req_from ? to : ob->xmux_max_req_from;
            }
        }
        if ((v = nk_json_get(xm, "hMaxReusableSecs"))) {
            from = to = 0;
            jrange(v, &from, &to);
            if (to > 0) {
                ob->xmux_max_sec_from = from > 0 ? from : to;
                ob->xmux_max_sec_to = to >= ob->xmux_max_sec_from ? to : ob->xmux_max_sec_from;
            }
        }
    }

    merge_headers(ob, a, nk_json_get(x, "headers"));
    return 0;
}

static int parse_xhttp(nk_outbound *ob, nk_arena *a, const nk_json *xs, nk_error *err)
{
    if (!xs || xs->type == NK_JSON_NULL)
        return 0;
    if (xhttp_apply(ob, a, xs, err) < 0)
        return -1;
    const nk_json *extra = nk_json_get(xs, "extra");
    if (extra) {
        const nk_json *ex = extra;
        if (extra->type == NK_JSON_STRING) {
            size_t len = 0;
            const char *s = nk_json_string(extra, &len);
            ex = nk_json_parse(a, s, len, NULL, err);
        }
        if (ex && ex->type == NK_JSON_OBJECT && xhttp_apply(ob, a, ex, err) < 0)
            return -1;
        /* Xray keeps host/path/mode from the outer object when present. */
        const char *s;
        if ((s = jstr(xs, "host")) && *s && !nk_has_ctl_or_space(s))
            ob->xp_host = nk_arena_strdup(a, s);
        if ((s = jstr(xs, "path")) && *s && !nk_has_ctl_or_space(s))
            ob->xp_path = nk_arena_strdup(a, s);
        if ((s = jstr(xs, "mode")) && *s && !nk_has_ctl_or_space(s))
            ob->xp_mode = nk_arena_strdup(a, s);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* outbound                                                            */
/* ------------------------------------------------------------------ */

static void outbound_defaults(nk_outbound *ob)
{
    if (!ob->xp_path)
        ob->xp_path = (char *)"/";
    if (!ob->sc_min_ms)
        ob->sc_min_ms = 30;
    if (!ob->pad_from && !ob->pad_to) {
        ob->pad_from = 100;
        ob->pad_to = 1000;
    }
}

static int is_anytls_name(const char *proto)
{
    return proto && !strcasecmp(proto, "anytls");
}

static int parse_anytls_duration_s(const nk_json *v)
{
    if (!v)
        return 0;
    if (v->type == NK_JSON_NUMBER)
        return (int)v->u.number;
    if (v->type == NK_JSON_STRING) {
        const char *s = nk_json_string(v, NULL);
        if (!s || !*s)
            return 0;
        char *end = NULL;
        long n = strtol(s, &end, 10);
        if (n <= 0)
            return 0;
        if (end && *end == 'm')
            n *= 60;
        else if (end && *end == 'h')
            n *= 3600;
        return (int)n;
    }
    return 0;
}

static int parse_anytls_json(nk_outbound *ob, nk_arena *a, const nk_json *jo)
{
    memset(ob, 0, sizeof(*ob));
    ob->tag = jstr_dup(a, jo, "tag");
    if (!ob->tag)
        ob->tag = nk_arena_strdup(a, "anytls");
    ob->network = NK_NET_ANYTLS;
    ob->security = NK_SEC_TLS;

    /* Support both sing-box top-level fields and Xray settings.servers[0] / settings */
    const nk_json *settings = nk_json_get(jo, "settings");
    const nk_json *srv = NULL;
    if (settings && settings->type == NK_JSON_OBJECT) {
        const nk_json *svs = nk_json_get(settings, "servers");
        if (!svs)
            svs = nk_json_get(settings, "vnext");
        if (svs && svs->type == NK_JSON_ARRAY && svs->u.array.count > 0)
            srv = nk_json_at(svs, 0);
        else
            srv = settings;
    }

    const char *addr = jstr(jo, "server");
    if (!addr && srv)
        addr = jstr(srv, "address");
    if (!addr && srv)
        addr = jstr(srv, "server");
    const nk_json *specified = nk_json_get(jo, "server_port");
    if (!specified && srv)
        specified = nk_json_get(srv, "port");
    int port = specified ? nk_json_int(specified, 0) : 443;
    if (specified && specified->type == NK_JSON_NUMBER && specified->u.number != port)
        return -1;
    const char *pw = jstr(jo, "password");
    if (!pw && srv)
        pw = jstr(srv, "password");
    if (!pw && srv)
        pw = jstr(srv, "auth");
    if (!addr || !*addr || nk_has_ctl_or_space(addr) || port < 1 || port > 65535 ||
        !pw || !*pw || strlen(pw) > 1024)
        return -1;
    ob->addr = nk_arena_strdup(a, addr);
    ob->port = port;
    ob->auth = nk_arena_strdup(a, pw);

    ob->anytls_idle_timeout_s = parse_anytls_duration_s(nk_json_get(jo, "idle_session_timeout"));
    if (!ob->anytls_idle_timeout_s && settings)
        ob->anytls_idle_timeout_s = parse_anytls_duration_s(nk_json_get(settings, "idle_session_timeout"));
    ob->anytls_min_idle = nk_json_int(nk_json_get(jo, "min_idle_session"), 0);
    if (!ob->anytls_min_idle && settings)
        ob->anytls_min_idle = nk_json_int(nk_json_get(settings, "min_idle_session"), 0);
    ob->anytls_client_meta = jstr_dup(a, jo, "client_metadata");
    if (!ob->anytls_client_meta && settings)
        ob->anytls_client_meta = jstr_dup(a, settings, "client_metadata");

    /* sing-box "tls" block */
    const nk_json *stls = nk_json_get(jo, "tls");
    if (stls && stls->type == NK_JSON_OBJECT) {
        if (!nk_json_bool(nk_json_get(stls, "enabled"), 1))
            ob->security = NK_SEC_NONE;
        const char *sni = jstr(stls, "server_name");
        if (!sni)
            sni = jstr(stls, "serverName");
        if (sni && *sni && !nk_has_ctl_or_space(sni))
            ob->sni = nk_arena_strdup(a, sni);
        ob->alpn = json_join_alpn(a, nk_json_get(stls, "alpn"));
        ob->allow_insecure = nk_json_bool(nk_json_get(stls, "insecure"), 0) ||
                             nk_json_bool(nk_json_get(stls, "allowInsecure"), 0);
        parse_tls_ech(ob, a, stls);
        const nk_json *r = nk_json_get(stls, "reality");
        if (r && r->type == NK_JSON_OBJECT && nk_json_bool(nk_json_get(r, "enabled"), 0)) {
            ob->security = NK_SEC_REALITY;
            ob->r_pubkey = jstr_dup(a, r, "public_key");
            ob->r_shortid = jstr_dup(a, r, "short_id");
        }
    }

    /* Xray "streamSettings" block */
    const nk_json *ss = nk_json_get(jo, "streamSettings");
    if (ss && ss->type == NK_JSON_OBJECT) {
        const char *sec = jstr(ss, "security");
        if (sec && !strcasecmp(sec, "none"))
            ob->security = NK_SEC_NONE;
        else if (sec && !strcasecmp(sec, "reality"))
            ob->security = NK_SEC_REALITY;
        else if (sec && !strcasecmp(sec, "tls"))
            ob->security = NK_SEC_TLS;
        const nk_json *ts = nk_json_get(ss, "tlsSettings");
        if (ts && ts->type == NK_JSON_OBJECT) {
            const char *sni = jstr(ts, "serverName");
            if (sni && *sni && !nk_has_ctl_or_space(sni))
                ob->sni = nk_arena_strdup(a, sni);
            ob->alpn = json_join_alpn(a, nk_json_get(ts, "alpn"));
            ob->allow_insecure = nk_json_bool(nk_json_get(ts, "allowInsecure"), 0);
            parse_tls_ech(ob, a, ts);
        }
        const nk_json *rs = nk_json_get(ss, "realitySettings");
        if (rs && rs->type == NK_JSON_OBJECT) {
            const char *sni = jstr(rs, "serverName");
            if (sni && *sni && !nk_has_ctl_or_space(sni))
                ob->sni = nk_arena_strdup(a, sni);
            ob->r_pubkey = jstr_dup(a, rs, "publicKey");
            if (!ob->r_pubkey || !*ob->r_pubkey)
                ob->r_pubkey = jstr_dup(a, rs, "password");
            ob->r_shortid = jstr_dup(a, rs, "shortId");
            ob->alpn = json_join_alpn(a, nk_json_get(rs, "alpn"));
        }
        const nk_json *so = nk_json_get(ss, "sockopt");
        if (so && so->type == NK_JSON_OBJECT) {
            int mk = nk_json_int(nk_json_get(so, "mark"), 0);
            if (mk > 0)
                ob->fwmark = (uint32_t)mk;
            const char *tcc = jstr(so, "tcpCongestion");
            if (tcc && nk_tcp_cc_valid(tcc))
                ob->tcp_cc = nk_arena_strdup(a, tcc);
            parse_tls_frag_fields(&ob->tcp_frag, so);
        }
    }
    outbound_defaults(ob);
    return 0;
}

static int is_hy2(const char *proto)
{
#ifdef NK_HY2
    return proto && (!strcmp(proto, "hysteria") || !strcmp(proto, "hysteria2") ||
                     !strcmp(proto, "hy2"));
#else
    return 0;
#endif
}

static int hy2_valid(nk_outbound *ob)
{
    if (!ob->addr || !*ob->addr || nk_has_ctl_or_space(ob->addr) ||
        ob->port < 1 || ob->port > 65535 ||
        !ob->auth || !*ob->auth || strlen(ob->auth) > 1024 || nk_has_ctl(ob->auth) ||
        (ob->sni && nk_has_ctl_or_space(ob->sni)))
        return 0;
    ob->security = NK_SEC_TLS;
    ob->network = NK_NET_HY2;
    outbound_defaults(ob);
    return 1;
}

static int hex_decode_arena(nk_arena *a, const char *hex, uint8_t **out, size_t *outlen)
{
    size_t n = strlen(hex);
    if (n & 1u)
        return -1;
    uint8_t *buf = (uint8_t *)nk_arena_alloc(a, n / 2 + 1);
    if (!buf)
        return -1;
    for (size_t i = 0; i < n; i += 2) {
        int hi = hex[i] >= '0' && hex[i] <= '9' ? hex[i] - '0'
                 : (hex[i] | 32) >= 'a' && (hex[i] | 32) <= 'f' ? (hex[i] | 32) - 'a' + 10
                                                                : -1;
        int lo = hex[i + 1] >= '0' && hex[i + 1] <= '9' ? hex[i + 1] - '0'
                 : (hex[i + 1] | 32) >= 'a' && (hex[i + 1] | 32) <= 'f' ? (hex[i + 1] | 32) - 'a' + 10
                                                                        : -1;
        if (hi < 0 || lo < 0)
            return -1;
        buf[i / 2] = (uint8_t)((hi << 4) | lo);
    }
    *out = buf;
    *outlen = n / 2;
    return 0;
}

static int push_udp_mask(nk_outbound *ob, nk_arena *a, const nk_udp_mask_spec *spec)
{
    nk_udp_mask_spec *arr =
        (nk_udp_mask_spec *)nk_arena_alloc(a, (ob->nudp_masks + 1) * sizeof(*arr));
    if (!arr)
        return -1;
    if (ob->nudp_masks)
        memcpy(arr, ob->udp_masks, ob->nudp_masks * sizeof(*arr));
    arr[ob->nudp_masks++] = *spec;
    ob->udp_masks = arr;
    return 0;
}

static int parse_noise_mask(nk_udp_mask_spec *spec, nk_arena *a, const nk_json *st)
{
    if (!st || st->type != NK_JSON_OBJECT)
        return 0;
    if (jstr(st, "script"))
        return -1; /* Lua noise scripts unsupported */
    jrange(nk_json_get(st, "reset"), &spec->reset_min, &spec->reset_max);
    const nk_json *arr = nk_json_get(st, "noise");
    if (!arr || arr->type != NK_JSON_ARRAY || !arr->u.array.count)
        return 0;
    nk_noise_item *items =
        (nk_noise_item *)nk_arena_calloc(a, arr->u.array.count * sizeof(*items));
    if (!items)
        return -1;
    for (size_t i = 0; i < arr->u.array.count; i++) {
        const nk_json *it = nk_json_at(arr, i);
        if (!it || it->type != NK_JSON_OBJECT)
            return -1;
        nk_noise_item *dst = &items[i];
        dst->range_min = 0;
        dst->range_max = 255;
        jrange(nk_json_get(it, "rand"), &dst->rand_min, &dst->rand_max);
        const nk_json *rr = nk_json_get(it, "randRange");
        if (rr) {
            jrange(rr, &dst->range_min, &dst->range_max);
            if (dst->range_min < 0 || dst->range_max > 255 || dst->range_min > dst->range_max)
                return -1;
        }
        jrange(nk_json_get(it, "delay"), &dst->delay_min, &dst->delay_max);
        const char *nt = jstr(it, "type");
        const nk_json *pkt = nk_json_get(it, "packet");
        if (pkt && pkt->type == NK_JSON_STRING) {
            const char *ps = pkt->u.string.ptr;
            size_t plen = pkt->u.string.len;
            if (!nt || !strcasecmp(nt, "str")) {
                dst->packet = (uint8_t *)nk_arena_strndup(a, ps, plen);
                if (!dst->packet && plen > 0)
                    return -1;
                dst->packet_len = plen;
            } else if (!strcasecmp(nt, "hex")) {
                if (hex_decode_arena(a, ps, &dst->packet, &dst->packet_len) != 0)
                    return -1;
            } else if (!strcasecmp(nt, "base64")) {
                char *dec = NULL;
                size_t dlen = 0;
                if (nk_base64_decode(a, ps, plen, &dec, &dlen) != 0)
                    return -1;
                dst->packet = (uint8_t *)dec;
                dst->packet_len = dlen;
            } else if (!strcasecmp(nt, "rand")) {
                /* rand type ignores packet */
            } else {
                return -1;
            }
        }
    }
    spec->noise = items;
    spec->nnoise = arr->u.array.count;
    return 0;
}

static int parse_finalmask_udp(nk_outbound *ob, nk_arena *a, const nk_json *fm)
{
    const nk_json *udp = nk_json_get(fm, "udp");
    if (!udp || udp->type == NK_JSON_NULL)
        return 0;
    if (udp->type != NK_JSON_ARRAY)
        return -1;
    if (udp->u.array.count == 0)
        return 0;
    if (udp->u.array.count > 32 || ob->nudp_masks > 32 - udp->u.array.count)
        return -1;
    size_t total = ob->nudp_masks + udp->u.array.count;
    nk_udp_mask_spec *arr = (nk_udp_mask_spec *)nk_arena_calloc(a, total * sizeof(*arr));
    if (!arr)
        return -1;
    if (ob->nudp_masks)
        memcpy(arr, ob->udp_masks, ob->nudp_masks * sizeof(*arr));
    size_t idx = ob->nudp_masks;
    for (size_t i = 0; i < udp->u.array.count; i++) {
        const nk_json *m = nk_json_at(udp, i);
        if (!m || m->type != NK_JSON_OBJECT)
            return -1;
        const char *type = jstr(m, "type");
        const nk_json *st = nk_json_get(m, "settings");
        if (!type || !*type)
            return -1;
        nk_udp_mask_spec spec;
        memset(&spec, 0, sizeof(spec));
        if (!strcasecmp(type, "salamander")) {
            const char *pw = jstr(st, "password");
            int pmin = 0, pmax = 0;
            jrange(nk_json_get(st, "packetSize"), &pmin, &pmax);
            if (!pw || strlen(pw) < 4 || pmax > 0)
                return -1; /* gecko packetSize fragmentation unsupported */
            spec.type = NK_UDP_MASK_SALAMANDER;
            spec.password = nk_arena_strdup(a, pw);
        } else if (!strcasecmp(type, "mkcp-legacy")) {
            const char *hdr = jstr(st, "header");
            const char *val = jstr(st, "value");
            if (!hdr || !*hdr) {
                if (!val || !*val) {
                    spec.type = NK_UDP_MASK_MKCP_ORIG;
                } else {
                    spec.type = NK_UDP_MASK_MKCP_AES128GCM;
                    spec.password = nk_arena_strdup(a, val);
                }
            } else if (!strcasecmp(hdr, "dns")) {
                spec.type = NK_UDP_MASK_HEADER_DNS;
                spec.domain = nk_arena_strdup(a, val && *val ? val : "www.baidu.com");
            } else if (!strcasecmp(hdr, "dtls")) {
                spec.type = NK_UDP_MASK_HEADER_DTLS;
            } else if (!strcasecmp(hdr, "srtp")) {
                spec.type = NK_UDP_MASK_HEADER_SRTP;
            } else if (!strcasecmp(hdr, "utp")) {
                spec.type = NK_UDP_MASK_HEADER_UTP;
            } else if (!strcasecmp(hdr, "wechat") || !strcasecmp(hdr, "wechat-video")) {
                spec.type = NK_UDP_MASK_HEADER_WECHAT;
            } else if (!strcasecmp(hdr, "wireguard")) {
                spec.type = NK_UDP_MASK_HEADER_WG;
            } else {
                return -1;
            }
        } else if (!strcasecmp(type, "mkcp-original")) {
            spec.type = NK_UDP_MASK_MKCP_ORIG;
        } else if (!strcasecmp(type, "mkcp-aes128gcm")) {
            const char *pw = jstr(st, "password");
            if (!pw)
                pw = jstr(st, "value");
            spec.type = NK_UDP_MASK_MKCP_AES128GCM;
            spec.password = nk_arena_strdup(a, pw ? pw : "");
        } else if (!strcasecmp(type, "header-dns")) {
            const char *dom = jstr(st, "domain");
            if (!dom)
                dom = jstr(st, "value");
            spec.type = NK_UDP_MASK_HEADER_DNS;
            spec.domain = nk_arena_strdup(a, dom && *dom ? dom : "www.baidu.com");
        } else if (!strcasecmp(type, "header-dtls")) {
            spec.type = NK_UDP_MASK_HEADER_DTLS;
        } else if (!strcasecmp(type, "header-srtp")) {
            spec.type = NK_UDP_MASK_HEADER_SRTP;
        } else if (!strcasecmp(type, "header-utp")) {
            spec.type = NK_UDP_MASK_HEADER_UTP;
        } else if (!strcasecmp(type, "header-wechat")) {
            spec.type = NK_UDP_MASK_HEADER_WECHAT;
        } else if (!strcasecmp(type, "header-wireguard")) {
            spec.type = NK_UDP_MASK_HEADER_WG;
        } else if (!strcasecmp(type, "noise")) {
            spec.type = NK_UDP_MASK_NOISE;
            if (parse_noise_mask(&spec, a, st) != 0)
                return -1;
        } else {
            return -1;
        }
        arr[idx++] = spec;
    }
    ob->udp_masks = arr;
    ob->nudp_masks = idx;
    return 0;
}

static int parse_duration_ms_str(const nk_json *v, int def_ms)
{
    if (!v)
        return def_ms;
    if (v->type == NK_JSON_NUMBER)
        return nk_json_int(v, def_ms);
    if (v->type != NK_JSON_STRING)
        return def_ms;
    const char *s = nk_json_string(v, NULL);
    if (!s || !*s)
        return def_ms;
    char *end = NULL;
    long n = strtol(s, &end, 10);
    if (end == s || n <= 0)
        return def_ms;
    int scale = !strcmp(end, "ms") ? 1 : (!*end || !strcmp(end, "s")) ? 1000 :
                !strcmp(end, "m") ? 60000 : 0;
    if (!scale || n > INT_MAX / scale)
        return def_ms;
    return (int)n * scale;
}

static void parse_xray_fragment_obj(nk_tcp_frag_spec *f, const nk_json *st)
{
    if (!st || st->type != NK_JSON_OBJECT)
        return;
    memset(f, 0, sizeof(*f));
    f->enabled = 1;
    const char *pkts = jstr(st, "packets");
    if (pkts && !strcasecmp(pkts, "tlshello")) {
        f->tlshello = 1;
    } else if (pkts && *pkts) {
        jrange(nk_json_get(st, "packets"), &f->packets_from, &f->packets_to);
    }
    const nk_json *lens = nk_json_get(st, "lengths");
    if (lens && lens->type == NK_JSON_ARRAY && lens->u.array.count)
        jrange(nk_json_at(lens, 0), &f->len_from, &f->len_to);
    else
        jrange(nk_json_get(st, "length"), &f->len_from, &f->len_to);
    const nk_json *dels = nk_json_get(st, "delays");
    if (dels && dels->type == NK_JSON_ARRAY && dels->u.array.count)
        jrange(nk_json_at(dels, 0), &f->delay_from, &f->delay_to);
    else {
        const nk_json *dv = nk_json_get(st, "delay");
        if (!dv)
            dv = nk_json_get(st, "interval");
        jrange(dv, &f->delay_from, &f->delay_to);
    }
    jrange(nk_json_get(st, "maxSplit"), &f->max_split_from, &f->max_split_to);
}

static void parse_tls_frag_fields(nk_tcp_frag_spec *f, const nk_json *obj)
{
    if (!obj || obj->type != NK_JSON_OBJECT)
        return;
    int sp = nk_json_bool(nk_json_get(obj, "tls_fragment"), 0);
    int sr = nk_json_bool(nk_json_get(obj, "tls_record_fragment"), 0);
    const char *method = jstr(obj, "tls_fragment");
    if (method && !strcmp(method, "segment"))
        sp = 1;
    if (method && !strcmp(method, "record"))
        sr = 1;
    if (sp || sr) {
        memset(f, 0, sizeof(*f));
        f->enabled = 1;
        f->sni_split_packet = sp;
        f->sni_split_record = sr;
        f->fallback_delay_ms =
            parse_duration_ms_str(nk_json_get(obj, "tls_fragment_fallback_delay"), 500);
    }
    const nk_json *xf = nk_json_get(obj, "fragment");
    if (xf && xf->type == NK_JSON_OBJECT && !f->enabled)
        parse_xray_fragment_obj(f, xf);
}

static int parse_finalmask_tcp(nk_outbound *ob, const nk_json *fm)
{
    const nk_json *tcp = nk_json_get(fm, "tcp");
    if (!tcp || tcp->type == NK_JSON_NULL)
        return 0;
    if (tcp->type != NK_JSON_ARRAY)
        return -1;
    for (size_t i = 0; i < tcp->u.array.count; i++) {
        const nk_json *m = nk_json_at(tcp, i);
        if (!m || m->type != NK_JSON_OBJECT)
            return -1;
        const char *type = jstr(m, "type");
        const nk_json *st = nk_json_get(m, "settings");
        if (!type || !*type)
            return -1;
        if (!strcasecmp(type, "fragment")) {
            parse_xray_fragment_obj(&ob->tcp_frag, st);
        } else if (!strcasecmp(type, "tls_fragment") || !strcasecmp(type, "tlsfragment")) {
            nk_tcp_frag_spec *f = &ob->tcp_frag;
            memset(f, 0, sizeof(*f));
            f->enabled = 1;
            f->sni_split_packet = nk_json_bool(nk_json_get(st, "split_packet"), 1);
            f->sni_split_record = nk_json_bool(nk_json_get(st, "split_record"), 0);
            f->fallback_delay_ms =
                parse_duration_ms_str(nk_json_get(st, "fallback_delay"), 500);
        } else {
            return -1;
        }
    }
    return 0;
}

static int is_wg_name(const char *s)
{
    return s && (!strcasecmp(s, "wireguard") || !strcasecmp(s, "wg") ||
                 !strcasecmp(s, "amneziawg") || !strcasecmp(s, "awg"));
}

static void parse_u32_range_str(const char *s, nk_u32_range *out)
{
    if (!s || !*s)
        return;
    char *end = NULL;
    unsigned long lo = strtoul(s, &end, 10);
    if (end == s || lo > UINT32_MAX)
        return;
    unsigned long hi = lo;
    if (*end == '-') {
        char *e2 = NULL;
        unsigned long b = strtoul(end + 1, &e2, 10);
        if (e2 != end + 1 && b >= lo && b <= UINT32_MAX)
            hi = b;
    }
    out->lo = (uint32_t)lo;
    out->hi = (uint32_t)hi;
}

static void parse_u32_range_json(const nk_json *v, nk_u32_range *out)
{
    if (!v)
        return;
    if (v->type == NK_JSON_NUMBER && v->u.number >= 0) {
        uint32_t n = (uint32_t)v->u.number;
        out->lo = out->hi = n;
    } else if (v->type == NK_JSON_STRING) {
        parse_u32_range_str(nk_json_string(v, NULL), out);
    } else if (v->type == NK_JSON_OBJECT) {
        uint32_t lo = (uint32_t)nk_json_int(nk_json_get(v, "min"), 0);
        uint32_t hi = (uint32_t)nk_json_int(nk_json_get(v, "max"), (int)lo);
        if (hi < lo)
            hi = lo;
        out->lo = lo;
        out->hi = hi;
    }
}

static void parse_wg_reserved_json(const nk_json *v, uint8_t out[3], int *has)
{
    if (!v)
        return;
    if (v->type == NK_JSON_ARRAY && v->u.array.count == 3) {
        for (int i = 0; i < 3; i++)
            out[i] = (uint8_t)nk_json_int(nk_json_at(v, (size_t)i), 0);
        *has = 1;
    } else if (v->type == NK_JSON_STRING) {
        const char *s = nk_json_string(v, NULL);
        if (!s || !*s)
            return;
        int a = 0, b = 0, c = 0;
        if (sscanf(s, "%d,%d,%d", &a, &b, &c) == 3) {
            out[0] = (uint8_t)a;
            out[1] = (uint8_t)b;
            out[2] = (uint8_t)c;
            *has = 1;
        }
    }
}

static void parse_awg_json(nk_awg_opts *awg, nk_arena *a, const nk_json *am)
{
    if (!am || am->type != NK_JSON_OBJECT)
        return;
    int v;
    if ((v = nk_json_int(nk_json_get(am, "jc"), 0)) > 0) awg->jc = v;
    if ((v = nk_json_int(nk_json_get(am, "jmin"), 0)) > 0) awg->jmin = v;
    if ((v = nk_json_int(nk_json_get(am, "jmax"), 0)) > 0) awg->jmax = v;
    if ((v = nk_json_int(nk_json_get(am, "s1"), 0)) > 0) awg->s1 = v;
    if ((v = nk_json_int(nk_json_get(am, "s2"), 0)) > 0) awg->s2 = v;
    if ((v = nk_json_int(nk_json_get(am, "s3"), 0)) > 0) awg->s3 = v;
    if ((v = nk_json_int(nk_json_get(am, "s4"), 0)) > 0) awg->s4 = v;
    parse_u32_range_json(nk_json_get(am, "h1"), &awg->h1);
    parse_u32_range_json(nk_json_get(am, "h2"), &awg->h2);
    parse_u32_range_json(nk_json_get(am, "h3"), &awg->h3);
    parse_u32_range_json(nk_json_get(am, "h4"), &awg->h4);
    static const char *const ikeys[5] = { "i1", "i2", "i3", "i4", "i5" };
    for (int i = 0; i < 5; i++) {
        char *is = jstr_dup(a, am, ikeys[i]);
        if (is)
            awg->i_spec[i] = is;
    }
    char *hpk = jstr_dup(a, am, "header_protection_key");
    if (!hpk)
        hpk = jstr_dup(a, am, "headerProtectionKey");
    if (hpk)
        awg->header_protection_key = hpk;
    parse_u32_range_json(nk_json_get(am, "content_padding_addition"), &awg->content_pad);
    parse_u32_range_json(nk_json_get(am, "rekey_after_time"), &awg->rekey_after_s);
    parse_u32_range_json(nk_json_get(am, "rekey_timeout"), &awg->rekey_timeout_s);
    parse_u32_range_json(nk_json_get(am, "reject_after_time"), &awg->reject_after_s);
    parse_u32_range_json(nk_json_get(am, "keepalive_timeout"), &awg->keepalive_s);
    parse_u32_range_json(nk_json_get(am, "max_handshake_attempts"), &awg->max_hs_attempts);
    if (nk_json_bool(nk_json_get(am, "random_trailers"), 0))
        awg->random_trailers = 1;
    if (nk_json_bool(nk_json_get(am, "disable_cookies"), 0))
        awg->disable_cookies = 1;
}

static void assign_wg_addr(nk_arena *a, nk_outbound *ob, const char *s)
{
    if (!s || !*s)
        return;
    if (strchr(s, ':')) {
        if (!ob->wg_local_v6)
            ob->wg_local_v6 = nk_arena_strdup(a, s);
    } else if (!ob->wg_local_v4) {
        ob->wg_local_v4 = nk_arena_strdup(a, s);
    }
}

static int parse_wg_json(nk_outbound *ob, nk_arena *a, const nk_json *o)
{
    memset(ob, 0, sizeof(*ob));
    ob->tag = jstr_dup(a, o, "tag");
    if (!ob->tag)
        ob->tag = nk_arena_strdup(a, "wireguard");
    ob->network = NK_NET_WG;
    ob->security = NK_SEC_NONE;

    const nk_json *st = nk_json_get(o, "settings");
    const nk_json *src = (st && st->type == NK_JSON_OBJECT) ? st : o;

    ob->wg_privkey = jstr_dup(a, src, "private_key");
    if (!ob->wg_privkey)
        ob->wg_privkey = jstr_dup(a, src, "secretKey");
    if (!ob->wg_privkey)
        ob->wg_privkey = jstr_dup(a, o, "private_key");

    const nk_json *addrs = nk_json_get(src, "address");
    if (!addrs)
        addrs = nk_json_get(src, "local_address");
    if (addrs && addrs->type == NK_JSON_STRING) {
        assign_wg_addr(a, ob, nk_json_string(addrs, NULL));
    } else if (addrs && addrs->type == NK_JSON_ARRAY) {
        for (size_t i = 0; i < addrs->u.array.count; i++)
            assign_wg_addr(a, ob, nk_json_string(nk_json_at(addrs, i), NULL));
    }

    const nk_json *rdns = nk_json_get(src, "remoteDNS");
    if (!rdns)
        rdns = nk_json_get(src, "dns");
    if (rdns && rdns->type == NK_JSON_STRING)
        ob->wg_dns = nk_arena_strdup(a, nk_json_string(rdns, NULL));
    else if (rdns && rdns->type == NK_JSON_ARRAY && rdns->u.array.count > 0)
        ob->wg_dns = nk_arena_strdup(a, nk_json_string(nk_json_at(rdns, 0), NULL));

    ob->wg_mtu = nk_json_int(nk_json_get(src, "mtu"), 0);
    parse_wg_reserved_json(nk_json_get(src, "reserved"), ob->wg_reserved, &ob->wg_has_reserved);

    /* Peer: either peers[0] (sing-box endpoint / Xray) or flat fields (legacy sing-box outbound) */
    const nk_json *peers = nk_json_get(src, "peers");
    const nk_json *p0 = (peers && peers->type == NK_JSON_ARRAY) ? nk_json_at(peers, 0) : NULL;
    if (p0 && p0->type == NK_JSON_OBJECT) {
        ob->wg_pubkey = jstr_dup(a, p0, "public_key");
        if (!ob->wg_pubkey)
            ob->wg_pubkey = jstr_dup(a, p0, "publicKey");
        ob->wg_psk = jstr_dup(a, p0, "pre_shared_key");
        if (!ob->wg_psk)
            ob->wg_psk = jstr_dup(a, p0, "preSharedKey");
        ob->wg_keepalive = nk_json_int(nk_json_get(p0, "persistent_keepalive_interval"), 0);
        if (!ob->wg_keepalive)
            ob->wg_keepalive = nk_json_int(nk_json_get(p0, "keepAlive"), 0);
        parse_wg_reserved_json(nk_json_get(p0, "reserved"), ob->wg_reserved, &ob->wg_has_reserved);

        const char *ep = jstr(p0, "endpoint");
        if (ep && *ep) {
            char h[256];
            int port = 51820;
            if (nk_parse_hostport(ep, h, &port, 51820) == 0) {
                ob->addr = nk_arena_strdup(a, h);
                ob->port = port;
            }
        } else {
            ob->addr = jstr_dup(a, p0, "address");
            if (!ob->addr)
                ob->addr = jstr_dup(a, p0, "server");
            ob->port = nk_json_int(nk_json_get(p0, "port"), 0);
            if (!ob->port)
                ob->port = nk_json_int(nk_json_get(p0, "server_port"), 51820);
        }
    } else {
        ob->addr = jstr_dup(a, src, "server");
        if (!ob->addr)
            ob->addr = jstr_dup(a, src, "address");
        ob->port = nk_json_int(nk_json_get(src, "server_port"), 51820);
        ob->wg_pubkey = jstr_dup(a, src, "peer_public_key");
        ob->wg_psk = jstr_dup(a, src, "pre_shared_key");
        ob->wg_keepalive = nk_json_int(nk_json_get(src, "persistent_keepalive_interval"), 0);
    }

    /* AmneziaWG options (nested "amnezia" or flat on settings/root) */
    parse_awg_json(&ob->awg, a, nk_json_get(o, "amnezia"));
    parse_awg_json(&ob->awg, a, nk_json_get(src, "amnezia"));
    parse_awg_json(&ob->awg, a, src);

    const nk_json *so = nk_json_get(nk_json_get(o, "streamSettings"), "sockopt");
    int mark = nk_json_int(nk_json_get(so, "mark"), 0);
    if (!mark)
        mark = nk_json_int(nk_json_get(o, "routing_mark"), 0);
    if (mark > 0)
        ob->fwmark = (uint32_t)mark;

    return (ob->addr && *ob->addr && ob->port >= 1 && ob->port <= 65535 &&
            ob->wg_privkey && *ob->wg_privkey && ob->wg_pubkey && *ob->wg_pubkey)
               ? 0
               : -1;
}

static int is_dnstt_name(const char *s)
{
    return s && (!strcasecmp(s, "dnstt") || !strcasecmp(s, "noizdns"));
}

static int dnstt_enc_from_mode(const char *mode, int default_noiz)
{
    if (mode && *mode) {
        if (!strcasecmp(mode, "base36") || !strcasecmp(mode, "noizdns"))
            return NK_DNSTT_ENC_BASE36;
        if (!strcasecmp(mode, "hex"))
            return NK_DNSTT_ENC_HEX;
        return NK_DNSTT_ENC_BASE32;
    }
    return default_noiz ? NK_DNSTT_ENC_BASE36 : NK_DNSTT_ENC_BASE32;
}

static int hex64_valid(const char *s)
{
    if (!s || strlen(s) != 64)
        return 0;
    for (int i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return 0;
    }
    return 1;
}

static int parse_dnstt_opts(nk_outbound *ob, nk_arena *a, const nk_json *ds, int default_noiz)
{
    if (!ds || ds->type != NK_JSON_OBJECT)
        return -1;
    const char *dom = jstr(ds, "domain");
    const char *pub = jstr(ds, "pubkey");
    if (!pub)
        pub = jstr(ds, "publicKey");
    if (!dom || !*dom || nk_has_ctl_or_space(dom) || !hex64_valid(pub))
        return -1;
    ob->dnstt_domain = nk_arena_strdup(a, dom);
    ob->dnstt_pubkey = nk_arena_strdup(a, pub);
    const char *res = jstr(ds, "resolver");
    if (res && *res) {
        if (nk_has_ctl_or_space(res))
            return -1;
        ob->dnstt_resolver = nk_arena_strdup(a, res);
    }
    const char *doh = jstr(ds, "dohUrl");
    if (!doh)
        doh = jstr(ds, "doh_url");
    if (!doh)
        doh = jstr(ds, "doh");
    if (doh && *doh) {
        if (nk_has_ctl_or_space(doh))
            return -1;
        ob->dnstt_doh = nk_arena_strdup(a, doh);
    }
    const char *doh_ip = jstr(ds, "dohIp");
    if (doh_ip && *doh_ip) {
        if (nk_has_ctl_or_space(doh_ip))
            return -1;
        ob->dnstt_doh_ip = nk_arena_strdup(a, doh_ip);
    }
    ob->dnstt_enc = dnstt_enc_from_mode(jstr(ds, "mode"), default_noiz);
    ob->dnstt_mtu = nk_json_int(nk_json_get(ds, "mtu"), 0);
    const char *inner = jstr(ds, "inner");
    if (inner && !strcasecmp(inner, "raw"))
        ob->dnstt_raw = 1;
    if (!ob->dnstt_resolver && !ob->dnstt_doh) {
        if (ob->addr && *ob->addr)
            ob->dnstt_resolver = nk_arena_printf(
                a, strchr(ob->addr, ':') ? "[%s]:%d" : "%s:%d", ob->addr, ob->port > 0 ? ob->port : 53);
        else
            return -1;
    }
    return 0;
}

static int parse_dnstt_json(nk_outbound *ob, nk_arena *a, const nk_json *o, int default_noiz)
{
    memset(ob, 0, sizeof(*ob));
    ob->tag = jstr_dup(a, o, "tag");
    if (!ob->tag)
        ob->tag = nk_arena_strdup(a, default_noiz ? "noizdns" : "dnstt");
    const nk_json *st = nk_json_get(o, "settings");
    ob->addr = jstr_dup(a, st, "address");
    ob->port = nk_json_int(nk_json_get(st, "port"), 53);
    if (parse_dnstt_opts(ob, a, st, default_noiz) != 0)
        return -1;
    if (!ob->addr)
        ob->addr = ob->dnstt_resolver ? ob->dnstt_resolver : ob->dnstt_domain;
    ob->network = NK_NET_DNSTT;
    ob->security = NK_SEC_NONE;
    {
        int mk = nk_json_int(nk_json_get(nk_json_get(nk_json_get(o, "streamSettings"), "sockopt"), "mark"), 0);
        if (mk > 0)
            ob->fwmark = (uint32_t)mk;
    }
    outbound_defaults(ob);
    return 0;
}

static int parse_port_ranges_str(nk_outbound *ob, nk_arena *a, const char *s)
{
    if (!s || !*s)
        return 0;
    size_t count = 1;
    for (const char *p = s; *p; p++) {
        if (*p == ',')
            count++;
    }
    nk_port_range *arr = (nk_port_range *)nk_arena_alloc(
        a, (ob->nhy2_ports + count) * sizeof(*arr));
    if (!arr)
        return -1;
    if (ob->nhy2_ports)
        memcpy(arr, ob->hy2_ports, ob->nhy2_ports * sizeof(*arr));
    size_t idx = ob->nhy2_ports;
    const char *p = s;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        char *end = NULL;
        unsigned long lo = strtoul(p, &end, 10);
        if (end == p || lo < 1 || lo > 65535)
            return -1;
        unsigned long hi = lo;
        if (*end == '-') {
            char *e2 = NULL;
            hi = strtoul(end + 1, &e2, 10);
            if (e2 == end + 1 || hi < lo || hi > 65535)
                return -1;
            end = e2;
        }
        while (*end == ' ' || *end == '\t')
            end++;
        if (*end != '\0' && *end != ',')
            return -1;
        arr[idx].from = (uint16_t)lo;
        arr[idx].to = (uint16_t)hi;
        idx++;
        p = (*end == ',') ? end + 1 : end;
        if (*end == ',' && !*p)
            return -1;
    }
    ob->hy2_ports = arr;
    ob->nhy2_ports = idx;
    return 0;
}

static int parse_hop_interval_str(const char *s)
{
    if (!s || !*s)
        return 0;
    char *end = NULL;
    long n = strtol(s, &end, 10);
    if (end == s || n <= 0)
        return -1;
    int scale = (!*end || !strcmp(end, "s")) ? 1 : !strcmp(end, "m") ? 60 :
                !strcmp(end, "h") ? 3600 : 0;
    if (!scale || n > 3600 / scale)
        return 3600;
    return (int)(n * scale);
}

static int parse_hop_interval_json(const nk_json *v)
{
    if (!v || v->type == NK_JSON_NULL)
        return 0;
    if (v->type == NK_JSON_NUMBER) {
        int n = nk_json_int(v, 0);
        if (n <= 0)
            return -1;
        return n > 3600 ? 3600 : n;
    }
    if (v->type == NK_JSON_STRING)
        return parse_hop_interval_str(nk_json_string(v, NULL));
    return -1;
}

static int parse_hy2_bw_json(const nk_json *v, int is_mbps_num, uint64_t *out)
{
    if (!v || v->type == NK_JSON_NULL)
        return 0;
    if (v->type == NK_JSON_STRING)
        return nk_hy2_parse_bandwidth(nk_json_string(v, NULL), out);
    if (v->type == NK_JSON_NUMBER) {
        double n = v->u.number;
        if (!isfinite(n) || n < 0.0)
            return -1;
        if (n == 0.0) {
            *out = 0;
            return 0;
        }
        double bytes_f = is_mbps_num ? (n * 1e6) / 8.0 : n / 8.0;
        if (!isfinite(bytes_f) || bytes_f < (double)NK_HY2_BRUTAL_MIN_BPS ||
            bytes_f > (double)NK_HY2_BRUTAL_MAX_BPS)
            return -1;
        *out = (uint64_t)bytes_f;
        return 0;
    }
    return -1;
}

static int parse_hy2_mbps_str(const char *s, uint64_t *out)
{
    if (!s || !*s)
        return 0;
    char buf[64];
    int n = snprintf(buf, sizeof(buf), "%s mbps", s);
    if (n <= 0 || (size_t)n >= sizeof(buf))
        return -1;
    return nk_hy2_parse_bandwidth(buf, out);
}

static int parse_hy2_json(nk_outbound *ob, nk_arena *a, const nk_json *o)
{
    const nk_json *settings = nk_json_get(o, "settings");
    const nk_json *ss = nk_json_get(o, "streamSettings");
    const nk_json *hs = nk_json_get(ss, "hysteriaSettings");
    const nk_json *ts = nk_json_get(ss, "tlsSettings");
    const char *sec = jstr(ss, "security");
    const char *net = jstr(ss, "network");
    if (!sec || strcmp(sec, "tls") || !is_hy2(net) ||
        nk_json_int(nk_json_get(settings, "version"), 2) != 2 ||
        nk_json_int(nk_json_get(hs, "version"), 2) != 2 ||
        nk_json_bool(nk_json_get(ts, "allowInsecure"), 0) ||
        nk_json_get(ts, "pinnedPeerCertSha256"))
        return -1;
    memset(ob, 0, sizeof(*ob));
    ob->tag = jstr_dup(a, o, "tag");
    if (!ob->tag)
        ob->tag = nk_arena_strdup(a, "hy2");
    ob->addr = jstr_dup(a, settings, "address");
    ob->port = nk_json_int(nk_json_get(settings, "port"), 443);
    ob->auth = jstr_dup(a, hs, "auth");
    ob->sni = jstr_dup(a, ts, "serverName");

    /* Hysteria 2 obfs (salamander) */
    const nk_json *obfs = nk_json_get(hs, "obfs");
    if (obfs && obfs->type != NK_JSON_NULL) {
        const char *otype = NULL, *opw = NULL;
        if (obfs->type == NK_JSON_OBJECT) {
            otype = jstr(obfs, "type");
            const nk_json *sal = nk_json_get(obfs, "salamander");
            opw = jstr(sal, "password");
            if (!opw)
                opw = jstr(obfs, "password");
        } else if (obfs->type == NK_JSON_STRING) {
            otype = obfs->u.string.ptr;
            opw = jstr(hs, "obfsPassword");
        }
        if (!otype || strcasecmp(otype, "salamander") || !opw || strlen(opw) < 4)
            return -1;
        nk_udp_mask_spec spec;
        memset(&spec, 0, sizeof(spec));
        spec.type = NK_UDP_MASK_SALAMANDER;
        spec.password = nk_arena_strdup(a, opw);
        if (push_udp_mask(ob, a, &spec) != 0)
            return -1;
    }

    if (parse_finalmask_udp(ob, a, nk_json_get(ss, "finalmask")) != 0)
        return -1;
    {
        const nk_json *pv = nk_json_get(settings, "ports");
        if (!pv)
            pv = nk_json_get(hs, "ports");
        if (!pv)
            pv = nk_json_get(hs, "mport");
        if (pv && pv->type == NK_JSON_STRING) {
            if (parse_port_ranges_str(ob, a, nk_json_string(pv, NULL)) != 0)
                return -1;
        } else if (pv && pv->type == NK_JSON_ARRAY) {
            for (size_t i = 0; i < pv->u.array.count; i++) {
                const nk_json *it = nk_json_at(pv, i);
                if (it && it->type == NK_JSON_STRING) {
                    if (parse_port_ranges_str(ob, a, nk_json_string(it, NULL)) != 0)
                        return -1;
                } else if (it && it->type == NK_JSON_NUMBER) {
                    int pn = nk_json_int(it, 0);
                    char pb[16];
                    if (pn < 1 || pn > 65535)
                        return -1;
                    snprintf(pb, sizeof(pb), "%d", pn);
                    if (parse_port_ranges_str(ob, a, pb) != 0)
                        return -1;
                } else {
                    return -1;
                }
            }
        }
        const nk_json *hv = nk_json_get(hs, "hopInterval");
        if (!hv)
            hv = nk_json_get(hs, "hop_interval");
        if (!hv)
            hv = nk_json_get(settings, "hopInterval");
        if (!hv)
            hv = nk_json_get(settings, "hop_interval");
        int hi = parse_hop_interval_json(hv);
        if (hi < 0)
            return -1;
        if (hi > 0)
            ob->hy2_hop_interval_s = hi;
        if (ob->nhy2_ports > 0 && ob->port <= 0)
            ob->port = ob->hy2_ports[0].from;
    }
    {
        const nk_json *qp = nk_json_get(nk_json_get(ss, "finalmask"), "quicParams");
        const char *qcc = jstr(qp, "congestion");
        if (qcc && *qcc) {
            if (!nk_quic_cc_valid(qcc))
                return -1;
            ob->hy2_congestion = nk_arena_strdup(a, qcc);
        }
        if (parse_hy2_bw_json(nk_json_get(qp, "brutalUp"), 0, &ob->hy2_up_bps) != 0)
            return -1;
        if (parse_hy2_bw_json(nk_json_get(qp, "brutalDown"), 0, &ob->hy2_down_bps) != 0)
            return -1;
        if (nk_json_bool(nk_json_get(qp, "brutalDisableLossCompensation"), 0))
            ob->hy2_brutal_no_loss_comp = 1;
        if (!ob->hy2_up_bps) {
            const nk_json *v = nk_json_get(hs, "up");
            if (!v)
                v = nk_json_get(settings, "up");
            if (v && parse_hy2_bw_json(v, 0, &ob->hy2_up_bps) != 0)
                return -1;
        }
        if (!ob->hy2_up_bps) {
            const nk_json *v = nk_json_get(hs, "up_mbps");
            if (!v)
                v = nk_json_get(hs, "upMbps");
            if (!v)
                v = nk_json_get(settings, "up_mbps");
            if (!v)
                v = nk_json_get(settings, "upMbps");
            if (v && parse_hy2_bw_json(v, 1, &ob->hy2_up_bps) != 0)
                return -1;
        }
        if (!ob->hy2_down_bps) {
            const nk_json *v = nk_json_get(hs, "down");
            if (!v)
                v = nk_json_get(settings, "down");
            if (v && parse_hy2_bw_json(v, 0, &ob->hy2_down_bps) != 0)
                return -1;
        }
        if (!ob->hy2_down_bps) {
            const nk_json *v = nk_json_get(hs, "down_mbps");
            if (!v)
                v = nk_json_get(hs, "downMbps");
            if (!v)
                v = nk_json_get(settings, "down_mbps");
            if (!v)
                v = nk_json_get(settings, "downMbps");
            if (v && parse_hy2_bw_json(v, 1, &ob->hy2_down_bps) != 0)
                return -1;
        }
        if (ob->hy2_congestion && !strcasecmp(ob->hy2_congestion, "force-brutal") &&
            ob->hy2_up_bps == 0)
            return -1;
    }
    {
        const nk_json *so = nk_json_get(ss, "sockopt");
        int mk = nk_json_int(nk_json_get(so, "mark"), 0);
        if (mk > 0)
            ob->fwmark = (uint32_t)mk;
        int wc = nk_json_int(nk_json_get(so, "tcpWindowClamp"), 0);
        if (wc > 0)
            ob->tcp_window_clamp = wc;
        if (nk_json_bool(nk_json_get(so, "noPq"), 0))
            ob->no_pq = 1;
        const char *tcc = jstr(so, "tcpCongestion");
        if (tcc && nk_tcp_cc_valid(tcc))
            ob->tcp_cc = nk_arena_strdup(a, tcc);
    }
    return hy2_valid(ob) ? 0 : -1;
}

static int vless_network(const char *net)
{
    if (!strcmp(net, "tcp") || !strcmp(net, "raw"))
        return NK_NET_TCP;
    if (!strcmp(net, "xhttp") || !strcmp(net, "splithttp"))
        return NK_NET_XHTTP;
    if (!strcmp(net, "ws") || !strcmp(net, "websocket"))
        return NK_NET_WS;
    if (!strcmp(net, "httpupgrade"))
        return NK_NET_HTTPUPGRADE;
    if (!strcmp(net, "grpc"))
        return NK_NET_GRPC;
    return is_dnstt_name(net) ? NK_NET_DNSTT : -1;
}

static int vless_security(const char *sec)
{
    if (!sec || !*sec || !strcmp(sec, "none"))
        return NK_SEC_NONE;
    if (!strcmp(sec, "tls"))
        return NK_SEC_TLS;
    return !strcmp(sec, "reality") ? NK_SEC_REALITY : -1;
}

static int none_or_empty(const char *s)
{
    return !s || !*s || !strcmp(s, "none");
}

static int raw_settings_supported(const nk_json *settings)
{
    const nk_json *header = nk_json_get(settings, "header");
    if (settings && settings->type != NK_JSON_OBJECT)
        return 0;
    if (!header)
        return 1;
    const char *type = jstr(header, "type");
    return header->type == NK_JSON_OBJECT && (!nk_json_get(header, "type") || (type && none_or_empty(type)));
}

static int vless_flow_supported(const char *flow, int network, int security)
{
    if (!flow || !*flow)
        return 1;
    if (nk_vision_is_flow(flow))
        return network == NK_NET_TCP && (security == NK_SEC_TLS || security == NK_SEC_REALITY);
    return 0;
}

static int parse_vless_json(nk_outbound *ob, nk_arena *a, const nk_json *o, nk_error *err)
{
    memset(ob, 0, sizeof(*ob));
    ob->tag = jstr_dup(a, o, "tag");
    if (!ob->tag)
        ob->tag = nk_arena_strdup(a, "vless");

    const nk_json *settings = nk_json_get(o, "settings");
    const nk_json *vnext = nk_json_at(nk_json_get(settings, "vnext"), 0);
    if (!vnext) {
        nk_err_set(err, "vless outbound %s: no vnext", ob->tag);
        return -1;
    }
    ob->addr = jstr_dup(a, vnext, "address");
    ob->port = nk_json_int(nk_json_get(vnext, "port"), 443);
    const nk_json *user = nk_json_at(nk_json_get(vnext, "users"), 0);
    if (user) {
        ob->uuid = jstr_dup(a, user, "id");
        ob->flow = jstr_dup(a, user, "flow");
    }
    if (!ob->addr || !*ob->addr || nk_has_ctl_or_space(ob->addr) ||
        ob->port < 1 || ob->port > 65535 || !ob->uuid || !*ob->uuid) {
        nk_err_set(err, "vless outbound %s: invalid address, port, or id", ob->tag);
        return -1;
    }

    const nk_json *ss = nk_json_get(o, "streamSettings");
    const char *net = jstr(ss, "network");
    const char *sec = jstr(ss, "security");
    const char *encryption = jstr(user, "encryption");
    ob->network = vless_network(net ? net : "tcp");
    ob->security = vless_security(sec);
    if ((ss && ss->type != NK_JSON_OBJECT) || (nk_json_get(ss, "network") && !net) ||
        (nk_json_get(ss, "security") && !sec) || ob->network < 0 || ob->security < 0 ||
        (nk_json_get(user, "flow") && !ob->flow) ||
        !vless_flow_supported(ob->flow, ob->network, ob->security) ||
        (nk_json_get(user, "encryption") &&
         (!encryption || (!none_or_empty(encryption) && nk_venc_validate_client(encryption) != 0))) ||
        (encryption && !none_or_empty(encryption) && nk_vision_is_flow(ob->flow)) ||
        (ob->network == NK_NET_TCP &&
         (!raw_settings_supported(nk_json_get(ss, "tcpSettings")) ||
          !raw_settings_supported(nk_json_get(ss, "rawSettings"))))) {
        nk_err_set(err, "vless outbound %s: unsupported transport, security or flow", ob->tag);
        return -1;
    }
    if (encryption && !none_or_empty(encryption))
        ob->vless_encryption = nk_arena_strdup(a, encryption);

    const nk_json *ts = nk_json_get(ss, "tlsSettings");
    if (ts) {
        const char *sni = jstr(ts, "serverName");
        if (sni && !nk_has_ctl_or_space(sni))
            ob->sni = nk_arena_strdup(a, sni);
        ob->alpn = json_join_alpn(a, nk_json_get(ts, "alpn"));
        ob->allow_insecure = nk_json_bool(nk_json_get(ts, "allowInsecure"), 0);
        const char *mv = jstr(ts, "maxVersion");
        if (mv && (!strcmp(mv, "1.2") || !strcasecmp(mv, "TLS1.2") || !strcasecmp(mv, "TLSv1.2")))
            ob->tls_max12 = 1;
        ob->fingerprint = jstr_dup(a, ts, "fingerprint");
        parse_tls_ech(ob, a, ts);
    }
    const nk_json *rs = nk_json_get(ss, "realitySettings");
    if (rs) {
        const char *sni = jstr(rs, "serverName");
        if (sni && !nk_has_ctl_or_space(sni))
            ob->sni = nk_arena_strdup(a, sni);
        ob->r_pubkey = jstr_dup(a, rs, "publicKey");
        if (!ob->r_pubkey || !*ob->r_pubkey)
            ob->r_pubkey = jstr_dup(a, rs, "password");
        ob->r_shortid = jstr_dup(a, rs, "shortId");
        ob->r_spiderx = jstr_dup(a, rs, "spiderX");
        ob->fingerprint = jstr_dup(a, rs, "fingerprint");
        ob->alpn = json_join_alpn(a, nk_json_get(rs, "alpn"));
        ob->no_pq = nk_json_bool(nk_json_get(rs, "noPq"), 0);
    }

    if (ob->network == NK_NET_XHTTP) {
        const nk_json *xs = nk_json_get(ss, "xhttpSettings");
        if (parse_xhttp(ob, a, xs ? xs : nk_json_get(ss, "splithttpSettings"), err) < 0)
            return -1;
    } else if (ob->network == NK_NET_WS || ob->network == NK_NET_HTTPUPGRADE) {
        const nk_json *ws = nk_json_get(ss, ob->network == NK_NET_WS ? "wsSettings"
                                                                     : "httpupgradeSettings");
        if (ws && ws->type == NK_JSON_OBJECT) {
            const char *wp = jstr(ws, "path");
            const char *wh = jstr(ws, "host");
            if (wp && !nk_has_ctl_or_space(wp))
                ob->xp_path = nk_arena_strdup(a, wp);
            if (wh && *wh && !nk_has_ctl_or_space(wh))
                ob->xp_host = nk_arena_strdup(a, wh);
            const nk_json *hdrs = nk_json_get(ws, "headers");
            if (hdrs && hdrs->type == NK_JSON_OBJECT) {
                merge_headers(ob, a, hdrs);
                if (!ob->xp_host) {
                    const char *hh = jstr(hdrs, "Host");
                    if (!hh || !*hh)
                        hh = jstr(hdrs, "host");
                    if (hh && !nk_has_ctl_or_space(hh))
                        ob->xp_host = nk_arena_strdup(a, hh);
                }
            }
        }
    } else if (ob->network == NK_NET_GRPC) {
        const nk_json *gs = nk_json_get(ss, "grpcSettings");
        if (gs && gs->type == NK_JSON_OBJECT) {
            const char *sn = jstr(gs, "serviceName");
            const char *au = jstr(gs, "authority");
            if (sn && !nk_has_ctl_or_space(sn))
                ob->grpc_service = nk_arena_strdup(a, sn);
            if (au && !nk_has_ctl_or_space(au))
                ob->grpc_authority = nk_arena_strdup(a, au);
            ob->grpc_multi = nk_json_bool(nk_json_get(gs, "multiMode"), 0);
        }
    } else if (ob->network == NK_NET_DNSTT) {
        int noiz = net && !strcasecmp(net, "noizdns");
        const nk_json *ds = nk_json_get(ss, noiz ? "noizdnsSettings" : "dnsttSettings");
        if (!ds)
            ds = nk_json_get(ss, "dnsttSettings");
        if (!ds)
            ds = nk_json_get(ss, "noizdnsSettings");
        if (parse_dnstt_opts(ob, a, ds, noiz) != 0)
            return -1;
    }
    if (parse_finalmask_tcp(ob, nk_json_get(ss, "finalmask")) != 0)
        return -1;
    if (ob->network == NK_NET_XHTTP) {
        const nk_json *fm = nk_json_get(ss, "finalmask");
        if (parse_finalmask_udp(ob, a, fm) != 0)
            return -1;
        const nk_json *qp = nk_json_get(fm, "quicParams");
        const char *qcc = jstr(qp, "congestion");
        if (qcc && *qcc) {
            if (!nk_quic_cc_valid(qcc))
                return -1;
            ob->hy2_congestion = nk_arena_strdup(a, qcc);
        }
        if (parse_hy2_bw_json(nk_json_get(qp, "brutalUp"), 0, &ob->hy2_up_bps) != 0)
            return -1;
        if (parse_hy2_bw_json(nk_json_get(qp, "brutalDown"), 0, &ob->hy2_down_bps) != 0)
            return -1;
        if (nk_json_bool(nk_json_get(qp, "brutalDisableLossCompensation"), 0))
            ob->hy2_brutal_no_loss_comp = 1;
        if (ob->hy2_congestion && !strcasecmp(ob->hy2_congestion, "force-brutal") &&
            ob->hy2_up_bps == 0)
            return -1;
    }
    {
        const nk_json *so = nk_json_get(ss, "sockopt");
        int mk = nk_json_int(nk_json_get(so, "mark"), 0);
        if (mk > 0)
            ob->fwmark = (uint32_t)mk;
        int wc = nk_json_int(nk_json_get(so, "tcpWindowClamp"), 0);
        if (wc > 0)
            ob->tcp_window_clamp = wc;
        if (nk_json_bool(nk_json_get(so, "noPq"), 0))
            ob->no_pq = 1;
        const char *tcc = jstr(so, "tcpCongestion");
        if (tcc && nk_tcp_cc_valid(tcc))
            ob->tcp_cc = nk_arena_strdup(a, tcc);
    }
    {
        const nk_json *mx = nk_json_get(o, "multiplex");
        int legacy = !mx || mx->type != NK_JSON_OBJECT;
        if (legacy)
            mx = nk_json_get(o, "mux");
        if (mx && mx->type == NK_JSON_OBJECT && nk_json_bool(nk_json_get(mx, "enabled"), 0)) {
            const char *mp = jstr(mx, "protocol");
            /* Legacy Xray mux is a different wire protocol. Only an explicit
             * protocol can opt the mux alias into sing-mux. */
            if ((mp && !strcasecmp(mp, "smux")) || (!legacy && (!mp || !*mp))) {
                ob->smux_enabled = 1;
                ob->smux_padding = nk_json_bool(nk_json_get(mx, "padding"), 0);
                int mc = nk_json_int(nk_json_get(mx, "max_connections"), 0);
                if (mc <= 0)
                    mc = nk_json_int(nk_json_get(mx, "maxConnections"), 0);
                if (mc > 0)
                    ob->smux_max_conns = mc > 8 ? 8 : mc;
                int ms = nk_json_int(nk_json_get(mx, "max_streams"), 0);
                if (ms <= 0)
                    ms = nk_json_int(nk_json_get(mx, "concurrency"), 0);
                if (ms > 0)
                    ob->smux_max_streams = ms;
            }
        }
    }
    outbound_defaults(ob);
    return 0;
}

/* ------------------------------------------------------------------ */
/* share links                                                         */
/* ------------------------------------------------------------------ */

typedef struct {
    char *scheme;
    char *userinfo;
    char *host;
    int port;
    char *path;
    char *query;
    char *fragment;
} nk_url;

static int url_split(nk_arena *a, const char *s, nk_url *u)
{
    memset(u, 0, sizeof(*u));
    const char *sep = strstr(s, "://");
    if (!sep)
        return -1;
    u->scheme = nk_arena_strndup(a, s, (size_t)(sep - s));
    const char *p = sep + 3;
    const char *authority_end = p + strcspn(p, "/?#");
    const char *at = NULL;
    for (const char *q = p; q < authority_end; q++)
        if (*q == '@')
            at = q;
    if (at) {
        u->userinfo = nk_arena_strndup(a, p, (size_t)(at - p));
        p = at + 1;
    }
    const char *colon = NULL;
    if (*p == '[') {
        const char *close = memchr(p, ']', (size_t)(authority_end - p));
        if (!close)
            return -1;
        u->host = nk_arena_strndup(a, p + 1, (size_t)(close - p - 1));
        if (close + 1 < authority_end)
            colon = close + 1;
    } else {
        colon = memchr(p, ':', (size_t)(authority_end - p));
        u->host = nk_arena_strndup(a, p, (size_t)((colon ? colon : authority_end) - p));
    }
    if (colon) {
        if (*colon != ':' || authority_end - colon > 6 ||
            colon + 1 + strspn(colon + 1, "0123456789") != authority_end)
            return -1;
        u->port = atoi(colon + 1);
        if (u->port < 1 || u->port > 65535)
            return -1;
    }
    p = authority_end;
    if (*p == '/') {
        const char *end = p + strcspn(p, "?#");
        u->path = nk_arena_strndup(a, p, (size_t)(end - p));
        p = end;
    }
    if (*p == '?') {
        const char *end = p + strcspn(p, "#");
        u->query = nk_arena_strndup(a, p + 1, (size_t)(end - p - 1));
        p = end;
    }
    if (*p == '#') {
        size_t n = strlen(p + 1);
        nk_url_decode(a, p + 1, n, &u->fragment, NULL);
    }
    if (!u->port)
        u->port = 443;
    return 0;
}

static char *query_get(nk_arena *a, const char *query, const char *key)
{
    if (!query)
        return NULL;
    size_t klen = strlen(key);
    const char *p = query;
    while (*p) {
        const char *amp = strchr(p, '&');
        const char *end = amp ? amp : p + strlen(p);
        const char *eq = memchr(p, '=', (size_t)(end - p));
        if (eq && (size_t)(eq - p) == klen && !memcmp(p, key, klen)) {
            char *val = NULL;
            size_t vlen = 0;
            if (nk_url_decode(a, eq + 1, (size_t)(end - eq - 1), &val, &vlen) == 0)
                return val;
        }
        p = amp ? amp + 1 : end;
    }
    return NULL;
}

static int parse_link(nk_arena *a, nk_profile *prof, const char *line, nk_outbound *out_ob,
                      size_t idx)
{
    nk_url u;
    if (url_split(a, line, &u) != 0)
        return -1;

    char *scheme = u.scheme;
    if (!scheme)
        return -1;
    if (strcmp(scheme, "vless") && !is_hy2(scheme) && !is_dnstt_name(scheme) &&
        !is_wg_name(scheme) && !is_anytls_name(scheme)) {
        NK_LOGW("skipping unsupported link scheme %s", scheme);
        return -1;
    }

    nk_outbound ob_val;
    nk_outbound *ob = &ob_val;
    memset(ob, 0, sizeof(*ob));
    ob->tag = nk_arena_printf(a, "link-%lu", (unsigned long)idx);
    ob->addr = u.host;
    ob->port = u.port;
    if (is_wg_name(scheme)) {
        ob->network = NK_NET_WG;
        ob->security = NK_SEC_NONE;
        ob->wg_privkey = nk_uri_userinfo(a, u.userinfo);
        if (!ob->wg_privkey || !*ob->wg_privkey)
            ob->wg_privkey = query_get(a, u.query, "privatekey");
        ob->wg_pubkey = query_get(a, u.query, "publickey");
        if (!ob->wg_pubkey)
            ob->wg_pubkey = query_get(a, u.query, "peer_public_key");
        ob->wg_psk = query_get(a, u.query, "presharedkey");
        if (!ob->wg_psk)
            ob->wg_psk = query_get(a, u.query, "psk");
        char *addr_q = query_get(a, u.query, "address");
        if (addr_q) {
            char *comma = strchr(addr_q, ',');
            if (comma) {
                *comma = '\0';
                assign_wg_addr(a, ob, addr_q);
                assign_wg_addr(a, ob, comma + 1);
            } else {
                assign_wg_addr(a, ob, addr_q);
            }
        }
        ob->wg_dns = query_get(a, u.query, "dns");
        char *mtu_s = query_get(a, u.query, "mtu");
        if (mtu_s)
            ob->wg_mtu = atoi(mtu_s);
        char *ka_s = query_get(a, u.query, "keepalive");
        if (ka_s)
            ob->wg_keepalive = atoi(ka_s);
        char *res_s = query_get(a, u.query, "reserved");
        if (res_s) {
            int r0 = 0, r1 = 0, r2 = 0;
            if (sscanf(res_s, "%d,%d,%d", &r0, &r1, &r2) == 3) {
                ob->wg_reserved[0] = (uint8_t)r0;
                ob->wg_reserved[1] = (uint8_t)r1;
                ob->wg_reserved[2] = (uint8_t)r2;
                ob->wg_has_reserved = 1;
            }
        }
        char *v;
        if ((v = query_get(a, u.query, "jc"))) ob->awg.jc = atoi(v);
        if ((v = query_get(a, u.query, "jmin"))) ob->awg.jmin = atoi(v);
        if ((v = query_get(a, u.query, "jmax"))) ob->awg.jmax = atoi(v);
        if ((v = query_get(a, u.query, "s1"))) ob->awg.s1 = atoi(v);
        if ((v = query_get(a, u.query, "s2"))) ob->awg.s2 = atoi(v);
        if ((v = query_get(a, u.query, "s3"))) ob->awg.s3 = atoi(v);
        if ((v = query_get(a, u.query, "s4"))) ob->awg.s4 = atoi(v);
        if ((v = query_get(a, u.query, "h1"))) parse_u32_range_str(v, &ob->awg.h1);
        if ((v = query_get(a, u.query, "h2"))) parse_u32_range_str(v, &ob->awg.h2);
        if ((v = query_get(a, u.query, "h3"))) parse_u32_range_str(v, &ob->awg.h3);
        if ((v = query_get(a, u.query, "h4"))) parse_u32_range_str(v, &ob->awg.h4);
        if ((v = query_get(a, u.query, "i1"))) ob->awg.i_spec[0] = v;
        if ((v = query_get(a, u.query, "i2"))) ob->awg.i_spec[1] = v;
        if ((v = query_get(a, u.query, "i3"))) ob->awg.i_spec[2] = v;
        if ((v = query_get(a, u.query, "i4"))) ob->awg.i_spec[3] = v;
        if ((v = query_get(a, u.query, "i5"))) ob->awg.i_spec[4] = v;
        if ((v = query_get(a, u.query, "hpk"))) ob->awg.header_protection_key = v;
        if (!ob->addr || !*ob->addr || !ob->wg_privkey || !*ob->wg_privkey ||
            !ob->wg_pubkey || !*ob->wg_pubkey)
            return -1;
        if (u.fragment && *u.fragment && !prof->remark)
            prof->remark = u.fragment;
        *out_ob = *ob;
        return 0;
    }
    if (is_dnstt_name(scheme)) {
        int noiz = !strcasecmp(scheme, "noizdns");
        char *pub = nk_uri_userinfo(a, u.userinfo);
        if (!pub || !*pub)
            pub = query_get(a, u.query, "pubkey");
        char *dom = query_get(a, u.query, "domain");
        if (!dom || !*dom || nk_has_ctl_or_space(dom) || !hex64_valid(pub))
            return -1;
        ob->network = NK_NET_DNSTT;
        ob->security = NK_SEC_NONE;
        ob->dnstt_domain = dom;
        ob->dnstt_pubkey = pub;
        ob->dnstt_doh = query_get(a, u.query, "doh");
        if (!ob->dnstt_doh)
            ob->dnstt_doh = query_get(a, u.query, "doh_url");
        if (ob->dnstt_doh && nk_has_ctl_or_space(ob->dnstt_doh))
            return -1;
        char *res = query_get(a, u.query, "resolver");
        if (res && *res) {
            if (nk_has_ctl_or_space(res))
                return -1;
            ob->dnstt_resolver = res;
        } else if (u.host && *u.host) {
            if (nk_has_ctl_or_space(u.host))
                return -1;
            int p = u.port > 0 && u.port != 443 ? u.port : 53;
            ob->dnstt_resolver =
                nk_arena_printf(a, strchr(u.host, ':') ? "[%s]:%d" : "%s:%d", u.host, p);
        } else if (!ob->dnstt_doh) {
            return -1;
        }
        ob->dnstt_enc = dnstt_enc_from_mode(query_get(a, u.query, "mode"), noiz);
        char *mtu_s = query_get(a, u.query, "mtu");
        if (mtu_s)
            ob->dnstt_mtu = atoi(mtu_s);
        char *inner = query_get(a, u.query, "inner");
        if (inner && !strcasecmp(inner, "raw"))
            ob->dnstt_raw = 1;
        outbound_defaults(ob);
        goto append;
    }
    if (is_anytls_name(scheme)) {
        ob->network = NK_NET_ANYTLS;
        ob->security = NK_SEC_TLS;
        ob->auth = nk_uri_userinfo(a, u.userinfo);
        ob->sni = query_get(a, u.query, "sni");
        ob->alpn = query_get(a, u.query, "alpn");
        ob->fingerprint = query_get(a, u.query, "fp");
        ob->ech_config = query_get(a, u.query, "ech");
        const char *insecure = query_get(a, u.query, "insecure");
        if (insecure && (!strcmp(insecure, "1") || !strcasecmp(insecure, "true")))
            ob->allow_insecure = 1;
        if (!ob->addr || !*ob->addr || nk_has_ctl_or_space(ob->addr) ||
            ob->port < 1 || ob->port > 65535 || !ob->auth || !*ob->auth ||
            (ob->sni && nk_has_ctl_or_space(ob->sni)))
            return -1;
        outbound_defaults(ob);
        goto append;
    }
    if (is_hy2(scheme)) {
        const char *insecure = query_get(a, u.query, "insecure");
        const char *obfs = query_get(a, u.query, "obfs");
        const char *obfs_pw = query_get(a, u.query, "obfs-password");
        ob->auth = nk_uri_userinfo(a, u.userinfo);
        ob->sni = query_get(a, u.query, "sni");
        char *qcc = query_get(a, u.query, "congestion");
        if (qcc && *qcc) {
            if (!nk_quic_cc_valid(qcc))
                return -1;
            ob->hy2_congestion = qcc;
        }
        const char *up_q = query_get(a, u.query, "up");
        if (up_q && *up_q && nk_hy2_parse_bandwidth(up_q, &ob->hy2_up_bps) != 0)
            return -1;
        if (!ob->hy2_up_bps) {
            const char *um = query_get(a, u.query, "upmbps");
            if (!um)
                um = query_get(a, u.query, "up_mbps");
            if (um && *um && parse_hy2_mbps_str(um, &ob->hy2_up_bps) != 0)
                return -1;
        }
        const char *dn_q = query_get(a, u.query, "down");
        if (dn_q && *dn_q && nk_hy2_parse_bandwidth(dn_q, &ob->hy2_down_bps) != 0)
            return -1;
        if (!ob->hy2_down_bps) {
            const char *dm = query_get(a, u.query, "downmbps");
            if (!dm)
                dm = query_get(a, u.query, "down_mbps");
            if (dm && *dm && parse_hy2_mbps_str(dm, &ob->hy2_down_bps) != 0)
                return -1;
        }
        if (ob->hy2_congestion && !strcasecmp(ob->hy2_congestion, "force-brutal") &&
            ob->hy2_up_bps == 0)
            return -1;
        char *mport = query_get(a, u.query, "mport");
        if (mport && *mport) {
            if (parse_port_ranges_str(ob, a, mport) != 0)
                return -1;
            if (ob->port <= 0 && ob->nhy2_ports > 0)
                ob->port = ob->hy2_ports[0].from;
        }
        char *hop_q = query_get(a, u.query, "hopInterval");
        if (!hop_q)
            hop_q = query_get(a, u.query, "hop_interval");
        if (hop_q && *hop_q) {
            int hi = parse_hop_interval_str(hop_q);
            if (hi < 0)
                return -1;
            ob->hy2_hop_interval_s = hi;
        }
        if (query_get(a, u.query, "pinSHA256") ||
            (insecure && strcmp(insecure, "0") && strcmp(insecure, "false")))
            return -1;
        if (obfs && *obfs) {
            if (strcasecmp(obfs, "salamander") || !obfs_pw || strlen(obfs_pw) < 4)
                return -1;
            nk_udp_mask_spec spec;
            memset(&spec, 0, sizeof(spec));
            spec.type = NK_UDP_MASK_SALAMANDER;
            spec.password = (char *)obfs_pw;
            if (push_udp_mask(ob, a, &spec) != 0)
                return -1;
        }
        if (!hy2_valid(ob))
            return -1;
        goto append;
    }
    if (!ob->addr || !*ob->addr || nk_has_ctl_or_space(ob->addr) ||
        !u.userinfo || !*u.userinfo || nk_has_ctl_or_space(u.userinfo))
        return -1;
    ob->uuid = u.userinfo;
    ob->flow = query_get(a, u.query, "flow");
    ob->sni = query_get(a, u.query, "sni");
    ob->alpn = query_get(a, u.query, "alpn");
    ob->fingerprint = query_get(a, u.query, "fp");
    ob->ech_config = query_get(a, u.query, "ech");
    ob->xp_host = query_get(a, u.query, "host");
    ob->xp_path = query_get(a, u.query, "path");
    ob->xp_mode = query_get(a, u.query, "mode");
    ob->r_pubkey = query_get(a, u.query, "pbk");
    ob->r_shortid = query_get(a, u.query, "sid");
    ob->r_spiderx = query_get(a, u.query, "spx");
    ob->grpc_service = query_get(a, u.query, "serviceName");
    ob->grpc_authority = query_get(a, u.query, "authority");
    if ((ob->sni && nk_has_ctl_or_space(ob->sni)) ||
        (ob->xp_host && nk_has_ctl_or_space(ob->xp_host)) ||
        (ob->xp_path && nk_has_ctl_or_space(ob->xp_path)) ||
        (ob->grpc_service && nk_has_ctl_or_space(ob->grpc_service)) ||
        (ob->grpc_authority && nk_has_ctl_or_space(ob->grpc_authority)))
        return -1;

    char *type = query_get(a, u.query, "type");
    /* Vision requires raw TCP. Other untyped links retain the XHTTP default. */
    ob->network = type ? vless_network(type)
                       : (nk_vision_is_flow(ob->flow) ? NK_NET_TCP : NK_NET_XHTTP);
    ob->security = vless_security(query_get(a, u.query, "security"));
    char *enc = query_get(a, u.query, "encryption");
    if (ob->network < 0 || ob->security < 0 ||
        !vless_flow_supported(ob->flow, ob->network, ob->security) ||
        (!none_or_empty(enc) && (nk_venc_validate_client(enc) != 0 || nk_vision_is_flow(ob->flow))) ||
        (ob->network == NK_NET_TCP && !none_or_empty(query_get(a, u.query, "headerType"))))
        return -1;
    if (!none_or_empty(enc))
        ob->vless_encryption = enc;
    if (ob->network == NK_NET_GRPC) {
        if (ob->xp_mode && !strcmp(ob->xp_mode, "multi"))
            ob->grpc_multi = 1;
    } else if (ob->network == NK_NET_DNSTT) {
        int noiz = !strcasecmp(type, "noizdns");
        char *dom = query_get(a, u.query, "domain");
        char *pub = query_get(a, u.query, "pubkey");
        if (!pub)
            pub = query_get(a, u.query, "pbk");
        if (!dom || !*dom || nk_has_ctl_or_space(dom) || !hex64_valid(pub))
            return -1;
        ob->dnstt_domain = dom;
        ob->dnstt_pubkey = pub;
        ob->dnstt_doh = query_get(a, u.query, "doh");
        if (ob->dnstt_doh && nk_has_ctl_or_space(ob->dnstt_doh))
            return -1;
        char *res = query_get(a, u.query, "resolver");
        if (res && *res) {
            if (nk_has_ctl_or_space(res))
                return -1;
            ob->dnstt_resolver = res;
        } else if (u.host && *u.host) {
            int p = u.port > 0 && u.port != 443 ? u.port : 53;
            ob->dnstt_resolver =
                nk_arena_printf(a, strchr(u.host, ':') ? "[%s]:%d" : "%s:%d", u.host, p);
        }
        ob->dnstt_enc = dnstt_enc_from_mode(ob->xp_mode, noiz);
        char *mtu_s = query_get(a, u.query, "mtu");
        if (mtu_s)
            ob->dnstt_mtu = atoi(mtu_s);
    }

    char *extra = query_get(a, u.query, "extra");
    if (extra && ob->network == NK_NET_XHTTP) {
        nk_error err;
        memset(&err, 0, sizeof(err));
        nk_json *ex = nk_json_parse(a, extra, strlen(extra), NULL, &err);
        if (ex && ex->type == NK_JSON_OBJECT && xhttp_apply(ob, a, ex, &err) < 0)
            return -1;
    }
    char *mux_q = query_get(a, u.query, "mux");
    if (mux_q && !strcasecmp(mux_q, "smux")) {
        ob->smux_enabled = 1;
        char *mp = query_get(a, u.query, "muxpad");
        if (mp && (!strcmp(mp, "1") || !strcasecmp(mp, "true")))
            ob->smux_padding = 1;
    }
    if (!ob->xp_host)
        ob->xp_host = ob->sni;
    outbound_defaults(ob);

append:
    if (!prof->remark && u.fragment)
        prof->remark = u.fragment;
    *out_ob = *ob;
    return 0;
}

/* ------------------------------------------------------------------ */
/* JSON profile                                                        */
/* ------------------------------------------------------------------ */

static void profile_from_json(nk_config *cfg, nk_profile *p, const nk_json *o)
{
    nk_arena *a = cfg->arena;
    if (!o || o->type != NK_JSON_OBJECT) {
        p->remark = nk_arena_strdup(a, "invalid profile");
        return;
    }
    const char *remark = jstr(o, "remarks");
    p->remark = remark ? nk_arena_strdup(a, remark) : NULL;

    const nk_json *inbounds = nk_json_get(o, "inbounds");
    size_t icount = inbounds && inbounds->type == NK_JSON_ARRAY ? inbounds->u.array.count : 0;
    if (icount) {
        p->inbounds = (nk_inbound *)nk_arena_calloc(a, icount * sizeof(nk_inbound));
        for (size_t i = 0; p->inbounds && i < icount; i++) {
            const nk_json *in = nk_json_at(inbounds, i);
            const char *proto = jstr(in, "protocol");
            if (proto && !strcmp(proto, "tun")) {
                const nk_json *st = nk_json_get(in, "settings");
                const char *tname = jstr(st, "name");
                if (!tname)
                    tname = jstr(st, "interfaceName");
                p->tun_name = nk_arena_strdup(a, (tname && *tname) ? tname : "neko0");
                p->tun_tag = jstr_dup(a, in, "tag");
                int mtu = nk_json_int(nk_json_get(st, "MTU"), 0);
                if (mtu <= 0)
                    mtu = nk_json_int(nk_json_get(st, "mtu"), 0);
                p->tun_mtu = (mtu >= 1280 && mtu <= 1500) ? mtu : 1400;
                continue;
            }
            int port = nk_json_int(nk_json_get(in, "port"), 0);
            const char *listen = jstr(in, "listen");
            if (!proto || port < 1 || port > 65535)
                continue;
            nk_inbound ib;
            memset(&ib, 0, sizeof(ib));
            ib.tag = jstr_dup(a, in, "tag");
            ib.proto_mask = 3;
            ib.listen = nk_arena_strdup(a, listen ? listen : "127.0.0.1");
            if (!ib.listen)
                continue;
            ib.port = port;
            {
                const nk_json *st = nk_json_get(in, "settings");
                const char *auth = jstr(st, "auth");
                const nk_json *acct = nk_json_at(nk_json_get(st, "accounts"), 0);
                if (acct && (!strcmp(proto, "http") || (auth && !strcmp(auth, "password")))) {
                    ib.user = jstr_dup(a, acct, "user");
                    ib.pass = jstr_dup(a, acct, "pass");
                }
                const char *netw = jstr(st, "network");
                if (netw && *netw) {
                    int m = 0;
                    if (strstr(netw, "tcp"))
                        m |= 1;
                    if (strstr(netw, "udp"))
                        m |= 2;
                    if (m)
                        ib.proto_mask = m;
                }
            }
            if (!strcmp(proto, "socks")) {
                ib.type = NK_IN_SOCKS;
                if (!p->socks_listen)
                    p->socks_listen = nk_arena_printf(a, strchr(ib.listen, ':') ? "[%s]:%d" : "%s:%d",
                                                      ib.listen, port);
            } else if (!strcmp(proto, "http")) {
                ib.type = NK_IN_HTTP;
            } else if (!strcmp(proto, "dokodemo-door")) {
                const nk_json *sockopt = nk_json_get(nk_json_get(in, "streamSettings"), "sockopt");
                const char *tproxy = jstr(sockopt, "tproxy");
                if (tproxy && !strcmp(tproxy, "redirect")) {
                    ib.type = NK_IN_REDIRECT;
                } else if (tproxy && strcmp(tproxy, "off")) {
                    /* UDP-only TProxy inbound shares port with TCP redirect in Hybrid mode. */
                    if (!(ib.proto_mask & 1))
                        continue;
                    ib.type = NK_IN_TPROXY;
                } else {
                    const nk_json *settings = nk_json_get(in, "settings");
                    const char *addr = jstr(settings, "address");
                    int dport = nk_json_int(nk_json_get(settings, "port"), 0);
                    if (!addr || dport < 1 || dport > 65535)
                        continue;
                    ib.type = NK_IN_DOKODEMO;
                    ib.dest_host = nk_arena_strdup(a, addr);
                    ib.dest_port = dport;
                }
            } else {
                continue;
            }
            p->inbounds[p->ninbounds++] = ib;
        }
    }

    const nk_json *outs = nk_json_get(o, "outbounds");
    if (outs && outs->type != NK_JSON_ARRAY)
        outs = NULL;
    const nk_json *eps = nk_json_get(o, "endpoints");
    if (eps && eps->type != NK_JSON_ARRAY)
        eps = NULL;
    size_t count = 0;
    for (size_t i = 0; outs && i < outs->u.array.count; i++) {
        const nk_json *ob = nk_json_at(outs, i);
        const char *proto = jstr(ob, "protocol");
        if (!proto)
            proto = jstr(ob, "type");
        if (proto && (!strcmp(proto, "vless") || is_hy2(proto) || is_dnstt_name(proto) ||
                      is_wg_name(proto) || is_anytls_name(proto)))
            count++;
    }
    for (size_t i = 0; eps && i < eps->u.array.count; i++) {
        const char *etype = jstr(nk_json_at(eps, i), "type");
        if (is_wg_name(etype))
            count++;
    }
    if (!count)
        return;
    p->outbounds = (nk_outbound *)nk_arena_calloc(a, count * sizeof(nk_outbound));
    if (!p->outbounds)
        return;
    nk_error err;
    memset(&err, 0, sizeof(err));
    for (size_t i = 0; outs && i < outs->u.array.count; i++) {
        const nk_json *ob = nk_json_at(outs, i);
        const char *proto = jstr(ob, "protocol");
        if (!proto)
            proto = jstr(ob, "type");
        if (is_hy2(proto)) {
            if (!parse_hy2_json(&p->outbounds[p->nout], a, ob))
                p->nout++;
            continue;
        }
        if (is_dnstt_name(proto)) {
            if (!parse_dnstt_json(&p->outbounds[p->nout], a, ob, !strcasecmp(proto, "noizdns")))
                p->nout++;
            continue;
        }
        if (is_anytls_name(proto)) {
            if (!parse_anytls_json(&p->outbounds[p->nout], a, ob))
                p->nout++;
            continue;
        }
        if (is_wg_name(proto)) {
            if (!parse_wg_json(&p->outbounds[p->nout], a, ob))
                p->nout++;
            continue;
        }
        if (!proto || strcmp(proto, "vless"))
            continue;
        if (parse_vless_json(&p->outbounds[p->nout], a, ob, &err) == 0) {
            parse_tls_frag_fields(&p->outbounds[p->nout].tcp_frag, ob);
            parse_tls_frag_fields(&p->outbounds[p->nout].tcp_frag,
                                  nk_json_get(nk_json_get(ob, "streamSettings"), "sockopt"));
            p->nout++;
        } else
            NK_LOGW("%s", err.message);
    }
    for (size_t i = 0; eps && i < eps->u.array.count; i++) {
        const nk_json *ep = nk_json_at(eps, i);
        if (is_wg_name(jstr(ep, "type"))) {
            if (!parse_wg_json(&p->outbounds[p->nout], a, ep))
                p->nout++;
        }
    }
    if (!p->remark && p->nout)
        p->remark = nk_arena_strdup(a, p->outbounds[0].tag);

    /* Record direct/block outbound tags so Xray/sing-box routing rules resolve custom tag names. */
    const char *direct_tags[16], *block_tags[16];
    size_t ndirect = 0, nblock = 0;
    for (size_t i = 0; outs && i < outs->u.array.count; i++) {
        const nk_json *ob = nk_json_at(outs, i);
        const char *proto = jstr(ob, "protocol");
        if (!proto)
            proto = jstr(ob, "type");
        const char *tag = jstr(ob, "tag");
        if (!proto || !tag || !*tag)
            continue;
        if ((!strcasecmp(proto, "freedom") || !strcasecmp(proto, "direct")) && ndirect < 16) {
            direct_tags[ndirect++] = tag;
            if (!p->direct_frag.enabled) {
                parse_tls_frag_fields(&p->direct_frag, ob);
                parse_tls_frag_fields(&p->direct_frag, nk_json_get(ob, "settings"));
                parse_tls_frag_fields(&p->direct_frag,
                                      nk_json_get(nk_json_get(ob, "streamSettings"), "sockopt"));
            }
        } else if ((!strcasecmp(proto, "blackhole") || !strcasecmp(proto, "block")) && nblock < 16)
            block_tags[nblock++] = tag;
    }

    /* Parse Xray "routing" and/or sing-box "route" sections. */
    const nk_json *xray_routing = nk_json_get(o, "routing");
    const nk_json *sb_route = nk_json_get(o, "route");
    if (sb_route && sb_route->type == NK_JSON_OBJECT) {
        const nk_json *rsets = nk_json_get(sb_route, "rule_set");
        if (rsets && rsets->type == NK_JSON_ARRAY && rsets->u.array.count > 0) {
            p->rule_sets = (nk_ruleset_spec *)nk_arena_calloc(a, rsets->u.array.count * sizeof(nk_ruleset_spec));
            for (size_t i = 0; p->rule_sets && i < rsets->u.array.count; i++) {
                const nk_json *rs = nk_json_at(rsets, i);
                const char *rtag = jstr(rs, "tag");
                const char *rpath = jstr(rs, "path");
                if (!rtag || !*rtag || !rpath || !*rpath)
                    continue;
                p->rule_sets[p->nrule_sets].tag = nk_arena_strdup(a, rtag);
                p->rule_sets[p->nrule_sets].path = nk_arena_strdup(a, rpath);
                p->rule_sets[p->nrule_sets].format = jstr_dup(a, rs, "format");
                p->nrule_sets++;
            }
        }
        const char *fin = jstr(sb_route, "final");
        if (fin) {
            if (!strcasecmp(fin, "direct") || !strcasecmp(fin, "freedom"))
                p->default_action = NK_ROUTE_DIRECT;
            else if (!strcasecmp(fin, "block") || !strcasecmp(fin, "reject") || !strcasecmp(fin, "blackhole"))
                p->default_action = NK_ROUTE_BLOCK;
            for (size_t k = 0; k < ndirect; k++)
                if (!strcmp(fin, direct_tags[k]))
                    p->default_action = NK_ROUTE_DIRECT;
            for (size_t k = 0; k < nblock; k++)
                if (!strcmp(fin, block_tags[k]))
                    p->default_action = NK_ROUTE_BLOCK;
        }
    }

    const nk_json *xr_rules = xray_routing ? nk_json_get(xray_routing, "rules") : NULL;
    const nk_json *sb_rules = sb_route ? nk_json_get(sb_route, "rules") : NULL;
    size_t total_rules = (xr_rules && xr_rules->type == NK_JSON_ARRAY ? xr_rules->u.array.count : 0) +
                         (sb_rules && sb_rules->type == NK_JSON_ARRAY ? sb_rules->u.array.count : 0);
    if (total_rules > 0) {
        p->route_rules = (nk_route_rule_spec *)nk_arena_calloc(a, total_rules * sizeof(nk_route_rule_spec));
        const nk_json *lists[2] = { xr_rules, sb_rules };
        for (int li = 0; p->route_rules && li < 2; li++) {
            const nk_json *rl = lists[li];
            if (!rl || rl->type != NK_JSON_ARRAY)
                continue;
            for (size_t i = 0; i < rl->u.array.count; i++) {
                const nk_json *jr = nk_json_at(rl, i);
                if (!jr || jr->type != NK_JSON_OBJECT)
                    continue;
                nk_route_rule_spec sp;
                memset(&sp, 0, sizeof(sp));

                const char *act_s = jstr(jr, "action");
                const char *ob_tag = jstr(jr, "outboundTag");
                if (!ob_tag)
                    ob_tag = jstr(jr, "outbound");
                if (act_s && !strcasecmp(act_s, "reject")) {
                    sp.action = NK_ROUTE_BLOCK;
                } else if (act_s && !strcasecmp(act_s, "direct")) {
                    sp.action = NK_ROUTE_DIRECT;
                } else if (ob_tag) {
                    if (!strcasecmp(ob_tag, "direct") || !strcasecmp(ob_tag, "freedom"))
                        sp.action = NK_ROUTE_DIRECT;
                    else if (!strcasecmp(ob_tag, "block") || !strcasecmp(ob_tag, "blackhole") ||
                             !strcasecmp(ob_tag, "reject"))
                        sp.action = NK_ROUTE_BLOCK;
                    for (size_t k = 0; k < ndirect; k++)
                        if (!strcmp(ob_tag, direct_tags[k]))
                            sp.action = NK_ROUTE_DIRECT;
                    for (size_t k = 0; k < nblock; k++)
                        if (!strcmp(ob_tag, block_tags[k]))
                            sp.action = NK_ROUTE_BLOCK;
                }

                /* Helper macro to copy string or string-array JSON fields into the arena. */
                #define COPY_STR_LIST(jval, dst_arr, dst_cnt) do { \
                    const nk_json *_v = (jval); \
                    if (_v && _v->type == NK_JSON_STRING && _v->u.string.len > 0) { \
                        (dst_arr) = (char **)nk_arena_calloc(a, sizeof(char *)); \
                        if (dst_arr) { \
                            char *_s = nk_arena_strndup(a, _v->u.string.ptr, _v->u.string.len); \
                            if (_s) { (dst_arr)[0] = _s; (dst_cnt) = 1; } \
                        } \
                    } else if (_v && _v->type == NK_JSON_ARRAY && _v->u.array.count > 0) { \
                        (dst_arr) = (char **)nk_arena_calloc(a, _v->u.array.count * sizeof(char *)); \
                        for (size_t _k = 0; (dst_arr) && _k < _v->u.array.count; _k++) { \
                            const nk_json *_it = nk_json_at(_v, _k); \
                            if (_it && _it->type == NK_JSON_STRING && _it->u.string.len > 0) { \
                                char *_s = nk_arena_strndup(a, _it->u.string.ptr, _it->u.string.len); \
                                if (_s) (dst_arr)[(dst_cnt)++] = _s; \
                            } \
                        } \
                    } \
                } while (0)

                COPY_STR_LIST(nk_json_get(jr, "domain"), sp.domains, sp.ndomains);
                COPY_STR_LIST(nk_json_get(jr, "domain_suffix"), sp.domain_suffix, sp.ndomain_suffix);
                COPY_STR_LIST(nk_json_get(jr, "domain_keyword"), sp.domain_keyword, sp.ndomain_keyword);
                COPY_STR_LIST(nk_json_get(jr, "domain_regex"), sp.domain_regex, sp.ndomain_regex);
                const nk_json *jip = nk_json_get(jr, "ip");
                if (!jip)
                    jip = nk_json_get(jr, "ip_cidr");
                COPY_STR_LIST(jip, sp.ips, sp.nips);
                COPY_STR_LIST(nk_json_get(jr, "rule_set"), sp.rule_sets, sp.nrule_sets);
                const nk_json *jin = nk_json_get(jr, "inboundTag");
                if (!jin)
                    jin = nk_json_get(jr, "inbound");
                COPY_STR_LIST(jin, sp.inbound_tags, sp.ninbound_tags);
                #undef COPY_STR_LIST

                /* Ports (string "80,443", number 443, or array of numbers / port_range) */
                const nk_json *jp = nk_json_get(jr, "port");
                const nk_json *jpr = nk_json_get(jr, "port_range");
                char pbuf[512];
                size_t plen = 0;
                pbuf[0] = '\0';
                #define APPEND_PORT_STR(ptr, len_) do { \
                    if (plen < sizeof(pbuf) - 1) { \
                        int _r = snprintf(pbuf + plen, sizeof(pbuf) - plen, "%s%.*s", \
                                          plen ? "," : "", (int)((len_) > 256 ? 256 : (len_)), (ptr)); \
                        if (_r > 0) \
                            plen = (size_t)_r >= sizeof(pbuf) - plen ? sizeof(pbuf) - 1 : plen + (size_t)_r; \
                    } \
                } while (0)
                #define APPEND_PORT_NUM(num_) do { \
                    int _pv = (num_); \
                    if (_pv >= 0 && _pv <= 65535 && plen < sizeof(pbuf) - 1) { \
                        int _r = snprintf(pbuf + plen, sizeof(pbuf) - plen, "%s%d", plen ? "," : "", _pv); \
                        if (_r > 0) \
                            plen = (size_t)_r >= sizeof(pbuf) - plen ? sizeof(pbuf) - 1 : plen + (size_t)_r; \
                    } \
                } while (0)
                if (jp && jp->type == NK_JSON_STRING && jp->u.string.len > 0) {
                    APPEND_PORT_STR(jp->u.string.ptr, jp->u.string.len);
                } else if (jp && jp->type == NK_JSON_NUMBER) {
                    APPEND_PORT_NUM(nk_json_int(jp, -1));
                } else if (jp && jp->type == NK_JSON_ARRAY) {
                    for (size_t k = 0; k < jp->u.array.count && plen + 8 < sizeof(pbuf); k++) {
                        const nk_json *it = nk_json_at(jp, k);
                        if (it && it->type == NK_JSON_NUMBER)
                            APPEND_PORT_NUM(nk_json_int(it, -1));
                    }
                }
                if (jpr && jpr->type == NK_JSON_STRING && jpr->u.string.len > 0) {
                    APPEND_PORT_STR(jpr->u.string.ptr, jpr->u.string.len);
                } else if (jpr && jpr->type == NK_JSON_ARRAY) {
                    for (size_t k = 0; k < jpr->u.array.count && plen + 16 < sizeof(pbuf); k++) {
                        const nk_json *it = nk_json_at(jpr, k);
                        if (it && it->type == NK_JSON_STRING && it->u.string.len > 0)
                            APPEND_PORT_STR(it->u.string.ptr, it->u.string.len);
                    }
                }
                #undef APPEND_PORT_STR
                #undef APPEND_PORT_NUM
                if (plen > 0)
                    sp.port_spec = nk_arena_strdup(a, pbuf);

                const nk_json *jnet = nk_json_get(jr, "network");
                if (jnet && jnet->type == NK_JSON_STRING) {
                    if (strstr(jnet->u.string.ptr, "tcp")) sp.proto_mask |= 1;
                    if (strstr(jnet->u.string.ptr, "udp")) sp.proto_mask |= 2;
                } else if (jnet && jnet->type == NK_JSON_ARRAY) {
                    for (size_t k = 0; k < jnet->u.array.count; k++) {
                        const nk_json *it = nk_json_at(jnet, k);
                        if (it && it->type == NK_JSON_STRING) {
                            if (!strcasecmp(it->u.string.ptr, "tcp")) sp.proto_mask |= 1;
                            if (!strcasecmp(it->u.string.ptr, "udp")) sp.proto_mask |= 2;
                        }
                    }
                }
                sp.ip_is_private = nk_json_bool(nk_json_get(jr, "ip_is_private"), 0);
                sp.invert = nk_json_bool(nk_json_get(jr, "invert"), 0);

                p->route_rules[p->nroute_rules++] = sp;
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* loading                                                             */
/* ------------------------------------------------------------------ */

static int looks_json(const char *s, size_t len)
{
    size_t i = 0;
    while (i < len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n'))
        i++;
    return i < len && (s[i] == '{' || s[i] == '[');
}

static int looks_links(const char *s, size_t len)
{
    for (size_t i = 0; i + 3 < len; i++)
        if (s[i] == ':' && s[i + 1] == '/' && s[i + 2] == '/')
            return 1;
    return 0;
}

static nk_config *load_json(nk_arena *a, const char *data, size_t len, nk_error *err)
{
    nk_config *cfg = (nk_config *)nk_arena_calloc(a, sizeof(*cfg));
    if (!cfg)
        return NULL;
    cfg->arena = a;
    nk_json *root = nk_json_parse(a, data, len, NULL, err);
    if (!root)
        return NULL;

    if (root->type == NK_JSON_ARRAY) {
        cfg->nprofiles = root->u.array.count;
        cfg->profiles = (nk_profile *)nk_arena_calloc(a, cfg->nprofiles * sizeof(nk_profile));
        for (size_t i = 0; cfg->profiles && i < cfg->nprofiles; i++)
            profile_from_json(cfg, &cfg->profiles[i], nk_json_at(root, i));
    } else if (root->type == NK_JSON_OBJECT) {
        cfg->nprofiles = 1;
        cfg->profiles = (nk_profile *)nk_arena_calloc(a, sizeof(nk_profile));
        if (!cfg->profiles)
            return NULL;
        profile_from_json(cfg, &cfg->profiles[0], root);
    } else {
        nk_err_set(err, "JSON root is not an object or array");
        return NULL;
    }
    return cfg;
}

static nk_config *load_links(nk_arena *a, const char *data, size_t len, nk_error *err)
{
    nk_config *cfg = (nk_config *)nk_arena_calloc(a, sizeof(*cfg));
    if (!cfg)
        return NULL;
    cfg->arena = a;
    cfg->nprofiles = 1;
    cfg->profiles = (nk_profile *)nk_arena_calloc(a, sizeof(nk_profile));
    if (!cfg->profiles)
        return NULL;
    nk_profile *p = &cfg->profiles[0];

    char *copy = nk_arena_strndup(a, data, len);
    if (!copy) {
        nk_err_set(err, "out of memory");
        return NULL;
    }
    nk_outbound *tmp = NULL;
    size_t ntmp = 0, cap = 0;
    char *save = NULL;
    for (char *line = strtok_r(copy, "\r\n", &save); line; line = strtok_r(NULL, "\r\n", &save)) {
        while (*line == ' ' || *line == '\t')
            line++;
        if (!*line)
            continue;
        nk_outbound ob;
        if (parse_link(a, p, line, &ob, ntmp) != 0)
            continue;
        if (ntmp == cap) {
            size_t ncap = cap ? cap * 2 : 16;
            if (ncap > SIZE_MAX / sizeof(*tmp)) {
                free(tmp);
                nk_err_set(err, "out of memory");
                return NULL;
            }
            nk_outbound *nt = (nk_outbound *)realloc(tmp, ncap * sizeof(*nt));
            if (!nt) {
                free(tmp);
                nk_err_set(err, "out of memory");
                return NULL;
            }
            tmp = nt;
            cap = ncap;
        }
        tmp[ntmp++] = ob;
    }
    if (ntmp > 0) {
        p->outbounds = (nk_outbound *)nk_arena_alloc(a, ntmp * sizeof(*p->outbounds));
        if (!p->outbounds) {
            free(tmp);
            nk_err_set(err, "out of memory");
            return NULL;
        }
        memcpy(p->outbounds, tmp, ntmp * sizeof(*p->outbounds));
        p->nout = ntmp;
    }
    free(tmp);
    if (!p->remark)
        p->remark = nk_arena_strdup(a, "links");
    return cfg;
}

static int looks_wg_ini(const char *s, size_t len)
{
    /* Match standard WireGuard / AmneziaWG .conf files containing [Interface] */
    const char *p = s;
    const char *end = s + len;
    while (p < end) {
        while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
            p++;
        if (p + 11 <= end && !strncasecmp(p, "[Interface]", 11))
            return 1;
        while (p < end && *p != '\n')
            p++;
    }
    return 0;
}

static nk_config *load_wg_ini(nk_arena *a, const char *data, size_t len, nk_error *err)
{
    nk_config *cfg = (nk_config *)nk_arena_calloc(a, sizeof(*cfg));
    if (!cfg)
        return NULL;
    cfg->arena = a;
    cfg->nprofiles = 1;
    cfg->profiles = (nk_profile *)nk_arena_calloc(a, sizeof(nk_profile));
    if (!cfg->profiles)
        return NULL;
    nk_profile *p = &cfg->profiles[0];
    p->outbounds = (nk_outbound *)nk_arena_calloc(a, sizeof(nk_outbound));
    if (!p->outbounds)
        return NULL;
    nk_outbound *ob = &p->outbounds[0];
    ob->tag = nk_arena_strdup(a, "wireguard");
    ob->network = NK_NET_WG;
    ob->security = NK_SEC_NONE;

    char *copy = nk_arena_strndup(a, data, len);
    if (!copy)
        return NULL;
    int sec = 0; /* 1=Interface, 2=Peer */
    char *line = copy;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl)
            *nl = '\0';
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\r' || line[l - 1] == ' ' || line[l - 1] == '\t'))
            line[--l] = '\0';
        char *s = line;
        while (*s == ' ' || *s == '\t')
            s++;
        if (*s == '#' || *s == ';' || *s == '\0') {
            line = nl ? nl + 1 : NULL;
            continue;
        }
        if (*s == '[') {
            if (!strncasecmp(s, "[Interface]", 11))
                sec = 1;
            else if (!strncasecmp(s, "[Peer]", 6))
                sec = 2;
            else
                sec = 0;
            line = nl ? nl + 1 : NULL;
            continue;
        }
        char *eq = strchr(s, '=');
        if (eq) {
            char *kend = eq;
            while (kend > s && (kend[-1] == ' ' || kend[-1] == '\t'))
                kend--;
            *kend = '\0';
            char *val = eq + 1;
            while (*val == ' ' || *val == '\t')
                val++;
            if (sec == 1) {
                if (!strcasecmp(s, "PrivateKey")) ob->wg_privkey = nk_arena_strdup(a, val);
                else if (!strcasecmp(s, "MTU")) ob->wg_mtu = atoi(val);
                else if (!strcasecmp(s, "Address")) {
                    char *c = val;
                    while (c && *c) {
                        char *cm = strchr(c, ',');
                        if (cm) *cm = '\0';
                        while (*c == ' ' || *c == '\t') c++;
                        assign_wg_addr(a, ob, c);
                        c = cm ? cm + 1 : NULL;
                    }
                } else if (!strcasecmp(s, "DNS")) {
                    char *cm = strchr(val, ',');
                    if (cm) *cm = '\0';
                    ob->wg_dns = nk_arena_strdup(a, val);
                } else if (!strcasecmp(s, "Jc")) ob->awg.jc = atoi(val);
                else if (!strcasecmp(s, "Jmin")) ob->awg.jmin = atoi(val);
                else if (!strcasecmp(s, "Jmax")) ob->awg.jmax = atoi(val);
                else if (!strcasecmp(s, "S1")) ob->awg.s1 = atoi(val);
                else if (!strcasecmp(s, "S2")) ob->awg.s2 = atoi(val);
                else if (!strcasecmp(s, "S3")) ob->awg.s3 = atoi(val);
                else if (!strcasecmp(s, "S4")) ob->awg.s4 = atoi(val);
                else if (!strcasecmp(s, "H1")) parse_u32_range_str(val, &ob->awg.h1);
                else if (!strcasecmp(s, "H2")) parse_u32_range_str(val, &ob->awg.h2);
                else if (!strcasecmp(s, "H3")) parse_u32_range_str(val, &ob->awg.h3);
                else if (!strcasecmp(s, "H4")) parse_u32_range_str(val, &ob->awg.h4);
                else if (!strcasecmp(s, "I1")) ob->awg.i_spec[0] = nk_arena_strdup(a, val);
                else if (!strcasecmp(s, "I2")) ob->awg.i_spec[1] = nk_arena_strdup(a, val);
                else if (!strcasecmp(s, "I3")) ob->awg.i_spec[2] = nk_arena_strdup(a, val);
                else if (!strcasecmp(s, "I4")) ob->awg.i_spec[3] = nk_arena_strdup(a, val);
                else if (!strcasecmp(s, "I5")) ob->awg.i_spec[4] = nk_arena_strdup(a, val);
                else if (!strcasecmp(s, "HeaderProtectionKey"))
                    ob->awg.header_protection_key = nk_arena_strdup(a, val);
                else if (!strcasecmp(s, "Reserved")) {
                    int r0 = 0, r1 = 0, r2 = 0;
                    if (sscanf(val, "%d,%d,%d", &r0, &r1, &r2) == 3) {
                        ob->wg_reserved[0] = (uint8_t)r0;
                        ob->wg_reserved[1] = (uint8_t)r1;
                        ob->wg_reserved[2] = (uint8_t)r2;
                        ob->wg_has_reserved = 1;
                    }
                }
            } else if (sec == 2) {
                if (!strcasecmp(s, "PublicKey")) ob->wg_pubkey = nk_arena_strdup(a, val);
                else if (!strcasecmp(s, "PresharedKey")) ob->wg_psk = nk_arena_strdup(a, val);
                else if (!strcasecmp(s, "PersistentKeepalive")) ob->wg_keepalive = atoi(val);
                else if (!strcasecmp(s, "Endpoint")) {
                    char h[256];
                    int port = 51820;
                    if (nk_parse_hostport(val, h, &port, 51820) == 0) {
                        ob->addr = nk_arena_strdup(a, h);
                        ob->port = port;
                    }
                }
            }
        }
        line = nl ? nl + 1 : NULL;
    }
    if (!ob->addr || !*ob->addr || !ob->wg_privkey || !ob->wg_pubkey) {
        nk_err_set(err, "wireguard .conf missing PrivateKey, PublicKey, or Endpoint");
        return NULL;
    }
    p->nout = 1;
    p->remark = nk_arena_strdup(a, "wireguard");
    return cfg;
}

nk_config *nk_config_load_string(const char *data, size_t len, nk_error *err)
{
    if (!data) {
        nk_err_set(err, "empty config");
        return NULL;
    }
    nk_arena *a = nk_arena_new(65536);
    if (!a) {
        nk_err_set(err, "out of memory");
        return NULL;
    }
    nk_config *cfg = NULL;

    if (looks_wg_ini(data, len)) {
        cfg = load_wg_ini(a, data, len, err);
    } else if (looks_json(data, len)) {
        cfg = load_json(a, data, len, err);
    } else if (looks_links(data, len)) {
        cfg = load_links(a, data, len, err);
    } else {
        char *dec = NULL;
        size_t dlen = 0;
        if (nk_base64_decode(a, data, len, &dec, &dlen) == 0) {
            if (looks_wg_ini(dec, dlen))
                cfg = load_wg_ini(a, dec, dlen, err);
            else if (looks_json(dec, dlen))
                cfg = load_json(a, dec, dlen, err);
            else if (looks_links(dec, dlen))
                cfg = load_links(a, dec, dlen, err);
        }
        if (!cfg && (!err || !err->message[0]))
            nk_err_set(err, "unrecognized subscription format");
    }

    if (!cfg) {
        nk_arena_free(a);
        return NULL;
    }
    return cfg;
}

nk_config *nk_config_load_file(const char *path, nk_error *err)
{
    if (!path || !*path) {
        nk_err_set(err, "empty config path");
        return NULL;
    }
    FILE *f = fopen(path, "rb");
    if (!f) {
        nk_err_set(err, "open %s: %s", path, strerror(errno));
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        nk_err_set(err, "seek %s failed", path);
        return NULL;
    }
    long sz = ftell(f);
    rewind(f);
    if (sz < 0 || sz > (16L << 20)) {
        fclose(f);
        nk_err_set(err, "invalid or oversized config file %s", path);
        return NULL;
    }
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        nk_err_set(err, "out of memory");
        return NULL;
    }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) {
        free(buf);
        nk_err_set(err, "short read on %s", path);
        return NULL;
    }
    buf[got] = '\0';
    nk_config *cfg = nk_config_load_string(buf, got, err);
    free(buf);
    if (cfg) {
        const char *slash = strrchr(path, '/');
        if (slash && slash > path) {
            char *dir = nk_arena_strndup(cfg->arena, path, (size_t)(slash - path));
            for (size_t i = 0; dir && i < cfg->nprofiles; i++)
                cfg->profiles[i].config_dir = dir;
        }
    }
    return cfg;
}

void nk_config_free(nk_config *cfg)
{
    if (!cfg)
        return;
    nk_arena_free(cfg->arena);
}

int nk_config_profile_count(const nk_config *cfg)
{
    return cfg ? (int)cfg->nprofiles : 0;
}

const char *nk_config_profile_remark(const nk_config *cfg, int profile)
{
    if (!cfg || profile < 0 || (size_t)profile >= cfg->nprofiles)
        return NULL;
    return cfg->profiles[profile].remark;
}

int nk_config_outbound_count(const nk_config *cfg, int profile)
{
    if (!cfg || profile < 0 || (size_t)profile >= cfg->nprofiles)
        return 0;
    return (int)cfg->profiles[profile].nout;
}

const char *nk_config_outbound_tag(const nk_config *cfg, int profile, int index)
{
    if (!cfg || profile < 0 || (size_t)profile >= cfg->nprofiles)
        return NULL;
    nk_profile *p = &cfg->profiles[profile];
    if (index < 0 || (size_t)index >= p->nout)
        return NULL;
    return p->outbounds[index].tag;
}

const char *nk_config_socks_listen(const nk_config *cfg, int profile)
{
    if (!cfg || profile < 0 || (size_t)profile >= cfg->nprofiles)
        return NULL;
    return cfg->profiles[profile].socks_listen;
}
