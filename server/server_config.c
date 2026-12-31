/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"
#include "hy2_brutal.h"

#include <errno.h>
#include <math.h>
#include <strings.h>

/* Parses Xray-compatible server JSON (inbounds, outbounds, routing) into nk_srv_cfg. */

static const char *jstr(const nk_json *obj, const char *key)
{
    return nk_json_string(nk_json_get(obj, key), NULL);
}

static char *jstr_dup(nk_arena *a, const nk_json *obj, const char *key)
{
    const char *s = jstr(obj, key);
    return s && *s ? nk_arena_strdup(a, s) : NULL;
}

static char *srv_join_alpn(nk_arena *a, const nk_json *v);

static int parse_srv_hy2_bw_json(const nk_json *v, int is_mbps_num, uint64_t *out)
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

static int parse_hex_shortid(const char *h, nk_srv_shortid *out)
{
    memset(out, 0, sizeof(*out));
    if (!h || !*h)
        return 0; /* empty shortId matches all-zero 8 bytes */
    size_t n = strlen(h);
    if (n > 16 || (n & 1) || strspn(h, "0123456789abcdefABCDEF") != n)
        return -1;
    while (h[0] && h[1] && out->len < 8) {
        int hi = h[0] <= '9' ? h[0] - '0' : (h[0] | 32) - 'a' + 10;
        int lo = h[1] <= '9' ? h[1] - '0' : (h[1] | 32) - 'a' + 10;
        out->bytes[out->len++] = (uint8_t)((hi << 4) | lo);
        h += 2;
    }
    return 0;
}

static void copy_str_list(nk_arena *a, const nk_json *v, char ***out_arr, size_t *out_n)
{
    if (!v)
        return;
    if (v->type == NK_JSON_STRING) {
        const char *s = nk_json_string(v, NULL);
        if (!s || !*s)
            return;
        char **arr = (char **)nk_arena_alloc(a, sizeof(char *));
        if (arr) {
            arr[0] = nk_arena_strdup(a, s);
            *out_arr = arr;
            *out_n = 1;
        }
    } else if (v->type == NK_JSON_ARRAY && v->u.array.count > 0) {
        char **arr = (char **)nk_arena_calloc(a, v->u.array.count * sizeof(char *));
        if (!arr)
            return;
        size_t n = 0;
        for (size_t i = 0; i < v->u.array.count; i++) {
            const char *s = nk_json_string(nk_json_at(v, i), NULL);
            if (s && *s)
                arr[n++] = nk_arena_strdup(a, s);
        }
        *out_arr = arr;
        *out_n = n;
    }
}

static int parse_network(const char *s)
{
    if (!s || !*s || !strcasecmp(s, "tcp") || !strcasecmp(s, "raw"))
        return NK_NET_TCP;
    if (!strcasecmp(s, "xhttp") || !strcasecmp(s, "splithttp"))
        return NK_NET_XHTTP;
    if (!strcasecmp(s, "ws") || !strcasecmp(s, "websocket"))
        return NK_NET_WS;
    if (!strcasecmp(s, "httpupgrade"))
        return NK_NET_HTTPUPGRADE;
    if (!strcasecmp(s, "grpc"))
        return NK_NET_GRPC;
    return -1;
}

static int push_srv_udp_mask(nk_srv_inbound *inb, nk_arena *a, const nk_udp_mask_spec *spec)
{
    nk_udp_mask_spec *arr = (nk_udp_mask_spec *)nk_arena_alloc(
        a, (inb->nudp_masks + 1) * sizeof(*arr));
    if (!arr)
        return -1;
    if (inb->nudp_masks)
        memcpy(arr, inb->udp_masks, inb->nudp_masks * sizeof(*arr));
    arr[inb->nudp_masks++] = *spec;
    inb->udp_masks = arr;
    return 0;
}

static int parse_srv_hy2_obfs(nk_srv_inbound *inb, nk_arena *a, const nk_json *parent)
{
    const nk_json *obfs = nk_json_get(parent, "obfs");
    if (!obfs || obfs->type == NK_JSON_NULL)
        return 0;
    const char *otype = NULL, *opw = NULL;
    if (obfs->type == NK_JSON_OBJECT) {
        otype = jstr(obfs, "type");
        const nk_json *sal = nk_json_get(obfs, "salamander");
        opw = jstr(sal, "password");
        if (!opw)
            opw = jstr(obfs, "password");
    } else if (obfs->type == NK_JSON_STRING) {
        otype = obfs->u.string.ptr;
        opw = jstr(parent, "obfsPassword");
    }
    if (!otype || strcasecmp(otype, "salamander") || !opw || strlen(opw) < 4)
        return -1;
    nk_udp_mask_spec spec;
    memset(&spec, 0, sizeof(spec));
    spec.type = NK_UDP_MASK_SALAMANDER;
    spec.password = nk_arena_strdup(a, opw);
    return push_srv_udp_mask(inb, a, &spec);
}

static int parse_srv_finalmask_udp(nk_srv_inbound *inb, nk_arena *a, const nk_json *fm)
{
    const nk_json *udp = nk_json_get(fm, "udp");
    if (!udp || udp->type == NK_JSON_NULL)
        return 0;
    if (udp->type != NK_JSON_ARRAY)
        return -1;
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
            if (!pw || strlen(pw) < 4)
                return -1;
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
        } else {
            return -1;
        }
        if (push_srv_udp_mask(inb, a, &spec) != 0)
            return -1;
    }
    return 0;
}

static int parse_inbound(nk_arena *a, const nk_json *ji, nk_srv_inbound *inb, nk_error *err)
{
    memset(inb, 0, sizeof(*inb));
    inb->listen_fd = -1;

    const char *proto = jstr(ji, "protocol");
    if (!proto)
        proto = jstr(ji, "type");
    const char *tag = jstr(ji, "tag");
    int is_vless = proto && !strcasecmp(proto, "vless");
    int is_hy2 = proto && (!strcasecmp(proto, "hysteria") || !strcasecmp(proto, "hysteria2"));
    int is_anytls = proto && !strcasecmp(proto, "anytls");
#ifndef NK_HY2
    if (is_hy2) {
        NK_LOGW("skipping inbound '%s' (protocol=%s; rebuild with QUIC=1 for Hysteria 2)",
                tag ? tag : "-", proto);
        return 1;
    }
#endif
    if (!is_vless && !is_hy2 && !is_anytls) {
        if (proto && strcasecmp(proto, "dokodemo-door") != 0 && strcasecmp(proto, "api") != 0)
            NK_LOGW("skipping unsupported inbound '%s' (protocol=%s)", tag ? tag : "-", proto);
        return 1;
    }

    inb->protocol = is_hy2 ? NK_SRV_PROTO_HY2
                  : is_anytls ? NK_SRV_PROTO_ANYTLS
                              : NK_SRV_PROTO_VLESS;
    inb->tag = tag && *tag ? nk_arena_strdup(a, tag)
                           : nk_arena_strdup(a, is_hy2 ? "hy2-in"
                                                       : (is_anytls ? "anytls-in" : "vless-in"));
    inb->listen = jstr_dup(a, ji, "listen");
    if (!inb->listen)
        inb->listen = nk_arena_strdup(a, "0.0.0.0");
    inb->port = nk_json_int(nk_json_get(ji, "port"), 0);
    if (inb->port <= 0)
        inb->port = nk_json_int(nk_json_get(ji, "listen_port"), 0);
    if (inb->port <= 0 || inb->port > 65535) {
        nk_err_set(err, "inbound '%s': invalid port %d", inb->tag, inb->port);
        return -1;
    }

    pthread_rwlock_init(&inb->clients_lock, NULL);
    inb->clients_lock_init = 1;

    /* Clients may initially be empty when managed dynamically via Remnawave API */
    const nk_json *settings = nk_json_get(ji, "settings");
    if (is_hy2) {
        const nk_json *lists[2] = { nk_json_get(settings, "clients"),
                                    nk_json_get(settings, "users") };
        for (int li = 0; li < 2; li++) {
            const nk_json *cl = lists[li];
            if (!cl || cl->type != NK_JSON_ARRAY)
                continue;
            for (size_t i = 0; i < cl->u.array.count; i++) {
                const nk_json *jc = nk_json_at(cl, i);
                const char *auth = jstr(jc, "auth");
                if (!auth || !*auth)
                    auth = jstr(jc, "password");
                if (!auth || !*auth)
                    auth = jstr(jc, "id");
                if (!auth || !*auth)
                    continue;
                const char *email = jstr(jc, "email");
                if (!email || !*email)
                    email = jstr(jc, "name");
                if (nk_srv_inbound_add_auth_client(inb, auth, email) != 0) {
                    nk_err_set(err, "out of memory");
                    nk_srv_inbound_free_clients(inb);
                    return -1;
                }
            }
        }
        const char *dec = jstr(settings, "decryption");
    if (dec && *dec && strcasecmp(dec, "none") != 0) {
        if (nk_venc_validate_server(dec) != 0) {
            nk_err_set(err, "inbound '%s': invalid VLESS decryption setting", inb->tag);
            nk_srv_inbound_free_clients(inb);
            return -1;
        }
        inb->vless_decryption = nk_arena_strdup(a, dec);
    }

    const nk_json *ss = nk_json_get(ji, "streamSettings");
        const nk_json *ts = nk_json_get(ss, "tlsSettings");
        const nk_json *certs = nk_json_get(ts, "certificates");
        const nk_json *c0 = certs && certs->type == NK_JSON_ARRAY ? nk_json_at(certs, 0) : NULL;
        inb->cert_file = jstr_dup(a, c0 ? c0 : ts, "certificateFile");
        inb->key_file = jstr_dup(a, c0 ? c0 : ts, "keyFile");
        if (!inb->cert_file || !inb->key_file) {
            nk_err_set(err, "inbound '%s': hysteria requires tlsSettings certificateFile and keyFile",
                       inb->tag);
            nk_srv_inbound_free_clients(inb);
            return -1;
        }
        const nk_json *hs = nk_json_get(ss, "hysteriaSettings");
        if (parse_srv_hy2_obfs(inb, a, hs) != 0 || parse_srv_hy2_obfs(inb, a, settings) != 0) {
            nk_err_set(err, "inbound '%s': invalid hysteria obfs settings", inb->tag);
            nk_srv_inbound_free_clients(inb);
            return -1;
        }
        const nk_json *fm = nk_json_get(ss, "finalmask");
        if (parse_srv_finalmask_udp(inb, a, fm) != 0) {
            nk_err_set(err, "inbound '%s': invalid finalmask.udp settings", inb->tag);
            nk_srv_inbound_free_clients(inb);
            return -1;
        }
        const nk_json *qp = nk_json_get(fm, "quicParams");
        const char *qcc = jstr(qp, "congestion");
        if (qcc && *qcc) {
            if (!nk_quic_cc_valid(qcc)) {
                nk_err_set(err, "inbound '%s': invalid quicParams.congestion '%s'",
                           inb->tag, qcc);
                nk_srv_inbound_free_clients(inb);
                return -1;
            }
            inb->hy2_congestion = nk_arena_strdup(a, qcc);
        }
        if (parse_srv_hy2_bw_json(nk_json_get(qp, "brutalUp"), 0, &inb->hy2_up_bps) != 0 ||
            parse_srv_hy2_bw_json(nk_json_get(qp, "brutalDown"), 0, &inb->hy2_down_bps) != 0) {
            nk_err_set(err, "inbound '%s': invalid quicParams brutalUp/brutalDown", inb->tag);
            nk_srv_inbound_free_clients(inb);
            return -1;
        }
        if (nk_json_bool(nk_json_get(qp, "brutalDisableLossCompensation"), 0))
            inb->hy2_brutal_no_loss_comp = 1;
        if (!inb->hy2_up_bps) {
            const nk_json *v = nk_json_get(hs, "up");
            if (!v)
                v = nk_json_get(settings, "up");
            if (v && parse_srv_hy2_bw_json(v, 0, &inb->hy2_up_bps) != 0) {
                nk_err_set(err, "inbound '%s': invalid hysteria up bandwidth", inb->tag);
                nk_srv_inbound_free_clients(inb);
                return -1;
            }
        }
        if (!inb->hy2_up_bps) {
            const nk_json *v = nk_json_get(hs, "up_mbps");
            if (!v)
                v = nk_json_get(hs, "upMbps");
            if (!v)
                v = nk_json_get(settings, "up_mbps");
            if (!v)
                v = nk_json_get(settings, "upMbps");
            if (v && parse_srv_hy2_bw_json(v, 1, &inb->hy2_up_bps) != 0) {
                nk_err_set(err, "inbound '%s': invalid hysteria up_mbps", inb->tag);
                nk_srv_inbound_free_clients(inb);
                return -1;
            }
        }
        if (!inb->hy2_down_bps) {
            const nk_json *v = nk_json_get(hs, "down");
            if (!v)
                v = nk_json_get(settings, "down");
            if (v && parse_srv_hy2_bw_json(v, 0, &inb->hy2_down_bps) != 0) {
                nk_err_set(err, "inbound '%s': invalid hysteria down bandwidth", inb->tag);
                nk_srv_inbound_free_clients(inb);
                return -1;
            }
        }
        if (!inb->hy2_down_bps) {
            const nk_json *v = nk_json_get(hs, "down_mbps");
            if (!v)
                v = nk_json_get(hs, "downMbps");
            if (!v)
                v = nk_json_get(settings, "down_mbps");
            if (!v)
                v = nk_json_get(settings, "downMbps");
            if (v && parse_srv_hy2_bw_json(v, 1, &inb->hy2_down_bps) != 0) {
                nk_err_set(err, "inbound '%s': invalid hysteria down_mbps", inb->tag);
                nk_srv_inbound_free_clients(inb);
                return -1;
            }
        }
        if (nk_json_bool(nk_json_get(hs, "ignoreClientBandwidth"), 0) ||
            nk_json_bool(nk_json_get(hs, "ignore_client_bandwidth"), 0) ||
            nk_json_bool(nk_json_get(settings, "ignoreClientBandwidth"), 0) ||
            nk_json_bool(nk_json_get(settings, "ignore_client_bandwidth"), 0))
            inb->hy2_ignore_client_bw = 1;
        if (inb->hy2_congestion && !strcasecmp(inb->hy2_congestion, "force-brutal") &&
            inb->hy2_up_bps == 0) {
            nk_err_set(err, "inbound '%s': force-brutal requires brutalUp / up_mbps", inb->tag);
            nk_srv_inbound_free_clients(inb);
            return -1;
        }
        inb->security = NK_SEC_TLS;
        return 0;
    }

    if (is_anytls) {
        const nk_json *lists[3] = { nk_json_get(settings, "users"),
                                    nk_json_get(settings, "clients"),
                                    nk_json_get(ji, "users") };
        for (int li = 0; li < 3; li++) {
            const nk_json *cl = lists[li];
            if (!cl || cl->type != NK_JSON_ARRAY)
                continue;
            for (size_t i = 0; i < cl->u.array.count; i++) {
                const nk_json *jc = nk_json_at(cl, i);
                const char *pw = jstr(jc, "password");
                if (!pw || !*pw)
                    pw = jstr(jc, "auth");
                if (!pw || !*pw)
                    continue;
                const char *email = jstr(jc, "name");
                if (!email || !*email)
                    email = jstr(jc, "email");
                if (nk_srv_inbound_add_auth_client(inb, pw, email) != 0) {
                    nk_err_set(err, "out of memory");
                    nk_srv_inbound_free_clients(inb);
                    return -1;
                }
            }
        }
        const nk_json *ps = nk_json_get(settings, "padding_scheme");
        if (!ps)
            ps = nk_json_get(settings, "paddingScheme");
        if (!ps)
            ps = nk_json_get(ji, "padding_scheme");
        if (ps && ps->type == NK_JSON_STRING) {
            size_t l = 0;
            const char *s = nk_json_string(ps, &l);
            if (s && l > 0)
                inb->anytls_padding = nk_arena_strndup(a, s, l);
        } else if (ps && ps->type == NK_JSON_ARRAY && ps->u.array.count > 0) {
            size_t tot = 0;
            for (size_t i = 0; i < ps->u.array.count; i++) {
                size_t l = 0;
                if (nk_json_string(nk_json_at(ps, i), &l))
                    tot += l + 1;
            }
            char *joined = (char *)nk_arena_alloc(a, tot + 1);
            if (joined) {
                size_t o = 0;
                for (size_t i = 0; i < ps->u.array.count; i++) {
                    size_t l = 0;
                    const char *s = nk_json_string(nk_json_at(ps, i), &l);
                    if (s) {
                        if (o > 0)
                            joined[o++] = '\n';
                        memcpy(joined + o, s, l);
                        o += l;
                    }
                }
                joined[o] = '\0';
                inb->anytls_padding = joined;
            }
        }
        /* Support sing-box top-level "tls" object as well as Xray "streamSettings". */
        const nk_json *stls = nk_json_get(ji, "tls");
        if (stls && stls->type == NK_JSON_OBJECT && !nk_json_get(ji, "streamSettings")) {
            inb->network = NK_NET_TCP;
            inb->security = NK_SEC_TLS;
            inb->cert_file = jstr_dup(a, stls, "certificate_path");
            if (!inb->cert_file)
                inb->cert_file = jstr_dup(a, stls, "certificateFile");
            inb->key_file = jstr_dup(a, stls, "key_path");
            if (!inb->key_file)
                inb->key_file = jstr_dup(a, stls, "keyFile");
            if (!inb->cert_file || !inb->key_file) {
                nk_err_set(err, "inbound '%s': anytls tls requires certificate_path and key_path",
                           inb->tag);
                nk_srv_inbound_free_clients(inb);
                return -1;
            }
            const char *ek = jstr(stls, "echServerKeys");
            if (ek && *ek)
                inb->ech_keys = nk_arena_strdup(a, ek);
            return 0;
        }
    } else {
        const nk_json *clients = nk_json_get(settings, "clients");
        if (clients && clients->type == NK_JSON_ARRAY) {
            for (size_t i = 0; i < clients->u.array.count; i++) {
                const nk_json *jc = nk_json_at(clients, i);
                const char *id = jstr(jc, "id");
                uint8_t uuid[16];
                if (!id || nk_uuid_parse(id, uuid) != 0) {
                    nk_err_set(err, "inbound '%s': invalid client uuid #%zu", inb->tag, i);
                    nk_srv_inbound_free_clients(inb);
                    return -1;
                }
                const char *email = jstr(jc, "email");
                if (nk_srv_inbound_add_client(inb, uuid, email) != 0) {
                    nk_err_set(err, "out of memory");
                    nk_srv_inbound_free_clients(inb);
                    return -1;
                }
            }
        }
    }

    const char *dec = jstr(settings, "decryption");
    if (dec && *dec && strcasecmp(dec, "none") != 0) {
        if (nk_venc_validate_server(dec) != 0) {
            nk_err_set(err, "inbound '%s': invalid VLESS decryption setting", inb->tag);
            nk_srv_inbound_free_clients(inb);
            return -1;
        }
        inb->vless_decryption = nk_arena_strdup(a, dec);
    }

    const nk_json *ss = nk_json_get(ji, "streamSettings");
    const char *net = jstr(ss, "network");
    inb->network = parse_network(net);
    if (inb->network < 0) {
        NK_LOGW("skipping inbound '%s' with unsupported network '%s'", inb->tag, net ? net : "");
        nk_srv_inbound_free_clients(inb);
        return 1;
    }

    const nk_json *sockopt = nk_json_get(ss, "sockopt");
    inb->accept_proxy_protocol = nk_json_bool(nk_json_get(sockopt, "acceptProxyProtocol"), 0);
    {
        const char *tcc = jstr(sockopt, "tcpCongestion");
        if (tcc && nk_tcp_cc_valid(tcc))
            inb->tcp_cc = nk_arena_strdup(a, tcc);
    }
    {
        const nk_json *mx = nk_json_get(ji, "multiplex");
        if (mx && mx->type == NK_JSON_OBJECT && nk_json_bool(nk_json_get(mx, "enabled"), 0))
            inb->smux_require_padding = nk_json_bool(nk_json_get(mx, "padding"), 0);
    }

    const nk_json *xs = nk_json_get(ss, "xhttpSettings");
    if (!xs)
        xs = nk_json_get(ss, "splithttpSettings");
    const nk_json *ws = nk_json_get(ss, "wsSettings");
    const nk_json *hu = nk_json_get(ss, "httpupgradeSettings");
    const nk_json *gs = nk_json_get(ss, "grpcSettings");

    if (inb->network == NK_NET_XHTTP && xs) {
        inb->path = jstr_dup(a, xs, "path");
        inb->host = jstr_dup(a, xs, "host");
    } else if (inb->network == NK_NET_WS && ws) {
        inb->path = jstr_dup(a, ws, "path");
        inb->host = jstr_dup(a, ws, "host");
    } else if (inb->network == NK_NET_HTTPUPGRADE && hu) {
        inb->path = jstr_dup(a, hu, "path");
        inb->host = jstr_dup(a, hu, "host");
    } else if (inb->network == NK_NET_GRPC && gs) {
        inb->grpc_service = jstr_dup(a, gs, "serviceName");
    }
    if (!inb->path)
        inb->path = nk_arena_strdup(a, "/");

    const char *sec = jstr(ss, "security");
    if (!sec || !*sec || !strcasecmp(sec, "none")) {
        inb->security = NK_SEC_NONE;
    } else if (!strcasecmp(sec, "tls")) {
        inb->security = NK_SEC_TLS;
        const nk_json *ts = nk_json_get(ss, "tlsSettings");
        const nk_json *certs = nk_json_get(ts, "certificates");
        const nk_json *c0 = certs && certs->type == NK_JSON_ARRAY ? nk_json_at(certs, 0) : NULL;
        inb->cert_file = jstr_dup(a, c0 ? c0 : ts, "certificateFile");
        inb->key_file = jstr_dup(a, c0 ? c0 : ts, "keyFile");
        if (!inb->cert_file || !inb->key_file) {
            nk_err_set(err, "inbound '%s': tls requires certificateFile and keyFile", inb->tag);
            nk_srv_inbound_free_clients(inb);
            return -1;
        }
        inb->alpn = srv_join_alpn(a, nk_json_get(ts, "alpn"));
        {
            const char *ek = jstr(ts, "echServerKeys");
            if (ek && *ek) {
                inb->ech_keys = nk_arena_strdup(a, ek);
            } else {
                const nk_json *ech = nk_json_get(ts, "ech");
                if (ech && ech->type == NK_JSON_OBJECT &&
                    nk_json_bool(nk_json_get(ech, "enabled"), 1)) {
                    const nk_json *kj = nk_json_get(ech, "key");
                    const char *kp = jstr(ech, "key_path");
                    if (kj && kj->type == NK_JSON_STRING) {
                        inb->ech_keys = jstr_dup(a, ech, "key");
                    } else if (kj && kj->type == NK_JSON_ARRAY && kj->u.array.count > 0) {
                        size_t tot = 0;
                        for (size_t i = 0; i < kj->u.array.count; i++) {
                            size_t l = 0;
                            if (nk_json_string(nk_json_at(kj, i), &l))
                                tot += l + 1;
                        }
                        char *joined = (char *)nk_arena_alloc(a, tot + 1);
                        if (joined) {
                            size_t o = 0;
                            for (size_t i = 0; i < kj->u.array.count; i++) {
                                size_t l = 0;
                                const char *s = nk_json_string(nk_json_at(kj, i), &l);
                                if (s) {
                                    memcpy(joined + o, s, l);
                                    o += l;
                                    joined[o++] = '\n';
                                }
                            }
                            joined[o] = '\0';
                            inb->ech_keys = joined;
                        }
                    } else if (kp && *kp) {
                        FILE *kf = fopen(kp, "rb");
                        if (!kf) {
                            nk_err_set(err, "inbound '%s': cannot open ech key_path '%s'",
                                       inb->tag, kp);
                            nk_srv_inbound_free_clients(inb);
                            return -1;
                        }
                        fseek(kf, 0, SEEK_END);
                        long ksz = ftell(kf);
                        rewind(kf);
                        if (ksz > 0 && ksz <= 65536) {
                            char *kbuf = (char *)nk_arena_alloc(a, (size_t)ksz + 1);
                            if (kbuf) {
                                size_t got = fread(kbuf, 1, (size_t)ksz, kf);
                                kbuf[got] = '\0';
                                inb->ech_keys = kbuf;
                            }
                        }
                        fclose(kf);
                    }
                }
            }
        }
        if (inb->network == NK_NET_XHTTP) {
            const nk_json *fm = nk_json_get(ss, "finalmask");
            if (parse_srv_finalmask_udp(inb, a, fm) != 0) {
                nk_err_set(err, "inbound '%s': invalid finalmask.udp settings", inb->tag);
                nk_srv_inbound_free_clients(inb);
                return -1;
            }
            const nk_json *qp = nk_json_get(fm, "quicParams");
            const char *qcc = jstr(qp, "congestion");
            if (qcc && *qcc) {
                if (!nk_quic_cc_valid(qcc)) {
                    nk_err_set(err, "inbound '%s': invalid quicParams.congestion '%s'",
                               inb->tag, qcc);
                    nk_srv_inbound_free_clients(inb);
                    return -1;
                }
                inb->hy2_congestion = nk_arena_strdup(a, qcc);
            }
            if (parse_srv_hy2_bw_json(nk_json_get(qp, "brutalUp"), 0, &inb->hy2_up_bps) != 0 ||
                parse_srv_hy2_bw_json(nk_json_get(qp, "brutalDown"), 0, &inb->hy2_down_bps) != 0) {
                nk_err_set(err, "inbound '%s': invalid quicParams brutalUp/brutalDown", inb->tag);
                nk_srv_inbound_free_clients(inb);
                return -1;
            }
            if (nk_json_bool(nk_json_get(qp, "brutalDisableLossCompensation"), 0))
                inb->hy2_brutal_no_loss_comp = 1;
            if (inb->hy2_congestion && !strcasecmp(inb->hy2_congestion, "force-brutal") &&
                inb->hy2_up_bps == 0) {
                nk_err_set(err, "inbound '%s': force-brutal requires brutalUp", inb->tag);
                nk_srv_inbound_free_clients(inb);
                return -1;
            }
        }
    } else if (!strcasecmp(sec, "reality")) {
        inb->security = NK_SEC_REALITY;
        const nk_json *rs = nk_json_get(ss, "realitySettings");
        if (!rs) {
            nk_err_set(err, "inbound '%s': missing realitySettings", inb->tag);
            nk_srv_inbound_free_clients(inb);
            return -1;
        }
        const char *dest = jstr(rs, "target");
        if (!dest)
            dest = jstr(rs, "dest");
        if (dest && *dest) {
            char dh[256];
            int dp = 443;
            if (nk_parse_hostport(dest, dh, &dp, 443) != 0) {
                nk_err_set(err, "inbound '%s': invalid reality dest '%s'", inb->tag, dest);
                nk_srv_inbound_free_clients(inb);
                return -1;
            }
            inb->dest_host = nk_arena_strdup(a, dh);
            inb->dest_port = dp;
        }
        inb->xver = nk_json_int(nk_json_get(rs, "xver"), 0);
        inb->max_time_diff_ms = (int64_t)nk_json_int(nk_json_get(rs, "maxTimeDiff"), 0);

        const char *pk = jstr(rs, "privateKey");
        size_t plen = 0;
        if (!pk || nk_base64_url_decode(pk, strlen(pk), inb->reality_priv, 32, &plen) != 0 ||
            plen != 32) {
            nk_err_set(err, "inbound '%s': invalid reality privateKey (expected 32-byte base64url)",
                       inb->tag);
            nk_srv_inbound_free_clients(inb);
            return -1;
        }
        inb->has_reality_priv = 1;

        copy_str_list(a, nk_json_get(rs, "serverNames"), &inb->server_names, &inb->nserver_names);

        const nk_json *sids = nk_json_get(rs, "shortIds");
        if (sids && sids->type == NK_JSON_ARRAY && sids->u.array.count > 0) {
            inb->short_ids = (nk_srv_shortid *)nk_arena_calloc(
                a, sids->u.array.count * sizeof(nk_srv_shortid));
            if (!inb->short_ids) {
                nk_err_set(err, "out of memory");
                nk_srv_inbound_free_clients(inb);
                return -1;
            }
            for (size_t i = 0; i < sids->u.array.count; i++) {
                const char *sh = nk_json_string(nk_json_at(sids, i), NULL);
                if (parse_hex_shortid(sh, &inb->short_ids[inb->nshort_ids]) != 0) {
                    nk_err_set(err, "inbound '%s': invalid reality shortId '%s'", inb->tag,
                               sh ? sh : "");
                    nk_srv_inbound_free_clients(inb);
                    return -1;
                }
                inb->nshort_ids++;
            }
        }
    } else {
        nk_err_set(err, "inbound '%s': unsupported security '%s'", inb->tag, sec);
        nk_srv_inbound_free_clients(inb);
        return -1;
    }

    return 0;
}

static void srv_jrange(const nk_json *v, int *from, int *to)
{
    if (!v)
        return;
    if (v->type == NK_JSON_NUMBER) {
        *from = *to = (int)v->u.number;
    } else if (v->type == NK_JSON_STRING) {
        const char *s = nk_json_string(v, NULL);
        if (!s)
            return;
        char *end = NULL;
        long a = strtol(s, &end, 10);
        if (end == s)
            return;
        *from = *to = (int)a;
        if (*end == '-') {
            char *e2 = NULL;
            long b = strtol(end + 1, &e2, 10);
            if (e2 != end + 1 && b >= a)
                *to = (int)b;
        }
    }
}

static char *srv_join_alpn(nk_arena *a, const nk_json *v)
{
    if (!v)
        return NULL;
    if (v->type == NK_JSON_STRING) {
        const char *s = nk_json_string(v, NULL);
        return s && *s && !nk_has_ctl_or_space(s) ? nk_arena_strdup(a, s) : NULL;
    }
    if (v->type != NK_JSON_ARRAY || v->u.array.count == 0)
        return NULL;
    char buf[256] = { 0 };
    size_t o = 0;
    for (size_t i = 0; i < v->u.array.count; i++) {
        const char *s = nk_json_string(nk_json_at(v, i), NULL);
        if (!s || !*s || nk_has_ctl_or_space(s))
            continue;
        size_t n = strlen(s);
        if (o + (o ? 1 : 0) + n + 1 >= sizeof(buf))
            break;
        if (o)
            buf[o++] = ',';
        memcpy(buf + o, s, n);
        o += n;
        buf[o] = '\0';
    }
    return o ? nk_arena_strdup(a, buf) : NULL;
}

static void srv_copy_headers(nk_arena *a, const nk_json *h, nk_outbound *v)
{
    if (!h || h->type != NK_JSON_OBJECT || h->u.object.count == 0)
        return;
    nk_kv *arr = (nk_kv *)nk_arena_calloc(a, h->u.object.count * sizeof(nk_kv));
    if (!arr)
        return;
    size_t n = 0;
    for (size_t i = 0; i < h->u.object.count; i++) {
        const char *k = nk_json_string(h->u.object.keys[i], NULL);
        const char *val = nk_json_string(h->u.object.values[i], NULL);
        if (!k || !*k || !val || nk_has_ctl_or_space(k) || nk_has_ctl(val))
            continue;
        arr[n].key = nk_arena_strdup(a, k);
        arr[n].value = nk_arena_strdup(a, val);
        n++;
    }
    v->headers = arr;
    v->nheaders = n;
}

static int parse_vless_outbound(nk_arena *a, const nk_json *jo, nk_srv_outbound *ob)
{
    const nk_json *settings = nk_json_get(jo, "settings");
    const nk_json *vnext = nk_json_at(nk_json_get(settings, "vnext"), 0);
    if (!vnext || vnext->type != NK_JSON_OBJECT)
        return -1;
    const char *addr = jstr(vnext, "address");
    int port = nk_json_int(nk_json_get(vnext, "port"), 443);
    const nk_json *u0 = nk_json_at(nk_json_get(vnext, "users"), 0);
    const char *uid = u0 ? jstr(u0, "id") : NULL;
    if (!addr || !*addr || nk_has_ctl_or_space(addr) || port < 1 || port > 65535 ||
        !uid || !*uid)
        return -1;

    nk_outbound *v = (nk_outbound *)nk_arena_calloc(a, sizeof(*v));
    if (!v)
        return -1;
    v->tag = ob->tag;
    v->addr = nk_arena_strdup(a, addr);
    v->port = port;
    v->uuid = nk_arena_strdup(a, uid);
    v->flow = jstr_dup(a, u0, "flow");

    const nk_json *ss = nk_json_get(jo, "streamSettings");
    int net = parse_network(jstr(ss, "network"));
    v->network = net >= 0 ? net : NK_NET_TCP;

    const char *sec = jstr(ss, "security");
    if (sec && !strcasecmp(sec, "tls"))
        v->security = NK_SEC_TLS;
    else if (sec && !strcasecmp(sec, "reality"))
        v->security = NK_SEC_REALITY;
    else
        v->security = NK_SEC_NONE;

    const nk_json *ts = nk_json_get(ss, "tlsSettings");
    if (ts && ts->type == NK_JSON_OBJECT) {
        const char *sni = jstr(ts, "serverName");
        if (sni && *sni && !nk_has_ctl_or_space(sni))
            v->sni = nk_arena_strdup(a, sni);
        v->alpn = srv_join_alpn(a, nk_json_get(ts, "alpn"));
        v->allow_insecure = nk_json_bool(nk_json_get(ts, "allowInsecure"), 0);
        const char *mv = jstr(ts, "maxVersion");
        if (mv && (!strcmp(mv, "1.2") || !strcasecmp(mv, "TLS1.2") || !strcasecmp(mv, "TLSv1.2")))
            v->tls_max12 = 1;
        const char *ech = jstr(ts, "echConfigList");
        if (ech && *ech)
            v->ech_config = nk_arena_strdup(a, ech);
    }
    const nk_json *rs = nk_json_get(ss, "realitySettings");
    if (rs && rs->type == NK_JSON_OBJECT) {
        const char *sni = jstr(rs, "serverName");
        if (sni && *sni && !nk_has_ctl_or_space(sni))
            v->sni = nk_arena_strdup(a, sni);
        v->r_pubkey = jstr_dup(a, rs, "publicKey");
        if (!v->r_pubkey)
            v->r_pubkey = jstr_dup(a, rs, "password");
        v->r_shortid = jstr_dup(a, rs, "shortId");
        v->r_spiderx = jstr_dup(a, rs, "spiderX");
        v->alpn = srv_join_alpn(a, nk_json_get(rs, "alpn"));
    }

    if (v->network == NK_NET_XHTTP) {
        const nk_json *xs = nk_json_get(ss, "xhttpSettings");
        if (!xs)
            xs = nk_json_get(ss, "splithttpSettings");
        if (xs && xs->type == NK_JSON_OBJECT) {
            v->xp_mode = jstr_dup(a, xs, "mode");
            v->xp_host = jstr_dup(a, xs, "host");
            v->xp_path = jstr_dup(a, xs, "path");
            v->up_method = jstr_dup(a, xs, "uplinkHTTPMethod");
            v->down_method = jstr_dup(a, xs, "downlinkHTTPMethod");
            v->no_grpc_header = nk_json_bool(nk_json_get(xs, "noGRPCHeader"), 0);
            int from = 0, to = 0;
            srv_jrange(nk_json_get(xs, "scMaxEachPostBytes"), &from, &to);
            if (to > 0)
                v->sc_max_post = to;
            from = to = 0;
            srv_jrange(nk_json_get(xs, "scMinPostsIntervalMs"), &from, &to);
            if (from > 0 || to > 0) {
                v->sc_min_ms = from > 0 ? from : to;
                v->sc_min_ms_to = to >= v->sc_min_ms ? to : v->sc_min_ms;
            }
            const nk_json *xm = nk_json_get(xs, "xmux");
            if (xm && xm->type == NK_JSON_OBJECT) {
                int ka = nk_json_int(nk_json_get(xm, "hKeepAlivePeriod"), 0);
                if (ka > 0)
                    v->xmux_keepalive_sec = ka;
                from = to = 0;
                srv_jrange(nk_json_get(xm, "hMaxRequestTimes"), &from, &to);
                if (to > 0) {
                    v->xmux_max_req_from = from > 0 ? from : to;
                    v->xmux_max_req_to = to >= v->xmux_max_req_from ? to : v->xmux_max_req_from;
                }
                from = to = 0;
                srv_jrange(nk_json_get(xm, "hMaxReusableSecs"), &from, &to);
                if (to > 0) {
                    v->xmux_max_sec_from = from > 0 ? from : to;
                    v->xmux_max_sec_to = to >= v->xmux_max_sec_from ? to : v->xmux_max_sec_from;
                }
            }
            srv_copy_headers(a, nk_json_get(xs, "headers"), v);
        }
        if (!v->xp_path)
            v->xp_path = nk_arena_strdup(a, "/");
        if (!v->xp_mode)
            v->xp_mode = nk_arena_strdup(a, "auto");
    } else if (v->network == NK_NET_WS || v->network == NK_NET_HTTPUPGRADE) {
        const nk_json *ws = nk_json_get(ss, v->network == NK_NET_WS ? "wsSettings"
                                                                    : "httpupgradeSettings");
        if (ws && ws->type == NK_JSON_OBJECT) {
            v->xp_path = jstr_dup(a, ws, "path");
            v->xp_host = jstr_dup(a, ws, "host");
            srv_copy_headers(a, nk_json_get(ws, "headers"), v);
        }
        if (!v->xp_path)
            v->xp_path = nk_arena_strdup(a, "/");
    } else if (v->network == NK_NET_GRPC) {
        const nk_json *gs = nk_json_get(ss, "grpcSettings");
        if (gs && gs->type == NK_JSON_OBJECT) {
            v->grpc_service = jstr_dup(a, gs, "serviceName");
            v->grpc_authority = jstr_dup(a, gs, "authority");
            v->grpc_multi = nk_json_bool(nk_json_get(gs, "multiMode"), 0);
        }
    }

    ob->kind = NK_SRV_OB_VLESS;
    ob->vless = v;
    char perr[256] = { 0 };
    if (nk_srv_chain_prepare_outbound(ob, perr, sizeof(perr)) != 0) {
        NK_LOGW("%s", perr);
        return -1;
    }
    return 0;
}

static void parse_server_outbounds(nk_arena *a, const nk_json *root, nk_srv_cfg *cfg)
{
    const nk_json *obs = nk_json_get(root, "outbounds");
    size_t cnt = (obs && obs->type == NK_JSON_ARRAY) ? obs->u.array.count : 0;
    cfg->outbounds = (nk_srv_outbound *)nk_arena_calloc(a, (cnt + 2) * sizeof(nk_srv_outbound));
    if (!cfg->outbounds)
        return;

    cfg->default_ob_idx = -1;
    for (size_t i = 0; i < cnt; i++) {
        const nk_json *jo = nk_json_at(obs, i);
        if (!jo || jo->type != NK_JSON_OBJECT)
            continue;
        const char *proto = jstr(jo, "protocol");
        const char *tag = jstr(jo, "tag");
        if (!proto)
            continue;
        int is_block = !strcasecmp(proto, "blackhole") || !strcasecmp(proto, "block");
        int is_freedom = !strcasecmp(proto, "freedom") || !strcasecmp(proto, "direct");
        int is_vless = !strcasecmp(proto, "vless");
        if (!is_block && !is_freedom && !is_vless) {
            NK_LOGW("outbound '%s' (protocol=%s) not supported natively, falling back to direct",
                    tag ? tag : "-", proto);
            continue;
        }
        nk_srv_outbound *ob = &cfg->outbounds[cfg->noutbounds];
        ob->tag = tag && *tag ? nk_arena_strdup(a, tag)
                              : nk_arena_strdup(a, is_block ? "block" : (is_vless ? "vless-out" : "direct"));
        ob->kind = is_block ? NK_SRV_OB_BLOCK : (is_vless ? NK_SRV_OB_VLESS : NK_SRV_OB_FREEDOM);
        ob->is_block = is_block;
        const char *st = jstr(jo, "sendThrough");
        if (st && *st && strcmp(st, "0.0.0.0") != 0 && strcmp(st, "::") != 0)
            snprintf(ob->send_through, sizeof(ob->send_through), "%s", st);
        const nk_json *ss = nk_json_get(jo, "streamSettings");
        const nk_json *so = nk_json_get(ss, "sockopt");
        const char *iface = jstr(so, "interface");
        if (iface && *iface)
            snprintf(ob->bind_iface, sizeof(ob->bind_iface), "%s", iface);
        int mark = nk_json_int(nk_json_get(so, "mark"), 0);
        if (mark > 0)
            ob->fwmark = (uint32_t)mark;
        const char *tcc = jstr(so, "tcpCongestion");
        if (tcc && nk_tcp_cc_valid(tcc))
            snprintf(ob->tcp_cc, sizeof(ob->tcp_cc), "%s", tcc);
        if (is_vless) {
            if (parse_vless_outbound(a, jo, ob) != 0) {
                NK_LOGW("skipping invalid vless outbound '%s'", ob->tag);
                memset(ob, 0, sizeof(*ob));
                continue;
            }
        }
        if (is_freedom && cfg->default_ob_idx < 0)
            cfg->default_ob_idx = (int)cfg->noutbounds;
        cfg->noutbounds++;
    }

    if (cfg->default_ob_idx < 0) {
        nk_srv_outbound *def = &cfg->outbounds[cfg->noutbounds];
        def->tag = nk_arena_strdup(a, "direct");
        def->kind = NK_SRV_OB_FREEDOM;
        def->is_block = 0;
        cfg->default_ob_idx = (int)cfg->noutbounds;
        cfg->noutbounds++;
    }
}

static int find_outbound_idx(const nk_srv_cfg *cfg, const char *tag)
{
    if (!tag || !*tag)
        return -1;
    for (size_t i = 0; i < cfg->noutbounds; i++) {
        if (cfg->outbounds[i].tag && !strcasecmp(cfg->outbounds[i].tag, tag))
            return (int)i;
    }
    return -1;
}

static int find_balancer_idx(const nk_srv_cfg *cfg, const char *tag)
{
    if (!tag || !*tag)
        return -1;
    for (size_t i = 0; i < cfg->nbalancers; i++) {
        if (cfg->balancers[i].tag && !strcasecmp(cfg->balancers[i].tag, tag))
            return (int)i;
    }
    return -1;
}

static int parse_duration_ms(const char *s, int def_ms)
{
    if (!s || !*s)
        return def_ms;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (end == s || v <= 0)
        return def_ms;
    if (*end == 'm' && end[1] == 's')
        return (int)v;
    if (*end == 'm')
        return (int)(v * 60000L);
    if (*end == 'h')
        return (int)(v * 3600000L);
    return (int)(v * 1000L);
}

static void parse_server_balancers(nk_arena *a, const nk_json *root, nk_srv_cfg *cfg)
{
    const nk_json *bo = nk_json_get(root, "burstObservatory");
    const nk_json *pc = nk_json_get(bo, "pingConfig");
    const char *iv = jstr(pc, "interval");
    if (!iv)
        iv = jstr(nk_json_get(root, "observatory"), "probeInterval");
    cfg->probe_interval_ms = parse_duration_ms(iv, 15000);

    const nk_json *routing = nk_json_get(root, "routing");
    const nk_json *bals = nk_json_get(routing, "balancers");
    if (!bals || bals->type != NK_JSON_ARRAY || bals->u.array.count == 0)
        return;

    cfg->balancers = (nk_srv_balancer *)nk_arena_calloc(
        a, bals->u.array.count * sizeof(nk_srv_balancer));
    if (!cfg->balancers)
        return;

    for (size_t i = 0; i < bals->u.array.count; i++) {
        const nk_json *jb = nk_json_at(bals, i);
        if (!jb || jb->type != NK_JSON_OBJECT)
            continue;
        const char *tag = jstr(jb, "tag");
        if (!tag || !*tag)
            continue;
        nk_srv_balancer *b = &cfg->balancers[cfg->nbalancers];
        b->tag = nk_arena_strdup(a, tag);
        b->fallback_idx = find_outbound_idx(cfg, jstr(jb, "fallbackTag"));
        const char *stype = jstr(nk_json_get(jb, "strategy"), "type");
        if (stype && !strcasecmp(stype, "roundRobin"))
            b->strategy = 1;
        else if (stype && !strcasecmp(stype, "random"))
            b->strategy = 2;
        else
            b->strategy = 0; /* leastPing */

        const nk_json *sels = nk_json_get(jb, "selector");
        if (sels && sels->type == NK_JSON_ARRAY && cfg->noutbounds > 0) {
            int *matched = (int *)nk_arena_calloc(a, cfg->noutbounds * sizeof(int));
            size_t nm = 0;
            for (size_t si = 0; matched && si < sels->u.array.count; si++) {
                const char *pat = nk_json_string(nk_json_at(sels, si), NULL);
                if (!pat || !*pat)
                    continue;
                /* Exact match first, otherwise Xray prefix match */
                int exact = find_outbound_idx(cfg, pat);
                if (exact >= 0) {
                    int dup = 0;
                    for (size_t k = 0; k < nm; k++)
                        if (matched[k] == exact)
                            dup = 1;
                    if (!dup)
                        matched[nm++] = exact;
                    continue;
                }
                size_t plen = strlen(pat);
                for (size_t oi = 0; oi < cfg->noutbounds; oi++) {
                    if (!cfg->outbounds[oi].tag || cfg->outbounds[oi].is_block)
                        continue;
                    if (strncasecmp(cfg->outbounds[oi].tag, pat, plen) == 0) {
                        int dup = 0;
                        for (size_t k = 0; k < nm; k++)
                            if (matched[k] == (int)oi)
                                dup = 1;
                        if (!dup)
                            matched[nm++] = (int)oi;
                    }
                }
            }
            b->ob_indices = matched;
            b->nob = nm;
            if (nm > 0) {
                b->rtt_ms = (int *)malloc(nm * sizeof(int));
                if (b->rtt_ms) {
                    for (size_t k = 0; k < nm; k++)
                        b->rtt_ms[k] = -1;
                }
            }
        }
        pthread_mutex_init(&b->lock, NULL);
        b->lock_init = 1;
        cfg->nbalancers++;
    }
}

static void parse_server_routing(nk_arena *a, const nk_json *root, nk_srv_cfg *cfg)
{
    nk_profile *p = &cfg->route_prof;
    p->default_action = NK_SRV_ACT_OB_BASE + cfg->default_ob_idx;
    const nk_json *route = nk_json_get(root, "route");
    const nk_json *routing = nk_json_get(root, "routing");

    if (route && route->type == NK_JSON_OBJECT) {
        const nk_json *rsets = nk_json_get(route, "rule_set");
        if (rsets && rsets->type == NK_JSON_ARRAY && rsets->u.array.count > 0) {
            p->rule_sets = (nk_ruleset_spec *)nk_arena_calloc(
                a, rsets->u.array.count * sizeof(nk_ruleset_spec));
            for (size_t i = 0; p->rule_sets && i < rsets->u.array.count; i++) {
                const nk_json *rs = nk_json_at(rsets, i);
                const char *rtag = jstr(rs, "tag");
                const char *rpath = jstr(rs, "path");
                if (!rtag || !rpath)
                    continue;
                p->rule_sets[p->nrule_sets].tag = nk_arena_strdup(a, rtag);
                p->rule_sets[p->nrule_sets].path = nk_arena_strdup(a, rpath);
                p->rule_sets[p->nrule_sets].format = jstr_dup(a, rs, "format");
                p->nrule_sets++;
            }
        }
        const char *fin = jstr(route, "final");
        if (fin && (!strcasecmp(fin, "block") || !strcasecmp(fin, "reject"))) {
            p->default_action = NK_ROUTE_BLOCK;
        } else if (fin) {
            int oi = find_outbound_idx(cfg, fin);
            if (oi >= 0)
                p->default_action = cfg->outbounds[oi].is_block ? NK_ROUTE_BLOCK
                                                                : NK_SRV_ACT_OB_BASE + oi;
        }
    }

    const nk_json *lists[2] = { nk_json_get(routing, "rules"), nk_json_get(route, "rules") };
    size_t total = 0;
    for (int i = 0; i < 2; i++)
        if (lists[i] && lists[i]->type == NK_JSON_ARRAY)
            total += lists[i]->u.array.count;
    if (total == 0)
        return;

    p->route_rules = (nk_route_rule_spec *)nk_arena_calloc(a, total * sizeof(nk_route_rule_spec));
    if (!p->route_rules)
        return;

    for (int li = 0; li < 2; li++) {
        if (!lists[li] || lists[li]->type != NK_JSON_ARRAY)
            continue;
        for (size_t i = 0; i < lists[li]->u.array.count; i++) {
            const nk_json *jr = nk_json_at(lists[li], i);
            if (!jr || jr->type != NK_JSON_OBJECT)
                continue;
            const char *ob = jstr(jr, "outboundTag");
            if (!ob)
                ob = jstr(jr, "outbound");
            const char *bal = jstr(jr, "balancerTag");
            /* Skip Remnawave's internal REMNAWAVE_API routing rule */
            if (ob && !strcmp(ob, "REMNAWAVE_API"))
                continue;

            nk_route_rule_spec sp;
            memset(&sp, 0, sizeof(sp));
            sp.action = NK_SRV_ACT_OB_BASE + cfg->default_ob_idx;
            const char *act = jstr(jr, "action");
            if (act && (!strcasecmp(act, "reject") || !strcasecmp(act, "block"))) {
                sp.action = NK_ROUTE_BLOCK;
            } else if (bal) {
                int bi = find_balancer_idx(cfg, bal);
                if (bi >= 0)
                    sp.action = NK_SRV_ACT_BAL_BASE + bi;
            } else if (ob) {
                int oi = find_outbound_idx(cfg, ob);
                if (oi >= 0)
                    sp.action = cfg->outbounds[oi].is_block ? NK_ROUTE_BLOCK
                                                            : NK_SRV_ACT_OB_BASE + oi;
                else if (!strcasecmp(ob, "block") || !strcasecmp(ob, "blackhole") ||
                         !strcasecmp(ob, "reject") || !strcasecmp(ob, "TORRENT_BLOCKER"))
                    sp.action = NK_ROUTE_BLOCK;
            }

            copy_str_list(a, nk_json_get(jr, "domain"), &sp.domains, &sp.ndomains);
            if (sp.ndomains == 0)
                copy_str_list(a, nk_json_get(jr, "domains"), &sp.domains, &sp.ndomains);
            copy_str_list(a, nk_json_get(jr, "domain_suffix"), &sp.domain_suffix,
                          &sp.ndomain_suffix);
            copy_str_list(a, nk_json_get(jr, "domain_keyword"), &sp.domain_keyword,
                          &sp.ndomain_keyword);
            copy_str_list(a, nk_json_get(jr, "domain_regex"), &sp.domain_regex, &sp.ndomain_regex);
            copy_str_list(a, nk_json_get(jr, "ip"), &sp.ips, &sp.nips);
            if (sp.nips == 0)
                copy_str_list(a, nk_json_get(jr, "ip_cidr"), &sp.ips, &sp.nips);
            copy_str_list(a, nk_json_get(jr, "rule_set"), &sp.rule_sets, &sp.nrule_sets);
            copy_str_list(a, nk_json_get(jr, "inboundTag"), &sp.inbound_tags, &sp.ninbound_tags);
            sp.ip_is_private = nk_json_bool(nk_json_get(jr, "ip_is_private"), 0);
            sp.invert = nk_json_bool(nk_json_get(jr, "invert"), 0);

            const nk_json *jp = nk_json_get(jr, "port");
            if (jp && jp->type == NK_JSON_STRING) {
                sp.port_spec = jstr_dup(a, jr, "port");
            } else if (jp && jp->type == NK_JSON_NUMBER) {
                sp.port_spec = nk_arena_printf(a, "%d", (int)jp->u.number);
            }

            const nk_json *jn = nk_json_get(jr, "network");
            if (jn && jn->type == NK_JSON_STRING) {
                const char *ns = nk_json_string(jn, NULL);
                if (ns) {
                    if (strcasestr(ns, "tcp"))
                        sp.proto_mask |= 1;
                    if (strcasestr(ns, "udp"))
                        sp.proto_mask |= 2;
                }
            }

            /* Skip rules that only match protocols we don't inspect (e.g. bittorrent) so they
             * don't accidentally turn into catch-all rules */
            if (sp.ndomains == 0 && sp.ndomain_suffix == 0 && sp.ndomain_keyword == 0 &&
                sp.ndomain_regex == 0 && sp.nips == 0 && sp.nrule_sets == 0 &&
                sp.ninbound_tags == 0 && !sp.port_spec && !sp.proto_mask && !sp.ip_is_private)
                continue;

            p->route_rules[p->nroute_rules++] = sp;
        }
    }
}

nk_srv_cfg *nk_srv_config_parse(const char *json, size_t len, const char *config_dir,
                                const char *asset_dir, nk_error *err)
{
    nk_arena *a = nk_arena_new(8192);
    if (!a) {
        nk_err_set(err, "out of memory");
        return NULL;
    }
    nk_json *root = nk_json_parse(a, json, len, NULL, err);
    if (!root || root->type != NK_JSON_OBJECT) {
        if (err && !err->message[0])
            nk_err_set(err, "config root must be a JSON object");
        nk_arena_free(a);
        return NULL;
    }

    nk_srv_cfg *cfg = (nk_srv_cfg *)calloc(1, sizeof(*cfg));
    if (!cfg) {
        nk_arena_free(a);
        nk_err_set(err, "out of memory");
        return NULL;
    }
    cfg->arena = a;
    cfg->stats = nk_srv_stats_new();
    cfg->start_time_s = (int64_t)time(NULL);
    cfg->max_conns = 1024;
    cfg->idle_timeout_ms = 60000;
    cfg->handshake_timeout_ms = 10000;

    const nk_json *inbounds = nk_json_get(root, "inbounds");
    if (inbounds && inbounds->type == NK_JSON_ARRAY && inbounds->u.array.count > 0) {
        cfg->inbounds = (nk_srv_inbound *)nk_arena_calloc(
            a, inbounds->u.array.count * sizeof(nk_srv_inbound));
        if (!cfg->inbounds) {
            nk_err_set(err, "out of memory");
            nk_srv_config_free(cfg);
            return NULL;
        }
        for (size_t i = 0; i < inbounds->u.array.count; i++) {
            const nk_json *ji = nk_json_at(inbounds, i);
            if (!ji || ji->type != NK_JSON_OBJECT)
                continue;
            int rc = parse_inbound(a, ji, &cfg->inbounds[cfg->ninbounds], err);
            if (rc < 0) {
                nk_srv_config_free(cfg);
                return NULL;
            }
            if (rc == 0)
                cfg->ninbounds++;
        }
    }

    parse_server_outbounds(a, root, cfg);
    parse_server_balancers(a, root, cfg);

    if (config_dir && *config_dir)
        cfg->route_prof.config_dir = nk_arena_strdup(a, config_dir);
    parse_server_routing(a, root, cfg);
    if (cfg->route_prof.nroute_rules > 0) {
        char rerr[256] = { 0 };
        cfg->router = nk_router_build(&cfg->route_prof, asset_dir, rerr, sizeof(rerr));
        if (!cfg->router) {
            NK_LOGW("routing disabled (%s)", rerr);
        }
    }

    return cfg;
}

static char *read_all_stdin(size_t *out_len)
{
    size_t cap = 16384, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf)
        return NULL;
    for (;;) {
        if (len + 4096 + 1 > cap) {
            if (cap >= 32u * 1024u * 1024u) {
                free(buf);
                return NULL;
            }
            cap *= 2;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) {
                free(buf);
                return NULL;
            }
            buf = nb;
        }
        size_t n = fread(buf + len, 1, 4096, stdin);
        len += n;
        if (n < 4096)
            break;
    }
    buf[len] = '\0';
    *out_len = len;
    return buf;
}

nk_srv_cfg *nk_srv_config_load_file(const char *path, const char *asset_dir, nk_error *err)
{
    if (!strcmp(path, "stdin") || !strcmp(path, "-")) {
        size_t got = 0;
        char *buf = read_all_stdin(&got);
        if (!buf || got == 0) {
            free(buf);
            nk_err_set(err, "empty config on stdin");
            return NULL;
        }
        nk_srv_cfg *cfg = nk_srv_config_parse(buf, got, NULL, asset_dir, err);
        free(buf);
        return cfg;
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
    if (sz < 0 || sz > 32 * 1024 * 1024) {
        fclose(f);
        nk_err_set(err, "config %s too large or unreadable", path);
        return NULL;
    }
    rewind(f);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        nk_err_set(err, "out of memory");
        return NULL;
    }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[got] = '\0';

    char dir[512] = { 0 };
    const char *sl = strrchr(path, '/');
    if (sl && (size_t)(sl - path) < sizeof(dir)) {
        memcpy(dir, path, (size_t)(sl - path));
        dir[sl - path] = '\0';
    }

    nk_srv_cfg *cfg = nk_srv_config_parse(buf, got, dir[0] ? dir : NULL, asset_dir, err);
    free(buf);
    return cfg;
}

void nk_srv_config_free(nk_srv_cfg *cfg)
{
    if (!cfg)
        return;
    nk_srv_chain_stop_probes(cfg);
    for (size_t i = 0; i < cfg->ninbounds; i++) {
        nk_srv_tls_ctx_free(cfg->inbounds[i].tls_ctx);
        nk_srv_ech_ctx_free(cfg->inbounds[i].ech_ctx);
        nk_srv_reality_ctx_free(cfg->inbounds[i].reality_ctx);
        nk_srv_xhttp_hub_free(cfg->inbounds[i].xhttp_hub);
        nk_srv_hy2_ctx_free(cfg->inbounds[i].hy2_ctx);
        nk_venc_server_free(cfg->inbounds[i].venc);
        nk_srv_inbound_free_clients(&cfg->inbounds[i]);
    }
    for (size_t i = 0; i < cfg->noutbounds; i++)
        nk_srv_chain_free_outbound(&cfg->outbounds[i]);
    for (size_t i = 0; i < cfg->nbalancers; i++) {
        free(cfg->balancers[i].rtt_ms);
        if (cfg->balancers[i].lock_init)
            pthread_mutex_destroy(&cfg->balancers[i].lock);
    }
    nk_srv_stats_free(cfg->stats);
    nk_router_free(cfg->router);
    nk_arena_free(cfg->arena);
    free(cfg);
}
