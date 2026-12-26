/* SPDX-License-Identifier: MPL-2.0 */
#include "server.h"

#include <errno.h>
#include <strings.h>

/* Parses Xray-compatible server JSON into nk_srv_cfg. */

static const char *jstr(const nk_json *obj, const char *key)
{
    return nk_json_string(nk_json_get(obj, key), NULL);
}

static char *jstr_dup(nk_arena *a, const nk_json *obj, const char *key)
{
    const char *s = jstr(obj, key);
    return s && *s ? nk_arena_strdup(a, s) : NULL;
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

static int parse_inbound(nk_arena *a, const nk_json *ji, nk_srv_inbound *inb, nk_error *err)
{
    memset(inb, 0, sizeof(*inb));
    inb->listen_fd = -1;

    const char *proto = jstr(ji, "protocol");
    if (!proto || strcasecmp(proto, "vless") != 0)
        return 1; /* skip non-vless inbounds (e.g. api/dokodemo) */

    inb->tag = jstr_dup(a, ji, "tag");
    if (!inb->tag)
        inb->tag = nk_arena_strdup(a, "vless-in");
    inb->listen = jstr_dup(a, ji, "listen");
    if (!inb->listen)
        inb->listen = nk_arena_strdup(a, "0.0.0.0");
    inb->port = nk_json_int(nk_json_get(ji, "port"), 0);
    if (inb->port <= 0 || inb->port > 65535) {
        nk_err_set(err, "inbound '%s': invalid port %d", inb->tag, inb->port);
        return -1;
    }

    const nk_json *settings = nk_json_get(ji, "settings");
    const nk_json *clients = nk_json_get(settings, "clients");
    if (!clients || clients->type != NK_JSON_ARRAY || clients->u.array.count == 0) {
        nk_err_set(err, "inbound '%s': settings.clients is empty", inb->tag);
        return -1;
    }
    inb->clients = (nk_srv_client *)nk_arena_calloc(a, clients->u.array.count * sizeof(nk_srv_client));
    if (!inb->clients) {
        nk_err_set(err, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < clients->u.array.count; i++) {
        const nk_json *jc = nk_json_at(clients, i);
        const char *id = jstr(jc, "id");
        if (!id || nk_uuid_parse(id, inb->clients[inb->nclients].uuid) != 0) {
            nk_err_set(err, "inbound '%s': invalid client uuid #%zu", inb->tag, i);
            return -1;
        }
        inb->clients[inb->nclients].email = jstr_dup(a, jc, "email");
        inb->nclients++;
    }

    const nk_json *ss = nk_json_get(ji, "streamSettings");
    const char *net = jstr(ss, "network");
    inb->network = parse_network(net);
    if (inb->network < 0) {
        nk_err_set(err, "inbound '%s': unsupported network '%s'", inb->tag, net ? net : "");
        return -1;
    }

    /* Transport settings */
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

    /* Security settings */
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
            return -1;
        }
    } else if (!strcasecmp(sec, "reality")) {
        inb->security = NK_SEC_REALITY;
        const nk_json *rs = nk_json_get(ss, "realitySettings");
        if (!rs) {
            nk_err_set(err, "inbound '%s': missing realitySettings", inb->tag);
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
                return -1;
            }
            for (size_t i = 0; i < sids->u.array.count; i++) {
                const char *sh = nk_json_string(nk_json_at(sids, i), NULL);
                if (parse_hex_shortid(sh, &inb->short_ids[inb->nshort_ids]) != 0) {
                    nk_err_set(err, "inbound '%s': invalid reality shortId '%s'", inb->tag,
                               sh ? sh : "");
                    return -1;
                }
                inb->nshort_ids++;
            }
        }
    } else {
        nk_err_set(err, "inbound '%s': unsupported security '%s'", inb->tag, sec);
        return -1;
    }

    return 0;
}

static void parse_server_routing(nk_arena *a, const nk_json *root, nk_profile *p)
{
    p->default_action = NK_ROUTE_DIRECT;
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
        if (fin && (!strcasecmp(fin, "block") || !strcasecmp(fin, "reject")))
            p->default_action = NK_ROUTE_BLOCK;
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
            nk_route_rule_spec sp;
            memset(&sp, 0, sizeof(sp));
            sp.action = NK_ROUTE_DIRECT;
            const char *act = jstr(jr, "action");
            const char *ob = jstr(jr, "outboundTag");
            if (!ob)
                ob = jstr(jr, "outbound");
            if (act && (!strcasecmp(act, "reject") || !strcasecmp(act, "block")))
                sp.action = NK_ROUTE_BLOCK;
            else if (ob && (!strcasecmp(ob, "block") || !strcasecmp(ob, "blackhole") ||
                            !strcasecmp(ob, "reject")))
                sp.action = NK_ROUTE_BLOCK;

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
    cfg->max_conns = 1024;
    cfg->idle_timeout_ms = 60000;
    cfg->handshake_timeout_ms = 10000;

    const nk_json *inbounds = nk_json_get(root, "inbounds");
    if (!inbounds || inbounds->type != NK_JSON_ARRAY || inbounds->u.array.count == 0) {
        nk_err_set(err, "config has no inbounds");
        nk_srv_config_free(cfg);
        return NULL;
    }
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
    if (cfg->ninbounds == 0) {
        nk_err_set(err, "config has no supported VLESS inbounds");
        nk_srv_config_free(cfg);
        return NULL;
    }

    if (config_dir && *config_dir)
        cfg->route_prof.config_dir = nk_arena_strdup(a, config_dir);
    parse_server_routing(a, root, &cfg->route_prof);
    if (cfg->route_prof.nroute_rules > 0) {
        char rerr[256] = { 0 };
        cfg->router = nk_router_build(&cfg->route_prof, asset_dir, rerr, sizeof(rerr));
        if (!cfg->router) {
            nk_err_set(err, "routing: %s", rerr);
            nk_srv_config_free(cfg);
            return NULL;
        }
    }

    return cfg;
}

nk_srv_cfg *nk_srv_config_load_file(const char *path, const char *asset_dir, nk_error *err)
{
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
    if (sz < 0 || sz > 4 * 1024 * 1024) {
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
    for (size_t i = 0; i < cfg->ninbounds; i++) {
        nk_srv_tls_ctx_free(cfg->inbounds[i].tls_ctx);
        nk_srv_reality_ctx_free(cfg->inbounds[i].reality_ctx);
        nk_srv_xhttp_hub_free(cfg->inbounds[i].xhttp_hub);
    }
    nk_router_free(cfg->router);
    nk_arena_free(cfg->arena);
    free(cfg);
}
