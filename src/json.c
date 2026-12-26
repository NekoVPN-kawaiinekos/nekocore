/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

#include <errno.h>
#include <limits.h>
#include <math.h>

typedef struct {
    const char *start;
    const char *p;
    const char *end;
    nk_arena *a;
    int depth;
    nk_error *err;
    int failed;
} json_parser;

static nk_json *parse_value(json_parser *jp);

static void jp_fail(json_parser *jp, const char *what)
{
    if (jp->failed)
        return;
    jp->failed = 1;
    nk_err_set(jp->err, "JSON: %s at offset %ld", what, (long)(jp->p - jp->start));
}

static void skip_ws(json_parser *jp)
{
    while (jp->p < jp->end) {
        char c = *jp->p;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            jp->p++;
        else
            break;
    }
}

static nk_json *json_new(json_parser *jp, nk_json_type t)
{
    nk_json *v = (nk_json *)nk_arena_calloc(jp->a, sizeof(*v));
    if (!v) {
        jp_fail(jp, "out of memory");
        return NULL;
    }
    v->type = t;
    return v;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static size_t utf8_put(char *out, unsigned cp)
{
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

static nk_json *parse_string(json_parser *jp)
{
    if (jp->p >= jp->end || *jp->p != '"') {
        jp_fail(jp, "expected string");
        return NULL;
    }
    jp->p++;
    const char *start = jp->p;
    int escapes = 0;
    while (jp->p < jp->end && *jp->p != '"') {
        if ((unsigned char)*jp->p < 0x20u) {
            jp_fail(jp, "unescaped control character");
            return NULL;
        }
        if (*jp->p == '\\') {
            escapes = 1;
            jp->p++;
            if (jp->p >= jp->end)
                break;
        }
        jp->p++;
    }
    if (jp->p >= jp->end) {
        jp_fail(jp, "unterminated string");
        return NULL;
    }
    size_t rawlen = (size_t)(jp->p - start);
    jp->p++; /* closing quote */

    nk_json *v = json_new(jp, NK_JSON_STRING);
    if (!v)
        return NULL;

    if (!escapes) {
        v->u.string.ptr = nk_arena_strndup(jp->a, start, rawlen);
        v->u.string.len = rawlen;
        if (!v->u.string.ptr) {
            jp_fail(jp, "out of memory");
            return NULL;
        }
        return v;
    }

    char *out = (char *)nk_arena_alloc(jp->a, rawlen + 1);
    if (!out) {
        jp_fail(jp, "out of memory");
        return NULL;
    }
    size_t o = 0;
    const char *s = start;
    const char *se = start + rawlen;
    while (s < se) {
        unsigned char c = (unsigned char)*s++;
        if (c != '\\') {
            out[o++] = (char)c;
            continue;
        }
        if (s >= se)
            break;
        char e = *s++;
        switch (e) {
        case '"': out[o++] = '"'; break;
        case '\\': out[o++] = '\\'; break;
        case '/': out[o++] = '/'; break;
        case 'b': out[o++] = '\b'; break;
        case 'f': out[o++] = '\f'; break;
        case 'n': out[o++] = '\n'; break;
        case 'r': out[o++] = '\r'; break;
        case 't': out[o++] = '\t'; break;
        case 'u': {
            if (se - s < 4) {
                jp_fail(jp, "short \\u escape");
                return NULL;
            }
            int h0 = hexval(s[0]), h1 = hexval(s[1]), h2 = hexval(s[2]), h3 = hexval(s[3]);
            if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) {
                jp_fail(jp, "bad \\u escape");
                return NULL;
            }
            unsigned cp = (unsigned)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
            s += 4;
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                if (se - s >= 6 && s[0] == '\\' && s[1] == 'u') {
                    int g0 = hexval(s[2]), g1 = hexval(s[3]), g2 = hexval(s[4]), g3 = hexval(s[5]);
                    if (g0 >= 0 && g1 >= 0 && g2 >= 0 && g3 >= 0) {
                        unsigned lo = (unsigned)((g0 << 12) | (g1 << 8) | (g2 << 4) | g3);
                        if (lo >= 0xDC00 && lo <= 0xDFFF) {
                            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                            s += 6;
                        } else {
                            jp_fail(jp, "unpaired surrogate");
                            return NULL;
                        }
                    } else {
                        jp_fail(jp, "bad \\u escape");
                        return NULL;
                    }
                } else {
                    jp_fail(jp, "unpaired surrogate");
                    return NULL;
                }
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                jp_fail(jp, "unpaired surrogate");
                return NULL;
            }
            o += utf8_put(out + o, cp);
            break;
        }
        default:
            jp_fail(jp, "bad escape");
            return NULL;
        }
    }
    out[o] = '\0';
    v->u.string.ptr = out;
    v->u.string.len = o;
    return v;
}

static nk_json *parse_number(json_parser *jp)
{
    const char *start = jp->p;
    while (jp->p < jp->end) {
        char c = *jp->p;
        if ((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E')
            jp->p++;
        else
            break;
    }
    size_t n = (size_t)(jp->p - start);
    if (n == 0 || n >= 64) {
        jp_fail(jp, "bad number");
        return NULL;
    }
    char tmp[64];
    memcpy(tmp, start, n);
    tmp[n] = '\0';
    char *endp = NULL;
    errno = 0;
    double d = strtod(tmp, &endp);
    if (!endp || *endp || !isfinite(d)) {
        jp_fail(jp, "bad number");
        return NULL;
    }
    nk_json *v = json_new(jp, NK_JSON_NUMBER);
    if (v)
        v->u.number = d;
    return v;
}

static nk_json *parse_array(json_parser *jp)
{
    jp->p++; /* [ */
    nk_json *v = json_new(jp, NK_JSON_ARRAY);
    if (!v)
        return NULL;
    size_t cap = 0;
    skip_ws(jp);
    if (jp->p < jp->end && *jp->p == ']') {
        jp->p++;
        return v;
    }
    for (;;) {
        nk_json *item = parse_value(jp);
        if (!item)
            return NULL;
        if (v->u.array.count == cap) {
            if (cap > SIZE_MAX / 2 / sizeof(nk_json *)) {
                jp_fail(jp, "out of memory");
                return NULL;
            }
            size_t ncap = cap ? cap * 2 : 4;
            nk_json **ni = (nk_json **)nk_arena_alloc(jp->a, ncap * sizeof(*ni));
            if (!ni) {
                jp_fail(jp, "out of memory");
                return NULL;
            }
            if (cap)
                memcpy(ni, v->u.array.items, cap * sizeof(*ni));
            v->u.array.items = ni;
            cap = ncap;
        }
        v->u.array.items[v->u.array.count++] = item;
        skip_ws(jp);
        if (jp->p >= jp->end) {
            jp_fail(jp, "unterminated array");
            return NULL;
        }
        if (*jp->p == ',') {
            jp->p++;
            skip_ws(jp);
            continue;
        }
        if (*jp->p == ']') {
            jp->p++;
            return v;
        }
        jp_fail(jp, "expected , or ]");
        return NULL;
    }
}

static nk_json *parse_object(json_parser *jp)
{
    jp->p++; /* { */
    nk_json *v = json_new(jp, NK_JSON_OBJECT);
    if (!v)
        return NULL;
    size_t cap = 0;
    skip_ws(jp);
    if (jp->p < jp->end && *jp->p == '}') {
        jp->p++;
        return v;
    }
    for (;;) {
        skip_ws(jp);
        nk_json *key = parse_string(jp);
        if (!key)
            return NULL;
        skip_ws(jp);
        if (jp->p >= jp->end || *jp->p != ':') {
            jp_fail(jp, "expected :");
            return NULL;
        }
        jp->p++;
        skip_ws(jp);
        nk_json *val = parse_value(jp);
        if (!val)
            return NULL;
        if (v->u.object.count == cap) {
            if (cap > SIZE_MAX / 2 / sizeof(nk_json *)) {
                jp_fail(jp, "out of memory");
                return NULL;
            }
            size_t ncap = cap ? cap * 2 : 4;
            nk_json **nk = (nk_json **)nk_arena_alloc(jp->a, ncap * sizeof(*nk));
            nk_json **nv = (nk_json **)nk_arena_alloc(jp->a, ncap * sizeof(*nv));
            if (!nk || !nv) {
                jp_fail(jp, "out of memory");
                return NULL;
            }
            if (cap) {
                memcpy(nk, v->u.object.keys, cap * sizeof(*nk));
                memcpy(nv, v->u.object.values, cap * sizeof(*nv));
            }
            v->u.object.keys = nk;
            v->u.object.values = nv;
            cap = ncap;
        }
        v->u.object.keys[v->u.object.count] = key;
        v->u.object.values[v->u.object.count] = val;
        v->u.object.count++;
        skip_ws(jp);
        if (jp->p >= jp->end) {
            jp_fail(jp, "unterminated object");
            return NULL;
        }
        if (*jp->p == ',') {
            jp->p++;
            continue;
        }
        if (*jp->p == '}') {
            jp->p++;
            return v;
        }
        jp_fail(jp, "expected , or }");
        return NULL;
    }
}

static nk_json *parse_value(json_parser *jp)
{
    if (jp->failed)
        return NULL;
    if (++jp->depth > 100) {
        jp_fail(jp, "nesting too deep");
        return NULL;
    }
    skip_ws(jp);
    nk_json *v = NULL;
    if (jp->p >= jp->end) {
        jp_fail(jp, "unexpected end");
    } else if (*jp->p == '{') {
        v = parse_object(jp);
    } else if (*jp->p == '[') {
        v = parse_array(jp);
    } else if (*jp->p == '"') {
        v = parse_string(jp);
    } else if (*jp->p == 't' && jp->end - jp->p >= 4 && !memcmp(jp->p, "true", 4)) {
        jp->p += 4;
        v = json_new(jp, NK_JSON_BOOL);
        if (v)
            v->u.boolean = 1;
    } else if (*jp->p == 'f' && jp->end - jp->p >= 5 && !memcmp(jp->p, "false", 5)) {
        jp->p += 5;
        v = json_new(jp, NK_JSON_BOOL);
        if (v)
            v->u.boolean = 0;
    } else if (*jp->p == 'n' && jp->end - jp->p >= 4 && !memcmp(jp->p, "null", 4)) {
        jp->p += 4;
        v = json_new(jp, NK_JSON_NULL);
    } else if (*jp->p == '-' || (*jp->p >= '0' && *jp->p <= '9')) {
        v = parse_number(jp);
    } else {
        jp_fail(jp, "unexpected character");
    }
    jp->depth--;
    return v;
}

nk_json *nk_json_parse(nk_arena *a, const char *data, size_t len, size_t *consumed, nk_error *err)
{
    json_parser jp;
    jp.start = data;
    jp.p = data;
    jp.end = data + len;
    jp.a = a;
    jp.depth = 0;
    jp.err = err;
    jp.failed = 0;
    nk_json *root = parse_value(&jp);
    if (!root || jp.failed)
        return NULL;
    if (consumed)
        *consumed = (size_t)(jp.p - data);
    return root;
}

const nk_json *nk_json_get(const nk_json *obj, const char *key)
{
    if (!obj || obj->type != NK_JSON_OBJECT || !key)
        return NULL;
    size_t klen = strlen(key);
    for (size_t i = obj->u.object.count; i-- > 0;) {
        const nk_json *k = obj->u.object.keys[i];
        if (k->u.string.len == klen && !memcmp(k->u.string.ptr, key, klen))
            return obj->u.object.values[i];
    }
    return NULL;
}

const nk_json *nk_json_at(const nk_json *arr, size_t idx)
{
    if (!arr || arr->type != NK_JSON_ARRAY || idx >= arr->u.array.count)
        return NULL;
    return arr->u.array.items[idx];
}

const char *nk_json_string(const nk_json *v, size_t *len)
{
    if (!v || v->type != NK_JSON_STRING)
        return NULL;
    if (len)
        *len = v->u.string.len;
    return v->u.string.ptr;
}

int nk_json_int(const nk_json *v, int def)
{
    if (!v)
        return def;
    if (v->type == NK_JSON_NUMBER) {
        if (!isfinite(v->u.number) || v->u.number < (double)INT_MIN || v->u.number > (double)INT_MAX)
            return def;
        return (int)v->u.number;
    }
    if (v->type == NK_JSON_STRING) {
        char tmp[32];
        size_t n = v->u.string.len;
        if (n == 0 || n >= sizeof(tmp) || memchr(v->u.string.ptr, '\0', n))
            return def;
        memcpy(tmp, v->u.string.ptr, n);
        tmp[n] = '\0';
        char *end = NULL;
        errno = 0;
        long l = strtol(tmp, &end, 10);
        if (errno == 0 && end == tmp + n && l >= INT_MIN && l <= INT_MAX)
            return (int)l;
    }
    return def;
}

int nk_json_bool(const nk_json *v, int def)
{
    if (!v)
        return def;
    if (v->type == NK_JSON_BOOL)
        return v->u.boolean;
    return def;
}
