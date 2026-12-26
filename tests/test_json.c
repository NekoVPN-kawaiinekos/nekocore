/* SPDX-License-Identifier: MPL-2.0 */
#include "nk_internal.h"

static int failures;

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

int main(void)
{
    nk_arena *a = nk_arena_new(4096);
    nk_error err;
    memset(&err, 0, sizeof(err));
    const char *src = "{\"a\": 1, \"b\": [true, false, null, \"x\\ny\"], "
                      "\"c\": {\"d\": \"\\u65e5\\u672c\"}, \"n\": 12.5}";
    nk_json *j = nk_json_parse(a, src, strlen(src), NULL, &err);
    CHECK(j != NULL);
    CHECK(j && j->type == NK_JSON_OBJECT);
    CHECK(nk_json_int(nk_json_get(j, "a"), 0) == 1);
    const nk_json *b = nk_json_get(j, "b");
    CHECK(b && b->type == NK_JSON_ARRAY && b->u.array.count == 4);
    CHECK(nk_json_bool(nk_json_at(b, 0), 0) == 1);
    CHECK(nk_json_bool(nk_json_at(b, 1), 1) == 0);
    CHECK(nk_json_at(b, 2)->type == NK_JSON_NULL);
    size_t len = 0;
    const char *s = nk_json_string(nk_json_at(b, 3), &len);
    CHECK(s && len == 3 && !memcmp(s, "x\ny", 3));
    const char *c = nk_json_string(nk_json_get(nk_json_get(j, "c"), "d"), &len);
    CHECK(c && len == 6 && !memcmp(c, "\xe6\x97\xa5\xe6\x9c\xac", 6));
    CHECK(nk_json_get(j, "n")->type == NK_JSON_NUMBER);

    /* malformed input must fail cleanly */
    nk_error err2;
    memset(&err2, 0, sizeof(err2));
    CHECK(nk_json_parse(a, "{\"a\": [1,}", 10, NULL, &err2) == NULL);

    /* raw control characters inside strings must be rejected (RFC 8259) */
    CHECK(nk_json_parse(a, "\"a\nb\"", 5, NULL, &err2) == NULL);
    CHECK(nk_json_parse(a, "\"a\x01b\"", 5, NULL, &err2) == NULL);

    /* unpaired UTF-16 surrogates rejected; valid surrogate pair decoded */
    CHECK(nk_json_parse(a, "\"\\uD800\"", 8, NULL, &err2) == NULL);
    CHECK(nk_json_parse(a, "\"\\uDC00\"", 8, NULL, &err2) == NULL);
    CHECK(nk_json_parse(a, "\"\\uD800\\u0041\"", 14, NULL, &err2) == NULL);
    {
        nk_json *emoji = nk_json_parse(a, "\"\\uD83D\\uDE00\"", 14, NULL, &err2);
        CHECK(emoji != NULL);
        if (emoji) {
            size_t elen = 0;
            const char *es = nk_json_string(emoji, &elen);
            CHECK(es && elen == 4 && !memcmp(es, "\xf0\x9f\x98\x80", 4));
        }
    }

    /* non-finite numbers rejected */
    CHECK(nk_json_parse(a, "1e1000", 6, NULL, &err2) == NULL);

    /* duplicate object keys: last key wins */
    {
        const char *dup = "{\"a\": 1, \"a\": 2}";
        nk_json *dj = nk_json_parse(a, dup, strlen(dup), NULL, &err2);
        CHECK(dj != NULL && nk_json_int(nk_json_get(dj, "a"), 0) == 2);
    }

    /* deep nesting rejected cleanly (limit is 100) */
    {
        char deep[220];
        memset(deep, '[', 105);
        memset(deep + 105, ']', 105);
        deep[210] = '\0';
        CHECK(nk_json_parse(a, deep, 210, NULL, &err2) == NULL);
    }

    /* strict integer parsing */
    {
        const char *ns = "{\"ok\":\"42\",\"bad\":\"42x\",\"empty\":\"\",\"big\":\"999999999999\"}";
        nk_json *nj = nk_json_parse(a, ns, strlen(ns), NULL, &err2);
        CHECK(nj != NULL);
        if (nj) {
            CHECK(nk_json_int(nk_json_get(nj, "ok"), -1) == 42);
            CHECK(nk_json_int(nk_json_get(nj, "bad"), -1) == -1);
            CHECK(nk_json_int(nk_json_get(nj, "empty"), -1) == -1);
            CHECK(nk_json_int(nk_json_get(nj, "big"), -1) == -1);
        }
    }

    nk_arena_free(a);
    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    printf("test_json ok\n");
    return 0;
}
