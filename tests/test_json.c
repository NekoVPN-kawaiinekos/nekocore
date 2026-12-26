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

    nk_arena_free(a);
    if (failures) {
        fprintf(stderr, "%d failures\n", failures);
        return 1;
    }
    printf("test_json ok\n");
    return 0;
}
