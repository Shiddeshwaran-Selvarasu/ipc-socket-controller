#include "json.h"
#include "test.h"

static void test_validation(void)
{
    static const char *const good[] = {
        "{}", "[]", " { } ", "0", "-0", "-1.5e+10", "1E5", "0.1", "\"\"", "true", "false", "null",
        "[1,2,3]", "{\"a\":1,\"b\":[{}]}", "\t\r\n[ 1 , 2 ]\n", "\"\\\"\\\\\\/\\b\\f\\n\\r\\t\\u00Ff\"",
        "\"caf\xc3\xa9 \xe2\x82\xac \xf0\x9f\x8e\x89\"", "\"0123456789abcdef0123456789\"", "{\"\":0}", "\"\x7f\"",
    };
    static const char *const bad[] = {
        "", " ", "{", "}", "[", "]", "{]", "[}", "[1,]", "[,1]", "[1 2]", "{\"a\"}", "{\"a\":}", "{\"a\":1,}",
        "{a:1}", "{1:1}", "{\"a\" 1}", "01", "-", "+1", "1.", ".1", "1e", "1e+", "0x1", "NaN", "Infinity", "tru",
        "True", "nul", "\"", "\"a", "\"\\\"", "\"\\x\"", "\"\\u12\"", "\"\\u12G4\"", "\"\n\"", "\"\t\"", "'a'",
        "1 2", "{} {}", "[1]]", "\"\xff\"", "\"\xc0\x80\"", "\"\xc3\"", "\"\xe0\x80\x80\"", "\"\xed\xa0\x80\"",
        "\"\xf4\x90\x80\x80\"", "\"abcdefgh\x01ijklmnop\"", "\"abcdefg\"h\"", "//", "/**/1",
    };

    for (size_t i = 0; i < ARRAY_LEN(good); i++)
        CHECK_CASE(json_valid(slice_str(good[i])), good[i]);
    for (size_t i = 0; i < ARRAY_LEN(bad); i++)
        CHECK_CASE(!json_valid(slice_str(bad[i])), bad[i]);

    /* A NUL inside the text is an error, not the end of it. */
    CHECK(!json_valid((slice_t){ "1\0", 2 }));
    CHECK(!json_valid((slice_t){ "\"a\0b\"", 5 }));
}

/* Every special byte at every offset of the eight-byte fast path. */
static void test_string_scanning(void)
{
    char text[40];

    for (size_t at = 1; at < 30; at++) {
        for (int byte = 0; byte < 256; byte++) {
            memset(text, 'x', sizeof(text));
            text[0] = '"';
            text[31] = '"';
            text[at] = (char)byte;
            bool valid = json_valid((slice_t){ text, 32 });
            bool expected = byte >= 0x20 && byte < 0x80 && byte != '"' && byte != '\\';
            CHECK(valid == expected);
        }
    }
}

static void test_depth(void)
{
    char text[400];

    for (size_t depth = 1; depth < 200; depth++) {
        memset(text, '[', depth);
        memset(text + depth, ']', depth);
        CHECK(json_valid((slice_t){ text, depth * 2 }) == (depth <= JSON_MAX_DEPTH + 1));
    }
}

static void test_iteration(void)
{
    json_iter_t it;
    slice_t key, value;

    CHECK(json_iter_init(&it, SLICE(" {\"a\" : [1, {}] , \"b\":\"x\" } ")) && it.object);
    CHECK(json_iter_next(&it, &key, &value) == 1 && slice_is(key, "a") && slice_is(value, "[1, {}]"));
    CHECK(json_iter_next(&it, &key, &value) == 1 && slice_is(key, "b") && slice_is(value, "\"x\""));
    CHECK(json_iter_next(&it, &key, &value) == 0);

    CHECK(json_iter_init(&it, SLICE("[]")) && !it.object && json_iter_next(&it, &key, &value) == 0);
    CHECK(json_iter_init(&it, SLICE("[1,]")) && json_iter_next(&it, &key, &value) == 1);
    CHECK(json_iter_next(&it, &key, &value) == -1);
    CHECK(json_iter_init(&it, SLICE("{} x")) && json_iter_next(&it, &key, &value) == -1);
    CHECK(!json_iter_init(&it, SLICE("1")) && !json_iter_init(&it, SLICE("")));

    CHECK(json_get(SLICE("{\"x\":{\"k\":1},\"k\":2}"), "k", &value) && slice_is(value, "2"));
    CHECK(!json_get(SLICE("{\"x\":\"k\"}"), "k", &value) && !json_get(SLICE("[\"k\"]"), "k", &value));
    CHECK(json_plain_string(SLICE("\"ab\""), &value) && slice_is(value, "ab"));
    CHECK(!json_plain_string(SLICE("\"a\\n\""), &value) && !json_plain_string(SLICE("5"), &value));
}

static void test_strings(void)
{
    buf_t b = { 0 };

    CHECK(json_unescape(SLICE("\"a\\\"\\\\\\/\\n\\u0041\\u00e9\\u20ac\\ud83c\\udf89\""), &b));
    CHECK(slice_is(buf_slice(&b), "a\"\\/\nA\xc3\xa9\xe2\x82\xac\xf0\x9f\x8e\x89"));
    b.len = 0;
    CHECK(json_unescape(SLICE("\"\\ud83c \\udf89\\ud83c\""), &b)); /* halves on their own */
    CHECK(slice_is(buf_slice(&b), "\xef\xbf\xbd \xef\xbf\xbd\xef\xbf\xbd"));
    CHECK(!json_unescape(SLICE("\"a"), &b) && !json_unescape(SLICE("5"), &b) && !json_unescape(SLICE("\"a\"b\""), &b));

    /* Whatever json_quote() writes reads back as the same text. */
    char all[256];
    for (int i = 0; i < 128; i++)
        all[i] = (char)i;
    buf_t quoted = { 0 };
    b.len = 0;
    json_quote(&quoted, (slice_t){ all, 128 });
    CHECK(json_valid(buf_slice(&quoted)) && json_unescape(buf_slice(&quoted), &b));
    CHECK(slice_eq(buf_slice(&b), (slice_t){ all, 128 }));
    buf_free(&quoted);
    buf_free(&b);
}

int main(void)
{
    test_validation();
    test_string_scanning();
    test_depth();
    test_iteration();
    test_strings();
    return 0;
}
