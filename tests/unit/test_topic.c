#include "topic.h"
#include "test.h"

int main(void)
{
    static const struct {
        const char *pattern;
        const char *topic;
        bool        match;
    } cases[] = {
        { "a", "a", true }, { "a", "b", false }, { "a", "a.b", false }, { "a.b", "a", false }, { "a", "", false },
        { "+", "a", true }, { "+", "a.b", false }, { "+", "", false }, { "+.b", "a.b", true }, { "a.+", "a.b", true },
        { "a.+", "a", false }, { "a.+", "a.", false }, { "a.+.c", "a.b.c", true }, { "a.+.c", "a.b.d", false },
        { "a.+.c", "a.b.b.c", false }, { "+.+", "a.b", true }, { "+.+", "a", false },
        { "#", "a", true }, { "#", "a.b.c", true }, { "a.#", "a", true }, { "a.#", "a.b", true }, { "a.#", "a.b.c", true },
        { "a.#", "ab", false }, { "a.#", "b", false }, { "+.#", "a", true }, { "+.#", "a.b", true }, { "a.+.#", "a", false },
        { "a.+.#", "a.b", true },
        { "*", "a.b", true }, { "a.*", "a.b.c", true }, { "a.*", "a.", true }, { "a.*", "a", false }, { "*.c", "a.b.c", true },
        { "a*c", "abc", true }, { "a*c", "ac", true }, { "a*c", "ab", false }, { "*a*", "bab", true }, { "a*b*c", "a-b-b-c", true },
        { "a*b*c", "a-c-b", false }, { "a*a", "a", false }, { "a*ab", "aab", true }, { "a*bb", "abab", false },
        { "**", "a", true }, { "**", "", true }, { "*ab", "aab", true }, { "*.*", "a.b", true }, { "*.*", "ab", false },
        { "$sys.a", "$sys.a", true }, { "#", "$sys.a", false }, { "*", "$sys.a", false }, { "+.a", "$sys.a", false },
        { "$sys.#", "$sys.a", true }, { "$*", "$sys.a", true },
    };
    static const char *const valid[] = { "a", "+", "#", "a.+.b", "a.#", "*", "a*b", "+.+.#", "*.*" };
    static const char *const invalid[] = { "", "a+", "+a", "a.+b", "#.a", "a#", "a.#.b", "##", "++", "*+", "*#", "*.+", "+.*", "a*.#" };

    for (size_t i = 0; i < ARRAY_LEN(cases); i++) {
        char name[100];
        snprintf(name, sizeof(name), "%s ~ %s", cases[i].pattern, cases[i].topic);
        CHECK_CASE(topic_match(slice_str(cases[i].pattern), slice_str(cases[i].topic)) == cases[i].match, name);
    }
    for (size_t i = 0; i < ARRAY_LEN(valid); i++)
        CHECK_CASE(topic_pattern_valid(slice_str(valid[i])), valid[i]);
    for (size_t i = 0; i < ARRAY_LEN(invalid); i++)
        CHECK_CASE(!topic_pattern_valid(slice_str(invalid[i])), invalid[i]);
    CHECK(topic_has_wildcard(SLICE("a.+")) && !topic_has_wildcard(SLICE("a.b")));

    /* What would keep a matcher that backtracks busy for minutes. */
    char topic[256], pattern[256];
    memset(topic, 'a', 255);
    for (int stars = 1; stars <= 125; stars++) {
        memset(pattern, 'a', 251);
        for (int i = 0; i < stars; i++)
            pattern[i * 250 / stars] = '*';
        memcpy(pattern + 250, "b*", 3);
        for (int i = 0; i < 1000; i++)
            CHECK(!topic_match(slice_str(pattern), (slice_t){ topic, 255 }));
    }
    return 0;
}
