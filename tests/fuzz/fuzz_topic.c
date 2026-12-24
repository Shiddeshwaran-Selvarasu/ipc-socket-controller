/* The matcher against a simple recursive version of the same rules. */

#include <stdlib.h>

#include "topic.h"

static bool simple(slice_t p, slice_t t)
{
    if (p.n == 0)
        return t.n == 0;
    if (*p.p == '#')
        return true;

    slice_t p1 = { p.p + 1, p.n - 1 };
    if (*p.p == '*') {
        for (size_t i = 0; i <= t.n; i++) {
            if (simple(p1, (slice_t){ t.p + i, t.n - i }))
                return true;
        }
        return false;
    }
    if (*p.p == '+') {
        size_t level = 0;
        while (level < t.n && t.p[level] != '.')
            level++;
        return level > 0 && simple(p1, (slice_t){ t.p + level, t.n - level });
    }
    if (t.n == 0)
        return p.n == 2 && p.p[0] == '.' && p.p[1] == '#';
    return *p.p == *t.p && simple(p1, (slice_t){ t.p + 1, t.n - 1 });
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char alphabet[] = "ab.*+#$";
    char text[40];

    if (size < 2 || size > sizeof(text))
        return 0;
    for (size_t i = 1; i < size; i++)
        text[i] = alphabet[data[i] % (sizeof(alphabet) - 1)];

    size_t split = 1 + data[0] % size;
    slice_t pattern = { text + 1, split - 1 }, topic = { text + split, size - split };
    int stars = 0;
    for (size_t i = 0; i < pattern.n; i++)
        stars += pattern.p[i] == '*';
    if (stars > 4 || !topic_pattern_valid(pattern)) /* the simple version is exponential */
        return 0;
    bool hidden = topic.n && *topic.p == '$' && *pattern.p != '$';
    if (topic_match(pattern, topic) != (!hidden && simple(pattern, topic)))
        abort();
    return 0;
}
