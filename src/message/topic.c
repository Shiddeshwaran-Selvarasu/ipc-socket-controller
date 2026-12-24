/**
 ******************************************************************************
 * @file    topic.c
 * @brief   Topic pattern matching.
 ******************************************************************************
 */

#include "topic.h"

bool topic_has_wildcard(slice_t topic)
{
    for (size_t i = 0; i < topic.n; i++) {
        if (topic.p[i] == '*' || topic.p[i] == '+' || topic.p[i] == '#')
            return true;
    }
    return false;
}

bool topic_pattern_valid(slice_t pattern)
{
    if (pattern.n == 0)
        return false;

    bool star = memchr(pattern.p, '*', pattern.n) != NULL;
    for (size_t i = 0; i < pattern.n; i++) {
        char c = pattern.p[i];
        if (c != '+' && c != '#')
            continue;

        /* Both stand for whole levels, and '#' only makes sense at the end. */
        bool starts_level = i == 0 || pattern.p[i - 1] == '.';
        bool last = i + 1 == pattern.n;
        if (star || !starts_level || !(last || (c == '+' && pattern.p[i + 1] == '.')))
            return false;
    }
    return true;
}

static bool match_levels(slice_t pattern, slice_t topic)
{
    const char *p = pattern.p, *p_end = p + pattern.n;
    const char *t = topic.p, *t_end = t + topic.n;

    for (; p < p_end; p++) {
        if (*p == '#')
            return true;
        if (*p == '+') {
            const char *level = t;
            while (t < t_end && *t != '.')
                t++;
            if (t == level)
                return false;
        } else if (t < t_end && *p == *t) {
            t++;
        } else {
            return t == t_end && p_end - p == 2 && p[0] == '.' && p[1] == '#'; /* "sensor.#" covers "sensor" */
        }
    }
    return t == t_end;
}

/* The pieces between the stars have to appear in this order. */
static bool match_text(slice_t pattern, slice_t topic, const char *star)
{
    const char *p_end = pattern.p + pattern.n;
    const char *t = topic.p, *t_end = t + topic.n;
    size_t head = (size_t)(star - pattern.p);

    if (topic.n < head || memcmp(t, pattern.p, head) != 0)
        return false;
    t += head;

    for (;;) {
        const char *piece = star + 1;
        const char *next = memchr(piece, '*', (size_t)(p_end - piece));
        size_t len = (size_t)((next ? next : p_end) - piece);

        if (!next)
            return (size_t)(t_end - t) >= len && memcmp(t_end - len, piece, len) == 0;
        t = memmem(t, (size_t)(t_end - t), piece, len);
        if (!t)
            return false;
        t += len;
        star = next;
    }
}

/* A client chooses the pattern and the topic, so this must not have a slow case.
 * It takes time in proportion to their length, because the two kinds of wildcards
 * do not mix. */
bool topic_match(slice_t pattern, slice_t topic)
{
    /* "$" topics belong to the broker. A bare "*" or "#" must not pick them up. */
    if (topic.n && *topic.p == '$' && !(pattern.n && *pattern.p == '$'))
        return false;

    const char *star = pattern.n ? memchr(pattern.p, '*', pattern.n) : NULL;
    return star ? match_text(pattern, topic, star) : match_levels(pattern, topic);
}
