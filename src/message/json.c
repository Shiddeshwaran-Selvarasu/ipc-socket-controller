/**
 ******************************************************************************
 * @file    json.c
 * @brief   Strict JSON scanner.
 ******************************************************************************
 */

#include "json.h"

static const char *skip_space(const char *p, const char *end)
{
    while (p < end && (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t'))
        p++;
    return p;
}

static bool is_digit(char c)
{
    return c >= '0' && c <= '9';
}

static int hex_value(char c)
{
    if (is_digit(c))
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Value of four hex digits, or -1. */
static int hex4(const char *p, const char *end)
{
    if (end - p < 4)
        return -1;

    int v = 0;
    for (int i = 0; i < 4; i++) {
        int digit = hex_value(p[i]);
        if (digit < 0)
            return -1;
        v = v * 16 + digit;
    }
    return v;
}

/* Length of the UTF-8 sequence at p, or 0 if it is not a valid one. Bad text is
 * refused here because it would crash the decoders of many receivers. */
static size_t utf8_length(const char *text, const char *end)
{
    const unsigned char *p = (const unsigned char *)text;
    size_t left = (size_t)(end - text);
    size_t n = p[0] >= 0xF0 ? 4 : p[0] >= 0xE0 ? 3 : 2;

    if (p[0] < 0xC2 || p[0] > 0xF4 || left < n)
        return 0;
    for (size_t i = 1; i < n; i++) {
        if ((p[i] & 0xC0) != 0x80)
            return 0;
    }
    if ((p[0] == 0xE0 && p[1] < 0xA0) || /* overlong */
        (p[0] == 0xED && p[1] > 0x9F) || /* surrogate half */
        (p[0] == 0xF0 && p[1] < 0x90) || /* overlong */
        (p[0] == 0xF4 && p[1] > 0x8F))   /* above U+10FFFF */
        return 0;
    return n;
}

/* Steps over plain ASCII eight bytes at a time. It may stop early, but never
 * passes a quote, a backslash, a control character or a non-ASCII byte. */
static const char *skip_plain(const char *p, const char *end)
{
    const uint64_t ones = 0x0101010101010101ULL;
    const uint64_t highs = 0x8080808080808080ULL;

    while (end - p >= 8) {
        uint64_t w;
        memcpy(&w, p, sizeof(w));
        uint64_t quote = w ^ (ones * '"');
        uint64_t slash = w ^ (ones * '\\');
        if ((w | (w - ones * 0x20) | (quote - ones) | (slash - ones)) & highs)
            break;
        p += 8;
    }
    return p;
}

/* All skip functions return the position after the value, or NULL. */
static const char *skip_string(const char *p, const char *end)
{
    p++;
    for (;;) {
        p = skip_plain(p, end);
        if (p == end)
            return NULL;

        unsigned char c = (unsigned char)*p;
        if (c == '"')
            return p + 1;
        if (c < 0x20)
            return NULL;

        if (c == '\\') {
            if (++p == end)
                return NULL;
            if (*p == 'u') {
                if (hex4(p + 1, end) < 0)
                    return NULL;
                p += 5;
            } else if (strchr("\"\\/bfnrt", *p) && *p) {
                p++;
            } else {
                return NULL;
            }
        } else if (c >= 0x80) {
            size_t n = utf8_length(p, end);
            if (n == 0)
                return NULL;
            p += n;
        } else {
            p++;
        }
    }
}

static const char *skip_digits(const char *p, const char *end)
{
    if (p == end || !is_digit(*p))
        return NULL;
    while (p < end && is_digit(*p))
        p++;
    return p;
}

static const char *skip_number(const char *p, const char *end)
{
    if (p < end && *p == '-')
        p++;
    if (p < end && *p == '0')
        p++;
    else if (!(p = skip_digits(p, end)))
        return NULL;

    if (p < end && *p == '.' && !(p = skip_digits(p + 1, end)))
        return NULL;

    if (p < end && (*p == 'e' || *p == 'E')) {
        p++;
        if (p < end && (*p == '+' || *p == '-'))
            p++;
        p = skip_digits(p, end);
    }
    return p;
}

static const char *skip_literal(const char *p, const char *end, slice_t word)
{
    if ((size_t)(end - p) < word.n || memcmp(p, word.p, word.n) != 0)
        return NULL;
    return p + word.n;
}

static const char *skip_value(const char *p, const char *end, int depth);

static const char *skip_container(const char *p, const char *end, int depth)
{
    bool object = *p == '{';
    char close = object ? '}' : ']';

    p = skip_space(p + 1, end);
    if (p < end && *p == close)
        return p + 1;

    while (p < end) {
        if (object) {
            if (*p != '"' || !(p = skip_string(p, end)))
                return NULL;
            p = skip_space(p, end);
            if (p == end || *p != ':')
                return NULL;
            p = skip_space(p + 1, end);
        }

        if (!(p = skip_value(p, end, depth + 1)))
            return NULL;
        p = skip_space(p, end);
        if (p == end)
            return NULL;
        if (*p == close)
            return p + 1;
        if (*p != ',')
            return NULL;
        p = skip_space(p + 1, end);
    }
    return NULL;
}

static const char *skip_value(const char *p, const char *end, int depth)
{
    if (p == end || depth > JSON_MAX_DEPTH)
        return NULL;

    switch (*p) {
    case '"':
        return skip_string(p, end);
    case '{':
    case '[':
        return skip_container(p, end, depth);
    case 't':
        return skip_literal(p, end, SLICE("true"));
    case 'f':
        return skip_literal(p, end, SLICE("false"));
    case 'n':
        return skip_literal(p, end, SLICE("null"));
    default:
        return skip_number(p, end);
    }
}

bool json_iter_init(json_iter_t *it, slice_t text)
{
    it->end = text.p + text.n;
    it->p = skip_space(text.p, it->end);
    it->started = false;
    if (it->p == it->end || (*it->p != '{' && *it->p != '['))
        return false;
    it->object = *it->p == '{';
    it->p++;
    return true;
}

int json_iter_next(json_iter_t *it, slice_t *key, slice_t *value)
{
    const char *p = skip_space(it->p, it->end);
    char close = it->object ? '}' : ']';

    if (p == it->end)
        return -1;
    if (*p == close) {
        it->p = skip_space(p + 1, it->end);
        return it->p == it->end ? 0 : -1;
    }
    if (it->started) {
        if (*p != ',')
            return -1;
        p = skip_space(p + 1, it->end);
    }
    it->started = true;

    if (it->object) {
        if (p == it->end || *p != '"')
            return -1;
        const char *after = skip_string(p, it->end);
        if (!after)
            return -1;
        *key = (slice_t){ p + 1, (size_t)(after - p) - 2 };
        p = skip_space(after, it->end);
        if (p == it->end || *p != ':')
            return -1;
        p = skip_space(p + 1, it->end);
    }

    const char *after = skip_value(p, it->end, 1);
    if (!after)
        return -1;
    *value = (slice_t){ p, (size_t)(after - p) };
    it->p = after;
    return 1;
}

bool json_valid(slice_t text)
{
    const char *end = text.p + text.n;
    const char *p = skip_value(skip_space(text.p, end), end, 0);
    return p && skip_space(p, end) == end;
}

bool json_get(slice_t object, const char *key, slice_t *value)
{
    json_iter_t it;
    slice_t k, v;

    if (!json_iter_init(&it, object) || !it.object)
        return false;
    while (json_iter_next(&it, &k, &v) > 0) {
        if (slice_is(k, key)) {
            *value = v;
            return true;
        }
    }
    return false;
}

bool json_plain_string(slice_t value, slice_t *text)
{
    if (value.n < 2 || value.p[0] != '"' || memchr(value.p, '\\', value.n))
        return false;
    *text = (slice_t){ value.p + 1, value.n - 2 };
    return true;
}

static void add_utf8(buf_t *out, uint32_t cp)
{
    unsigned char u[4];
    size_t n;

    if (cp < 0x80) {
        u[0] = (unsigned char)cp;
        n = 1;
    } else if (cp < 0x800) {
        u[0] = (unsigned char)(0xC0 | (cp >> 6));
        u[1] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 2;
    } else if (cp < 0x10000) {
        u[0] = (unsigned char)(0xE0 | (cp >> 12));
        u[1] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
        u[2] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 3;
    } else {
        u[0] = (unsigned char)(0xF0 | (cp >> 18));
        u[1] = (unsigned char)(0x80 | ((cp >> 12) & 0x3F));
        u[2] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
        u[3] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 4;
    }
    buf_add(out, u, n);
}

bool json_unescape(slice_t value, buf_t *out)
{
    const char *end = value.p + value.n;

    if (value.n < 2 || value.p[0] != '"' || skip_string(value.p, end) != end)
        return false;

    const char *p = value.p + 1;
    end--;
    while (p < end) {
        if (*p != '\\') {
            const char *next = memchr(p, '\\', (size_t)(end - p));
            if (!next)
                next = end;
            buf_add(out, p, (size_t)(next - p));
            p = next;
            continue;
        }

        p++;
        if (*p == 'u') {
            uint32_t cp = (uint32_t)hex4(p + 1, end);
            p += 5;
            if (cp >= 0xD800 && cp < 0xDC00 && end - p >= 6 && p[0] == '\\' && p[1] == 'u') {
                int low = hex4(p + 2, end);
                if (low >= 0xDC00 && low < 0xE000) {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + ((uint32_t)low - 0xDC00);
                    p += 6;
                }
            }
            if (cp >= 0xD800 && cp < 0xE000)
                cp = 0xFFFD; /* half of a pair on its own */
            add_utf8(out, cp);
        } else {
            static const char from[] = "\"\\/bfnrt";
            static const char to[] = "\"\\/\b\f\n\r\t";
            buf_add(out, &to[strchr(from, *p) - from], 1);
            p++;
        }
    }
    return !out->failed;
}

void json_quote(buf_t *out, slice_t text)
{
    buf_puts(out, "\"");
    for (size_t i = 0; i < text.n; i++) {
        unsigned char c = (unsigned char)text.p[i];
        if (c == '"' || c == '\\') {
            char escaped[2] = { '\\', (char)c };
            buf_add(out, escaped, 2);
        } else if (c < 0x20) {
            buf_printf(out, "\\u%04x", c);
        } else {
            buf_add(out, &c, 1);
        }
    }
    buf_puts(out, "\"");
}
