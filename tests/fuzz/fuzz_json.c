/* Whatever the scanner accepts, it has to take apart and put together again. */

#include <stdlib.h>

#include "json.h"

static void walk(slice_t value, int depth)
{
    json_iter_t it;
    slice_t key, item;
    int rc;

    if (depth > JSON_MAX_DEPTH + 1 || !json_iter_init(&it, value))
        return;
    while ((rc = json_iter_next(&it, &key, &item)) > 0) {
        if (!json_valid(item) || item.p < value.p || item.p + item.n > value.p + value.n)
            abort();
        walk(item, depth + 1);
    }
    if (rc < 0)
        abort();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    slice_t text = { (const char *)data, size };
    buf_t plain = { 0 }, quoted = { 0 }, again = { 0 };

    if (json_valid(text))
        walk(text, 0);
    if (json_unescape(text, &plain)) {
        json_quote(&quoted, buf_slice(&plain));
        if (!json_unescape(buf_slice(&quoted), &again) || !slice_eq(buf_slice(&plain), buf_slice(&again)))
            abort();
    }
    buf_free(&plain);
    buf_free(&quoted);
    buf_free(&again);
    return 0;
}
