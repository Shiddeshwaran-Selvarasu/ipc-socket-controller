/* A rewritten envelope is valid JSON, lacks what was dropped, and keeps the rest. */

#include <stdlib.h>

#include "json.h"
#include "message.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    envelope_t before, after;
    buf_t out = { 0 };
    uint32_t drop;

    if (size < 4)
        return 0;
    memcpy(&drop, data, 4);
    drop = (drop & ((1u << F_COUNT) - 1)) | FIELD(F_FROM);

    /* An exact copy, so that reading past the end is noticed. */
    slice_t text = { slice_dup((slice_t){ (const char *)data + 4, size - 4 }), size - 4 };
    char *copy = malloc(text.n ? text.n : 1);
    memcpy(copy, text.p, text.n);
    free((void *)(uintptr_t)text.p);
    text.p = copy;

    if (!envelope_parse(text, &before)) {
        if (!json_valid(text))
            abort();
        envelope_rewrite(&out, &before, drop, SLICE("\"from\":\"broker\""));
        if (envelope_parse(buf_slice(&out), &after))
            abort();
        if (after.present != ((before.present & ~drop) | FIELD(F_FROM)) || !slice_is(after.raw[F_FROM], "\"broker\""))
            abort();
        for (int f = 0; f < F_COUNT; f++) {
            if (f != F_FROM && (after.present & FIELD(f)) && !slice_eq(after.raw[f], before.raw[f]))
                abort();
        }
        out.len = 0;
        envelope_rewrite(&out, &before, drop, (slice_t){ NULL, 0 });
        if (!json_valid(buf_slice(&out)))
            abort();
    }
    buf_free(&out);
    free(copy);
    return 0;
}
