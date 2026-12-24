/**
 ******************************************************************************
 * @file    json.h
 * @brief   Strict JSON scanner (RFC 8259). It validates text and hands out
 *          slices of it. Nothing is copied or allocated, and there is no limit
 *          on the number of values, only on nesting depth.
 ******************************************************************************
 */

#pragma once

#include "util.h"

#define JSON_MAX_DEPTH 64

typedef struct {
    const char *p;
    const char *end;
    bool        object;
    bool        started;
} json_iter_t;

/* Starts walking the members of an object or the items of an array. */
bool json_iter_init(json_iter_t *it, slice_t text);

/* Returns 1 with the next item, 0 at the end, -1 when the text is malformed.
 * `key` is the raw text between the quotes, and is left alone for arrays. */
int json_iter_next(json_iter_t *it, slice_t *key, slice_t *value);

bool json_valid(slice_t text);
bool json_get(slice_t object, const char *key, slice_t *value);

/* Text of a string value that needs no unescaping. False for anything else. */
bool json_plain_string(slice_t value, slice_t *text);

bool json_unescape(slice_t value, buf_t *out);  /* `value` includes the quotes */
void json_quote(buf_t *out, slice_t text);      /* adds quotes and escapes */
