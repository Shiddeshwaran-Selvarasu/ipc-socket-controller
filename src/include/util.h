/**
 ******************************************************************************
 * @file    util.h
 * @brief   Text slices, growable buffers and clocks.
 ******************************************************************************
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

/* A borrowed piece of text: not NUL-terminated and never owned. */
typedef struct {
    const char *p;
    size_t      n;
} slice_t;

#define SLICE(literal) ((slice_t){ (literal), sizeof(literal) - 1 })

static inline slice_t slice_str(const char *s)
{
    return (slice_t){ s, s ? strlen(s) : 0 };
}

static inline bool slice_eq(slice_t a, slice_t b)
{
    return a.n == b.n && (a.n == 0 || memcmp(a.p, b.p, a.n) == 0);
}

static inline bool slice_is(slice_t a, const char *s)
{
    return slice_eq(a, slice_str(s));
}

char *slice_dup(slice_t s);
bool  slice_to_u64(slice_t s, uint64_t *out);

uint64_t now_ms(void);  /* monotonic, for timeouts */
uint64_t wall_ms(void); /* since the epoch, for expiry times kept on disk */

/* Growable buffer. An allocation failure sets `failed` and turns later appends
 * into no-ops, so a caller can build a whole message and check once. */
typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    bool   failed;
} buf_t;

void buf_free(buf_t *b);
bool buf_reserve(buf_t *b, size_t extra);
void buf_add(buf_t *b, const void *data, size_t n);
void buf_add_slice(buf_t *b, slice_t s);
void buf_puts(buf_t *b, const char *s);
void buf_printf(buf_t *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static inline slice_t buf_slice(const buf_t *b)
{
    return (slice_t){ b->data, b->len };
}
