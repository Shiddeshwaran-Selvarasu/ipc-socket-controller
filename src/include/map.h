/**
 ******************************************************************************
 * @file    map.h
 * @brief   Hash map from byte strings to pointers. Keys are copied, values are
 *          not owned.
 ******************************************************************************
 */

#pragma once

#include "util.h"

typedef struct map_entry {
    struct map_entry *next;
    void             *value;
    uint32_t          hash;
    uint32_t          key_len;
    char              key[];
} map_entry_t;

typedef struct {
    map_entry_t **buckets;
    size_t        bucket_count;
    size_t        count;
} map_t;

void *map_get(const map_t *m, slice_t key);
int   map_put(map_t *m, slice_t key, void *value); /* replaces; -1 when out of memory */
void *map_remove(map_t *m, slice_t key);           /* returns the old value */
void  map_free(map_t *m);

/* The map must not change while it is being walked. */
#define map_each(e, m)                                                         \
    for (size_t e##_i = 0; e##_i < (m)->bucket_count; e##_i++)                 \
        for (map_entry_t *e = (m)->buckets[e##_i]; e; e = e->next)

static inline slice_t map_key(const map_entry_t *e)
{
    return (slice_t){ e->key, e->key_len };
}
