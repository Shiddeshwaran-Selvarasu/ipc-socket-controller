/**
 ******************************************************************************
 * @file    map.c
 * @brief   Chained hash map with a per-process random seed, so clients cannot
 *          pick names that all land in one bucket.
 ******************************************************************************
 */

#include "map.h"

#include <stdlib.h>
#include <sys/random.h>

static uint32_t hash_key(slice_t key)
{
    static uint32_t seed;

    while (seed == 0) {
        if (getrandom(&seed, sizeof(seed), GRND_NONBLOCK) != (ssize_t)sizeof(seed))
            seed = (uint32_t)(uintptr_t)&seed ^ (uint32_t)wall_ms();
    }

    uint32_t h = 2166136261u ^ seed;
    for (size_t i = 0; i < key.n; i++)
        h = (h ^ (unsigned char)key.p[i]) * 16777619u;
    return h ^ (h >> 15);
}

static map_entry_t **find(const map_t *m, slice_t key, uint32_t hash)
{
    map_entry_t **slot = &m->buckets[hash & (m->bucket_count - 1)];

    while (*slot && !((*slot)->hash == hash && slice_eq(map_key(*slot), key)))
        slot = &(*slot)->next;
    return slot;
}

static int grow(map_t *m)
{
    size_t count = m->bucket_count ? m->bucket_count * 2 : 16;
    map_entry_t **buckets = calloc(count, sizeof(*buckets));
    if (!buckets)
        return -1;

    for (size_t i = 0; i < m->bucket_count; i++) {
        map_entry_t *e = m->buckets[i];
        while (e) {
            map_entry_t *next = e->next;
            e->next = buckets[e->hash & (count - 1)];
            buckets[e->hash & (count - 1)] = e;
            e = next;
        }
    }

    free(m->buckets);
    m->buckets = buckets;
    m->bucket_count = count;
    return 0;
}

void *map_get(const map_t *m, slice_t key)
{
    if (m->count == 0)
        return NULL;
    map_entry_t *e = *find(m, key, hash_key(key));
    return e ? e->value : NULL;
}

int map_put(map_t *m, slice_t key, void *value)
{
    /* A failed resize only matters while there is no table at all. */
    if (m->count >= m->bucket_count && grow(m) < 0 && m->bucket_count == 0)
        return -1;

    uint32_t hash = hash_key(key);
    map_entry_t **slot = find(m, key, hash);
    if (*slot) {
        (*slot)->value = value;
        return 0;
    }

    map_entry_t *e = malloc(sizeof(*e) + key.n);
    if (!e)
        return -1;
    e->next = NULL;
    e->value = value;
    e->hash = hash;
    e->key_len = (uint32_t)key.n;
    memcpy(e->key, key.p, key.n);
    *slot = e;
    m->count++;
    return 0;
}

void *map_remove(map_t *m, slice_t key)
{
    if (m->count == 0)
        return NULL;

    map_entry_t **slot = find(m, key, hash_key(key));
    map_entry_t *e = *slot;
    if (!e)
        return NULL;

    void *value = e->value;
    *slot = e->next;
    free(e);
    m->count--;
    return value;
}

void map_free(map_t *m)
{
    for (size_t i = 0; i < m->bucket_count; i++) {
        map_entry_t *e = m->buckets[i];
        while (e) {
            map_entry_t *next = e->next;
            free(e);
            e = next;
        }
    }
    free(m->buckets);
    memset(m, 0, sizeof(*m));
}
