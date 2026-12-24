/**
 ******************************************************************************
 * @file    storage.h
 * @brief   Append-only journal that survives crashes.
 *
 * Each record carries a CRC. After a crash the journal is read up to the last
 * record that is intact, and a half-written tail is cut off.
 ******************************************************************************
 */

#pragma once

#include "util.h"

typedef enum {
    REC_RETAIN = 1, /* key: topic,    body: frame */
    REC_UNRETAIN,   /* key: topic */
    REC_SESSION,    /* key: instance, body: {"service":..,"groups":[..],"subscriptions":[..]}, id: owner uid */
    REC_FORGET,     /* key: instance */
    REC_PUSH,       /* key: instance, body: frame, id: message, flags: priority */
    REC_POP,        /* key: instance, id: message */
} record_type_t;

typedef struct {
    record_type_t type;
    uint32_t      flags;
    uint64_t      id;
    uint64_t      expires; /* wall clock, 0: never */
    slice_t       key;
    slice_t       body;
} record_t;

typedef enum {
    FSYNC_NEVER,    /* survives a crash of the broker, not of the machine */
    FSYNC_INTERVAL, /* at most one second is lost on a power cut */
    FSYNC_ALWAYS,   /* nothing is lost, every turn waits for the disk */
} fsync_mode_t;

typedef struct storage storage_t;

typedef void (*storage_replay_t)(void *arg, const record_t *rec);

/* Opens or creates the journal in `dir`, locks it, and replays it. */
storage_t *storage_open(const char *dir, fsync_mode_t mode, storage_replay_t replay, void *arg);
void       storage_close(storage_t *st);

/* Records are buffered until storage_commit() writes them in one go. */
void storage_append(storage_t *st, const record_t *rec);
int  storage_commit(storage_t *st);
int  storage_sync(storage_t *st); /* flushes to disk if anything is unsynced */

/* Rewrites the journal with only what is still needed. `dump` gets a fresh
 * journal to append the live records to. */
bool storage_wants_compaction(const storage_t *st);
int  storage_compact(storage_t *st, void (*dump)(void *arg, storage_t *st), void *arg);

uint64_t storage_size(const storage_t *st);
bool     storage_unsynced(const storage_t *st);
