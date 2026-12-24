/**
 ******************************************************************************
 * @file    storage.c
 * @brief   Append-only journal.
 *
 * File:    "IPCJ" 0x01 0x00 0x00 0x00, then records.
 * Record:  u32 length of the rest after the CRC, u32 CRC-32 of the rest,
 *          u8 type, u8 0, u16 key length, u32 flags, u64 id, u64 expires,
 *          key, body. All integers are little-endian.
 ******************************************************************************
 */

#include "storage.h"

#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include "logger.h"

#define JOURNAL_NAME "journal"
#define JOURNAL_TEMP "journal.tmp"
#define JOURNAL_LOCK "lock"

#define PREFIX_LEN 8  /* length and CRC */
#define FIXED_LEN  24 /* type to expires */
#define MAX_RECORD (128u * 1024 * 1024)

/* Not worth rewriting a journal smaller than this. */
#define COMPACT_MIN (1024 * 1024)

#define CLOCK_TOLERANCE_MS 1000

static const char MAGIC[8] = { 'I', 'P', 'C', 'J', 1, 0, 0, 0 };

struct storage {
    int          dir_fd;
    int          lock_fd;
    int          fd;
    fsync_mode_t mode;
    uint64_t     size;      /* bytes known to be good */
    uint64_t     base_size; /* size after the last compaction */
    bool         unsynced;
    bool         broken;    /* gave up after a write error */
    buf_t        pending;
};

static uint32_t crc32_of(const void *data, size_t n)
{
    static uint32_t table[256];
    const unsigned char *p = data;
    uint32_t crc = 0xFFFFFFFFu;

    if (table[1] == 0) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++)
                c = c & 1 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            table[i] = c;
        }
    }
    while (n--)
        crc = table[(crc ^ *p++) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

static void put16(char *p, uint16_t v) { v = htole16(v); memcpy(p, &v, sizeof(v)); }
static void put32(char *p, uint32_t v) { v = htole32(v); memcpy(p, &v, sizeof(v)); }
static void put64(char *p, uint64_t v) { v = htole64(v); memcpy(p, &v, sizeof(v)); }
static uint16_t get16(const char *p) { uint16_t v; memcpy(&v, p, sizeof(v)); return le16toh(v); }
static uint32_t get32(const char *p) { uint32_t v; memcpy(&v, p, sizeof(v)); return le32toh(v); }
static uint64_t get64(const char *p) { uint64_t v; memcpy(&v, p, sizeof(v)); return le64toh(v); }

static int write_all(int fd, const char *p, size_t n)
{
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static ssize_t read_full(int fd, char *p, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (r == 0)
            break;
        got += (size_t)r;
    }
    return (ssize_t)got;
}

static bool parse_record(const char *p, uint32_t len, record_t *rec)
{
    uint16_t key_len = get16(p + 2);
    if (FIXED_LEN + (size_t)key_len > len)
        return false;

    rec->type = (record_type_t)(unsigned char)p[0];
    rec->flags = get32(p + 4);
    rec->id = get64(p + 8);
    rec->expires = get64(p + 16);
    rec->key = (slice_t){ p + FIXED_LEN, key_len };
    rec->body = (slice_t){ p + FIXED_LEN + key_len, len - FIXED_LEN - key_len };
    return true;
}

/* Reads every intact record and leaves st->size just after the last one. */
static int replay_journal(storage_t *st, storage_replay_t replay, void *arg)
{
    struct stat info;
    char head[sizeof(MAGIC)];

    if (fstat(st->fd, &info) < 0)
        return -1;

    if (info.st_size == 0) {
        if (write_all(st->fd, MAGIC, sizeof(MAGIC)) < 0)
            return -1;
        st->size = sizeof(MAGIC);
        return 0;
    }

    if (read_full(st->fd, head, sizeof(head)) != (ssize_t)sizeof(head) || memcmp(head, MAGIC, sizeof(head)) != 0) {
        LOG_ERROR("journal has an unknown format, refusing to touch it");
        errno = EINVAL;
        return -1;
    }
    st->size = sizeof(MAGIC);

    uint64_t total = (uint64_t)info.st_size;
    size_t records = 0;
    buf_t buf = { 0 };

    /* Some devices start with a clock that is far behind. Then nobody can say how
     * much time has passed, and what had an expiry time is better dropped. */
    uint64_t last_write = (uint64_t)info.st_mtim.tv_sec * 1000;
    bool lost_time = wall_ms() + CLOCK_TOLERANCE_MS < last_write;
    if (lost_time)
        LOG_WARN("journal: the clock has gone back, dropping messages with an expiry time");

    while (st->size + PREFIX_LEN + FIXED_LEN <= total) {
        char prefix[PREFIX_LEN];
        if (read_full(st->fd, prefix, sizeof(prefix)) != (ssize_t)sizeof(prefix))
            break;

        uint32_t len = get32(prefix);
        if (len < FIXED_LEN || len > MAX_RECORD || st->size + PREFIX_LEN + len > total)
            break;

        buf.len = 0;
        if (!buf_reserve(&buf, len)) {
            buf_free(&buf);
            errno = ENOMEM;
            return -1;
        }
        if (read_full(st->fd, buf.data, len) != (ssize_t)len || crc32_of(buf.data, len) != get32(prefix + 4))
            break;

        record_t rec;
        if (!parse_record(buf.data, len, &rec))
            break;
        if (lost_time && rec.expires)
            rec.expires = 1;
        replay(arg, &rec);
        st->size += PREFIX_LEN + len;
        records++;
    }
    buf_free(&buf);

    if (st->size < total) {
        LOG_WARN("journal: dropped %llu damaged bytes at the end",
                 (unsigned long long)(total - st->size));
        if (ftruncate(st->fd, (off_t)st->size) < 0)
            return -1;
    }
    if (lseek(st->fd, (off_t)st->size, SEEK_SET) < 0)
        return -1;
    LOG_INFO("journal: replayed %zu records, %llu bytes", records, (unsigned long long)st->size);
    return 0;
}

storage_t *storage_open(const char *dir, fsync_mode_t mode, storage_replay_t replay, void *arg)
{
    storage_t *st = calloc(1, sizeof(*st));
    if (!st)
        return NULL;
    st->dir_fd = st->lock_fd = st->fd = -1;
    st->mode = mode;

    if (mkdir(dir, 0700) < 0 && errno != EEXIST)
        goto fail;
    st->dir_fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (st->dir_fd < 0)
        goto fail;

    st->lock_fd = openat(st->dir_fd, JOURNAL_LOCK, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (st->lock_fd < 0)
        goto fail;
    if (flock(st->lock_fd, LOCK_EX | LOCK_NB) < 0) {
        LOG_ERROR("%s is in use by another broker", dir);
        storage_close(st);
        return NULL;
    }

    unlinkat(st->dir_fd, JOURNAL_TEMP, 0); /* left over from an interrupted compaction */
    st->fd = openat(st->dir_fd, JOURNAL_NAME, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (st->fd < 0 || replay_journal(st, replay, arg) < 0)
        goto fail;
    st->base_size = st->size;
    return st;

fail:
    LOG_ERROR("cannot open the journal in %s: %s", dir, strerror(errno));
    storage_close(st);
    return NULL;
}

void storage_close(storage_t *st)
{
    if (!st)
        return;
    if (st->fd >= 0) {
        storage_commit(st);
        storage_sync(st);
        close(st->fd);
    }
    if (st->lock_fd >= 0)
        close(st->lock_fd);
    if (st->dir_fd >= 0)
        close(st->dir_fd);
    buf_free(&st->pending);
    free(st);
}

void storage_append(storage_t *st, const record_t *rec)
{
    size_t len = FIXED_LEN + rec->key.n + rec->body.n;
    buf_t *b = &st->pending;

    if (st->broken || rec->key.n > UINT16_MAX || len > MAX_RECORD || !buf_reserve(b, PREFIX_LEN + len))
        return;

    char *start = b->data + b->len;
    char *p = start + PREFIX_LEN;
    p[0] = (char)rec->type;
    p[1] = 0;
    put16(p + 2, (uint16_t)rec->key.n);
    put32(p + 4, rec->flags);
    put64(p + 8, rec->id);
    put64(p + 16, rec->expires);
    memcpy(p + FIXED_LEN, rec->key.p, rec->key.n);
    if (rec->body.n)
        memcpy(p + FIXED_LEN + rec->key.n, rec->body.p, rec->body.n);
    put32(start, (uint32_t)len);
    put32(start + 4, crc32_of(p, len));
    b->len += PREFIX_LEN + len;
}

int storage_commit(storage_t *st)
{
    if (st->broken)
        return -1;
    if (st->pending.failed) {
        LOG_ERROR("journal: out of memory, records were lost");
        buf_free(&st->pending);
        return -1;
    }
    if (st->pending.len == 0)
        return 0;

    size_t n = st->pending.len;
    int rc = write_all(st->fd, st->pending.data, n);
    st->pending.len = 0;
    if (st->pending.cap > 1024 * 1024)
        buf_free(&st->pending);

    if (rc < 0) {
        LOG_ERROR("journal: write failed: %s", strerror(errno));
        /* Cut off whatever was written, or later records would be unreachable. */
        if (ftruncate(st->fd, (off_t)st->size) < 0 || lseek(st->fd, (off_t)st->size, SEEK_SET) < 0) {
            LOG_ERROR("journal: cannot recover, persistence is off until restart");
            st->broken = true;
        }
        return -1;
    }

    st->size += n;
    st->unsynced = true;
    return st->mode == FSYNC_ALWAYS ? storage_sync(st) : 0;
}

int storage_sync(storage_t *st)
{
    if (!st->unsynced || st->mode == FSYNC_NEVER)
        return 0;
    st->unsynced = false;
    if (fdatasync(st->fd) < 0) {
        LOG_ERROR("journal: fdatasync failed: %s", strerror(errno));
        return -1;
    }
    return 0;
}

bool storage_wants_compaction(const storage_t *st)
{
    return !st->broken && st->size > COMPACT_MIN && st->size > st->base_size * 2;
}

int storage_compact(storage_t *st, void (*dump)(void *arg, storage_t *st), void *arg)
{
    storage_t fresh = *st;
    uint64_t before = st->size;

    fresh.fd = openat(st->dir_fd, JOURNAL_TEMP, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    fresh.pending = (buf_t){ 0 };
    fresh.size = sizeof(MAGIC);
    fresh.mode = FSYNC_NEVER;
    if (fresh.fd < 0 || write_all(fresh.fd, MAGIC, sizeof(MAGIC)) < 0)
        goto fail;

    dump(arg, &fresh);
    if (fresh.pending.failed || (fresh.pending.len && storage_commit(&fresh) < 0))
        goto fail;

    /* The new file has to be on disk before it replaces the old one. */
    if (fsync(fresh.fd) < 0 || renameat(st->dir_fd, JOURNAL_TEMP, st->dir_fd, JOURNAL_NAME) < 0)
        goto fail;
    fsync(st->dir_fd);

    close(st->fd);
    buf_free(&st->pending); /* `dump` already covered anything not yet written */
    buf_free(&fresh.pending);
    st->fd = fresh.fd;
    st->size = st->base_size = fresh.size;
    st->unsynced = false;
    LOG_INFO("journal: compacted from %llu to %llu bytes",
             (unsigned long long)before, (unsigned long long)st->size);
    return 0;

fail:
    LOG_ERROR("journal: compaction failed: %s", strerror(errno));
    if (fresh.fd >= 0)
        close(fresh.fd);
    buf_free(&fresh.pending);
    unlinkat(st->dir_fd, JOURNAL_TEMP, 0);
    st->base_size = st->size; /* do not retry on every turn */
    return -1;
}

uint64_t storage_size(const storage_t *st)
{
    return st->size;
}

bool storage_unsynced(const storage_t *st)
{
    return st->unsynced && st->mode != FSYNC_NEVER;
}
