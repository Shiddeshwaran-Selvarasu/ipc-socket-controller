#include "storage.h"
#include "test.h"

#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include "logger.h"

#define RECORDS 6

static char dir[64], journal[96];
static unsigned replayed;

static record_t make(unsigned i)
{
    static char body[RECORDS + 1][40];
    snprintf(body[i % (RECORDS + 1)], 40, "{\"number\":%u}", i);
    return (record_t){ .type = REC_PUSH, .flags = i, .id = i * 1000000007ull, .expires = i, .key = SLICE("client"),
                       .body = slice_str(body[i % (RECORDS + 1)]) };
}

static void check_record(void *arg, const record_t *rec)
{
    record_t expected = make(replayed + *(unsigned *)arg);
    CHECK(rec->type == expected.type && rec->flags == expected.flags && rec->id == expected.id);
    CHECK(rec->expires == expected.expires && slice_eq(rec->key, expected.key) && slice_eq(rec->body, expected.body));
    replayed++;
}

static storage_t *open_from(unsigned first)
{
    replayed = 0;
    return storage_open(dir, FSYNC_NEVER, check_record, &first);
}

static size_t load(char *data, size_t cap)
{
    int fd = open(journal, O_RDONLY);
    ssize_t n = read(fd, data, cap);
    close(fd);
    CHECK(n > 0);
    return (size_t)n;
}

static void save(const char *data, size_t n)
{
    int fd = open(journal, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0 && write(fd, data, n) == (ssize_t)n);
    close(fd);
}

static void test_damage(void)
{
    static char whole[4096], copy[4096];
    storage_t *st = open_from(0);

    CHECK(st && replayed == 0);
    for (unsigned i = 0; i < RECORDS; i++) {
        record_t rec = make(i);
        storage_append(st, &rec);
        CHECK(storage_commit(st) == 0);
    }
    storage_close(st);
    size_t n = load(whole, sizeof(whole));
    size_t record = (n - 8) / RECORDS;

    /* Cut off anywhere: all complete records are still there. */
    for (size_t cut = 8; cut <= n; cut++) {
        save(whole, cut);
        CHECK((st = open_from(0)));
        CHECK(replayed == (cut - 8) / record);

        /* And what is written next lands in the right place. */
        record_t rec = make(replayed);
        unsigned before = replayed;
        storage_append(st, &rec);
        storage_close(st);
        CHECK((st = open_from(0)) && replayed == before + 1);
        storage_close(st);
    }

    /* Any byte changed: everything before that record is still there. */
    for (size_t at = 8; at < n; at++) {
        memcpy(copy, whole, n);
        copy[at] ^= 0x40;
        save(copy, n);
        CHECK((st = open_from(0)));
        CHECK(replayed == (at - 8) / record);
        storage_close(st);
    }

    memcpy(copy, whole, n);
    copy[0] = 'X';
    save(copy, n);
    CHECK(!open_from(0)); /* not a journal */
    unlink(journal);
}

static void dump_two(void *arg, storage_t *st)
{
    (void)arg;
    for (unsigned i = 100; i < 102; i++) {
        record_t rec = make(i);
        storage_append(st, &rec);
    }
}

static void test_compaction(void)
{
    storage_t *st = open_from(0);

    for (unsigned i = 0; !storage_wants_compaction(st); i++) {
        CHECK(i < 100000);
        record_t rec = make(i);
        storage_append(st, &rec);
        CHECK(storage_commit(st) == 0);
    }
    uint64_t before = storage_size(st);
    CHECK(storage_compact(st, dump_two, NULL) == 0);
    CHECK(storage_size(st) < 200 && before > 1024 * 1024 && !storage_wants_compaction(st));
    record_t rec = make(102);
    storage_append(st, &rec);
    storage_close(st);
    CHECK((st = open_from(100)) && replayed == 3);
    storage_close(st);
    unlink(journal);
}

/* A full disk must not damage what is already there. */
static void test_write_errors(void)
{
    struct rlimit old, small = { 2000, RLIM_INFINITY };
    storage_t *st = open_from(0);
    unsigned written = 0;

    signal(SIGXFSZ, SIG_IGN);
    getrlimit(RLIMIT_FSIZE, &old);
    small.rlim_max = old.rlim_max;
    CHECK(setrlimit(RLIMIT_FSIZE, &small) == 0);
    for (unsigned i = 0; i < 100; i++) {
        record_t rec = make(i);
        storage_append(st, &rec);
        if (storage_commit(st) < 0)
            break;
        written++;
    }
    CHECK(written > 10 && written < 100);
    CHECK(setrlimit(RLIMIT_FSIZE, &old) == 0);
    record_t rec = make(written);
    storage_append(st, &rec); /* there is room again */
    CHECK(storage_commit(st) == 0);
    storage_close(st);
    CHECK((st = open_from(0)) && replayed == written + 1);
    storage_close(st);
    unlink(journal);
}

static void test_locking(void)
{
    storage_t *st = open_from(0);
    CHECK(st && !open_from(0));
    storage_close(st);
    CHECK((st = open_from(0)));
    storage_close(st);
    unlink(journal);
}

int main(void)
{
    logger_level = LOG_LEVEL_NONE;
    snprintf(dir, sizeof(dir), "/tmp/ipc-unit-%d", (int)getpid());
    snprintf(journal, sizeof(journal), "%s/journal", dir);
    test_damage();
    test_compaction();
    test_write_errors();
    test_locking();

    char lock[96];
    snprintf(lock, sizeof(lock), "%s/lock", dir);
    unlink(lock);
    CHECK(rmdir(dir) == 0);
    return 0;
}
