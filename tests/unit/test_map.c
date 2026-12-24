#include "list.h"
#include "map.h"
#include "test.h"

typedef struct {
    int    value;
    list_t link;
} item_t;

static void test_map(void)
{
    map_t m = { 0 };
    char key[32];
    static int values[5000];

    CHECK(!map_get(&m, SLICE("x")) && !map_remove(&m, SLICE("x")));
    for (int i = 0; i < 5000; i++) {
        snprintf(key, sizeof(key), "key-%d", i);
        CHECK(map_put(&m, slice_str(key), &values[i]) == 0);
    }
    CHECK(m.count == 5000);
    CHECK(map_put(&m, SLICE("key-7"), &values[8]) == 0 && m.count == 5000);
    CHECK(map_get(&m, SLICE("key-7")) == &values[8]);

    size_t walked = 0;
    map_each(e, &m) {
        CHECK(map_key(e).n >= 5);
        walked++;
    }
    CHECK(walked == 5000);

    for (int i = 0; i < 5000; i += 2) {
        snprintf(key, sizeof(key), "key-%d", i);
        CHECK(map_remove(&m, slice_str(key)) == &values[i] && !map_get(&m, slice_str(key)));
    }
    CHECK(m.count == 2500 && map_get(&m, SLICE("key-4999")) == &values[4999]);

    /* Keys are bytes: a NUL is nothing special, and neither is an empty key. */
    CHECK(map_put(&m, (slice_t){ "a\0b", 3 }, &values[1]) == 0 && !map_get(&m, SLICE("a")));
    CHECK(map_put(&m, SLICE(""), &values[2]) == 0 && map_get(&m, SLICE("")) == &values[2]);
    map_free(&m);
    CHECK(!map_get(&m, SLICE("key-1")));
}

static void test_list(void)
{
    list_t a, b;
    item_t items[6];
    int sum = 0;

    list_init(&a);
    list_init(&b);
    for (int i = 0; i < 6; i++) {
        items[i].value = i;
        list_push_back(i < 3 ? &a : &b, &items[i].link);
    }
    list_splice_front(&a, &b); /* 3 4 5 0 1 2 */
    CHECK(list_empty(&b) && list_first(&a, item_t, link)->value == 3);
    list_splice_front(&a, &b);
    list_each(it, &a, item_t, link)
        sum = sum * 10 + it->value;
    CHECK(sum == 345012);
    list_each_safe(it, next, &a, item_t, link) {
        if (it->value % 2)
            list_remove(&it->link);
    }
    list_remove(&items[1].link); /* once more */
    list_push_front(&a, &items[1].link);
    sum = 0;
    list_each(it, &a, item_t, link)
        sum = sum * 10 + it->value;
    CHECK(sum == 1402);
}

static void test_numbers(void)
{
    uint64_t n;
    CHECK(slice_to_u64(SLICE("18446744073709551615"), &n) && n == UINT64_MAX);
    CHECK(!slice_to_u64(SLICE("18446744073709551616"), &n) && !slice_to_u64(SLICE(""), &n));
    CHECK(!slice_to_u64(SLICE("-1"), &n) && !slice_to_u64(SLICE("1.0"), &n) && slice_to_u64(SLICE("007"), &n) && n == 7);
}

int main(void)
{
    test_map();
    test_list();
    test_numbers();
    return 0;
}
