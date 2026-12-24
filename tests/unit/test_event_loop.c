#include "event_loop.h"
#include "test.h"

#include <sys/socket.h>
#include <unistd.h>

#include "util.h"

static event_loop_t *loop;
static char order[64];
static loop_timer_t timers[200];

static void note(void *arg)
{
    strcat(order, arg);
}

static void check_sorted(void *arg)
{
    static uint64_t last;
    loop_timer_t *t = arg;
    CHECK(t->deadline >= last && t->slot == 0);
    last = t->deadline;
}

static void restart(void *arg)
{
    static int runs;
    loop_timer_t *t = arg;
    if (++runs < 3)
        event_loop_timer_start(loop, t, 1);
    else
        strcat(order, "3");
}

static void run_for(uint64_t ms)
{
    uint64_t end = now_ms() + ms;
    while (now_ms() < end)
        CHECK(event_loop_run_once(loop, 5) == 0);
}

static void test_timers(void)
{
    loop_timer_t a = { .handler = note, .arg = "a" }, b = { .handler = note, .arg = "b" };
    loop_timer_t c = { .handler = note, .arg = "c" }, d = { .handler = restart, .arg = &d };

    event_loop_timer_start(loop, &c, 30);
    event_loop_timer_start(loop, &a, 40);
    event_loop_timer_start(loop, &b, 20);
    event_loop_timer_start(loop, &a, 10); /* moves it */
    event_loop_timer_stop(loop, &c);
    event_loop_timer_stop(loop, &c);
    event_loop_timer_start(loop, &d, 25);
    run_for(60);
    CHECK(strcmp(order, "ab3") == 0);

    srand(1);
    for (int i = 0; i < 200; i++) {
        timers[i] = (loop_timer_t){ .handler = check_sorted, .arg = &timers[i] };
        event_loop_timer_start(loop, &timers[i], (uint64_t)(rand() % 30));
    }
    for (int i = 0; i < 200; i += 3)
        event_loop_timer_stop(loop, &timers[i]);
    for (int i = 0; i < 200; i += 5)
        event_loop_timer_start(loop, &timers[i], (uint64_t)(rand() % 30));
    run_for(50);
    for (int i = 0; i < 200; i++)
        CHECK(timers[i].slot == 0);
}

typedef struct {
    io_watch_t w;
    io_watch_t *victim;
    int calls;
} peer_t;

static void on_event(void *arg, uint32_t events)
{
    peer_t *p = arg;
    (void)events;
    p->calls++;
    if (p->victim && p->victim->fd >= 0) {
        event_loop_unwatch(loop, p->victim);
        close(p->victim->fd);
        p->victim->fd = -1;
    }
}

/* Both are ready at once, and whichever comes first closes the other. */
static void test_closing_from_a_handler(void)
{
    int s1[2], s2[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, s1) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, s2) == 0);
    peer_t a = { .w = { .fd = s1[0], .handler = on_event, .arg = &a } };
    peer_t b = { .w = { .fd = s2[0], .handler = on_event, .arg = &b } };
    a.victim = &b.w;
    b.victim = &a.w;
    CHECK(event_loop_watch(loop, &a.w, EPOLLIN) == 0 && event_loop_watch(loop, &b.w, EPOLLIN) == 0);
    CHECK(write(s1[1], "x", 1) == 1 && write(s2[1], "x", 1) == 1);
    CHECK(event_loop_run_once(loop, 100) == 0);
    CHECK(a.calls + b.calls == 1);

    /* Without wanted events, not even a hang-up is reported. */
    peer_t *left = a.w.fd >= 0 ? &a : &b;
    close(left == &a ? s1[1] : s2[1]);
    CHECK(event_loop_watch(loop, &left->w, 0) == 0 && !left->w.registered);
    int calls = left->calls;
    CHECK(event_loop_run_once(loop, 10) == 0 && left->calls == calls);
    left->victim = NULL;
    CHECK(event_loop_watch(loop, &left->w, EPOLLIN) == 0 && event_loop_run_once(loop, 10) == 0);
    CHECK(left->calls == calls + 1);
    event_loop_unwatch(loop, &left->w);
    close(left->w.fd);
    close(left == &a ? s2[1] : s1[1]);
}

int main(void)
{
    CHECK((loop = event_loop_new()));
    test_timers();
    test_closing_from_a_handler();
    event_loop_free(loop);
    return 0;
}
