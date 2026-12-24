/**
 ******************************************************************************
 * @file    event_loop.c
 * @author  Shiddeshwaran-S
 * @brief   Event loop implementation.
 ******************************************************************************
 */

#include "event_loop.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "logger.h"
#include "util.h"

#define EVENTS_PER_TURN 128

struct event_loop {
    int            epoll_fd;
    loop_timer_t **heap; /* binary heap ordered by deadline; slot 0 is unused */
    size_t         heap_len;
    size_t         heap_cap;
};

event_loop_t *event_loop_new(void)
{
    event_loop_t *loop = calloc(1, sizeof(*loop));
    if (!loop)
        return NULL;

    loop->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (loop->epoll_fd < 0) {
        LOG_ERROR("epoll_create1 failed: %s", strerror(errno));
        free(loop);
        return NULL;
    }
    return loop;
}

void event_loop_free(event_loop_t *loop)
{
    if (!loop)
        return;
    close(loop->epoll_fd);
    free(loop->heap);
    free(loop);
}

int event_loop_watch(event_loop_t *loop, io_watch_t *w, uint32_t events)
{
    if (w->fd < 0 || (w->registered && w->events == events))
        return 0;

    if (events == 0) {
        event_loop_unwatch(loop, w);
        return 0;
    }

    struct epoll_event ev = { .events = events, .data.ptr = w };
    if (epoll_ctl(loop->epoll_fd, w->registered ? EPOLL_CTL_MOD : EPOLL_CTL_ADD, w->fd, &ev) < 0) {
        LOG_ERROR("epoll_ctl failed for fd=%d: %s", w->fd, strerror(errno));
        return -1;
    }
    w->registered = true;
    w->events = events;
    return 0;
}

void event_loop_unwatch(event_loop_t *loop, io_watch_t *w)
{
    if (w->registered)
        epoll_ctl(loop->epoll_fd, EPOLL_CTL_DEL, w->fd, NULL);
    w->registered = false;
    w->events = 0;
}

static void heap_place(event_loop_t *loop, size_t slot, loop_timer_t *t)
{
    loop->heap[slot] = t;
    t->slot = slot;
}

static void heap_fix(event_loop_t *loop, size_t slot)
{
    loop_timer_t *t = loop->heap[slot];

    while (slot > 1 && loop->heap[slot / 2]->deadline > t->deadline) {
        heap_place(loop, slot, loop->heap[slot / 2]);
        slot /= 2;
    }

    for (;;) {
        size_t child = slot * 2;
        if (child > loop->heap_len)
            break;
        if (child < loop->heap_len && loop->heap[child + 1]->deadline < loop->heap[child]->deadline)
            child++;
        if (loop->heap[child]->deadline >= t->deadline)
            break;
        heap_place(loop, slot, loop->heap[child]);
        slot = child;
    }
    heap_place(loop, slot, t);
}

int event_loop_timer_start(event_loop_t *loop, loop_timer_t *t, uint64_t delay_ms)
{
    t->deadline = now_ms() + delay_ms;
    if (t->slot) {
        heap_fix(loop, t->slot);
        return 0;
    }

    if (loop->heap_len + 1 >= loop->heap_cap) {
        size_t cap = loop->heap_cap ? loop->heap_cap * 2 : 64;
        loop_timer_t **heap = realloc(loop->heap, cap * sizeof(*heap));
        if (!heap)
            return -1;
        loop->heap = heap;
        loop->heap_cap = cap;
    }

    loop->heap_len++;
    heap_place(loop, loop->heap_len, t);
    heap_fix(loop, loop->heap_len);
    return 0;
}

void event_loop_timer_stop(event_loop_t *loop, loop_timer_t *t)
{
    size_t slot = t->slot;
    if (slot == 0)
        return;

    loop_timer_t *last = loop->heap[loop->heap_len--];
    t->slot = 0;
    if (last != t) {
        heap_place(loop, slot, last);
        heap_fix(loop, slot);
    }
}

static void run_timers(event_loop_t *loop)
{
    uint64_t now = now_ms();

    while (loop->heap_len > 0 && loop->heap[1]->deadline <= now) {
        loop_timer_t *t = loop->heap[1];
        event_loop_timer_stop(loop, t);
        t->handler(t->arg);
    }
}

int event_loop_run_once(event_loop_t *loop, int max_wait_ms)
{
    struct epoll_event events[EVENTS_PER_TURN];
    int wait = max_wait_ms;

    if (wait != 0 && loop->heap_len > 0) {
        uint64_t now = now_ms();
        uint64_t due = loop->heap[1]->deadline;
        uint64_t left = due > now ? due - now : 0;
        if (left > INT_MAX)
            left = INT_MAX;
        if (wait < 0 || (int)left < wait)
            wait = (int)left;
    }

    int n = epoll_wait(loop->epoll_fd, events, EVENTS_PER_TURN, wait);
    if (n < 0) {
        if (errno == EINTR)
            return 0;
        LOG_ERROR("epoll_wait failed: %s", strerror(errno));
        return -1;
    }

    for (int i = 0; i < n; i++) {
        io_watch_t *w = events[i].data.ptr;
        /* An earlier handler in this batch may have closed or paused it. */
        if (w->fd >= 0 && w->registered)
            w->handler(w->arg, events[i].events);
    }

    run_timers(loop);
    return 0;
}
