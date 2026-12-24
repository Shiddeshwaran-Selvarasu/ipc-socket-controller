/**
 ******************************************************************************
 * @file    event_loop.h
 * @brief   Single-threaded epoll loop with timers.
 ******************************************************************************
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/epoll.h>

typedef struct event_loop event_loop_t;

typedef void (*io_handler_t)(void *arg, uint32_t events);
typedef void (*timer_handler_t)(void *arg);

/* Embed one per file descriptor. `fd` must be -1 while it is not in use. */
typedef struct {
    int          fd;
    uint32_t     events;
    bool         registered;
    io_handler_t handler;
    void        *arg;
} io_watch_t;

/* Embed one per timeout, zero-initialised. */
typedef struct {
    uint64_t        deadline;
    size_t          slot; /* position in the heap, 0 when not armed */
    timer_handler_t handler;
    void           *arg;
} loop_timer_t;

event_loop_t *event_loop_new(void);
void          event_loop_free(event_loop_t *loop);

/* Sets which events are wanted. With none, the descriptor leaves epoll entirely,
 * because epoll reports a hang-up even when nobody asked for it. */
int  event_loop_watch(event_loop_t *loop, io_watch_t *w, uint32_t events);
void event_loop_unwatch(event_loop_t *loop, io_watch_t *w);

int  event_loop_timer_start(event_loop_t *loop, loop_timer_t *t, uint64_t delay_ms);
void event_loop_timer_stop(event_loop_t *loop, loop_timer_t *t);

/* Waits for events up to `max_wait_ms` (-1: until something happens), then runs
 * the handlers. A handler may close any descriptor, but memory that holds an
 * io_watch_t has to stay valid until this returns. Returns -1 when epoll fails. */
int event_loop_run_once(event_loop_t *loop, int max_wait_ms);
