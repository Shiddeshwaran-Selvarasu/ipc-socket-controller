/**
 ******************************************************************************
 * @file    controller.h
 * @brief   Internal types of the broker, shared by the files in src/ipc and
 *          src/router.
 *
 * Life of a turn: handlers read frames and queue output, then the controller
 * writes the journal, flushes every client that has output, and closes the
 * clients that were marked. Nothing else ever closes a client, so code that
 * walks a list of clients never has one disappear underneath it.
 ******************************************************************************
 */

#pragma once

#include <sys/socket.h>

#include "config.h"
#include "event_loop.h"
#include "ipc_protocol.h"
#include "list.h"
#include "map.h"
#include "message.h"
#include "storage.h"

typedef struct controller controller_t;
typedef struct session session_t;
typedef struct service service_t;

typedef enum { PRIO_HIGH, PRIO_NORMAL, PRIO_LOW, PRIO_COUNT } priority_t;

/* ---------------------------------------------------------------- sessions */

typedef enum {
    SESSION_HANDSHAKE, /* connected, no hello yet */
    SESSION_ACTIVE,
    SESSION_OFFLINE,   /* durable client that is away: a queue without a socket */
} session_state_t;

struct session {
    controller_t   *ctl;
    list_t          link; /* controller sessions, later its graveyard */
    session_state_t state;
    uint64_t        id;
    unsigned        protocol;
    char           *service;
    char           *instance;
    pid_t           pid;
    uid_t           uid;
    gid_t           gid;
    gid_t          *groups;
    size_t          group_count;
    uint64_t        since; /* when it connected, or went away */
    loop_timer_t    timer; /* handshake, stall or expiry, depending on state */

    /* input */
    io_watch_t io;
    buf_t      rx;
    size_t     rx_off;
    int        rx_fds[IPC_MAX_FDS * 4];
    unsigned   rx_fd_count;
    bool       rx_closed;  /* reads no more: the broker is stopping */
    list_t     ready_link; /* complete frames are waiting in rx */

    /* output */
    list_t     queue[PRIO_COUNT];
    list_t     inflight; /* order on the wire is settled, may be partly sent */
    unsigned   inflight_count;
    size_t     inflight_bytes;
    size_t     tx_off;
    size_t     queued_msgs;
    size_t     queued_bytes;
    size_t     queued_fds;
    uint64_t   next_expiry; /* when to look for expired messages again, or 0 */
    uint32_t   max_msg_len;
    overflow_t overflow;
    bool       want_write;
    bool       tx_dead; /* the client no longer reads, but may have sent more */
    list_t     dirty_link;

    /* flow control */
    session_t *waiting_on;
    list_t     wait_link;
    list_t     waiters;

    /* routing */
    list_t     subs;
    unsigned   sub_count;
    service_t *service_entry;
    list_t     service_link;
    uint64_t   mark; /* last publish that reached it */
    list_t     monitor_link;

    /* durable delivery */
    bool     durable;
    uint64_t tx_seq;
    list_t   unacked;

    /* request/reply */
    list_t   calls_made;
    list_t   calls_taken;
    unsigned call_count;

    /* closing */
    bool        doomed;
    const char *doom_reason;
    list_t      doom_link;

    uint64_t frames_in, frames_out, bytes_in, bytes_out, dropped;
};

typedef struct {
    priority_t priority;
    uint64_t   expires;      /* monotonic, 0: never */
    uint64_t   wall_expires; /* the same moment, for the journal */
    bool       tracked;      /* a message, as opposed to a reply or an error */
} send_opts_t;

session_t *session_new(controller_t *c, int fd);
session_t *session_new_offline(controller_t *c, slice_t instance, uid_t owner);
void       session_close(session_t *s); /* only from the controller */
void       session_free(session_t *s);

/* Marks a client to be closed at the end of the turn. */
void session_doom(session_t *s, const char *reason);

/* Queues a frame. Returns false when it was dropped. */
bool session_send(session_t *s, msg_t *m, const send_opts_t *opts);

/* Sends a frame that the broker built, and frees the buffer. */
bool session_reply(session_t *s, buf_t *frame);
void session_error(session_t *s, const envelope_t *env, const char *code, const char *message);

void session_read(session_t *s);
void session_process(session_t *s);
void session_flush(session_t *s);
void session_ack(session_t *s, uint64_t seq);
void session_adopt(session_t *s, session_t *old); /* takes over the queue of an offline client */
void session_restore(session_t *s, msg_t *m, const send_opts_t *opts, uint64_t store_id);
void session_drop_stored(session_t *s, uint64_t store_id);

/* Stops reading from `sender` until `slow` has caught up. */
void session_wait_for(session_t *sender, session_t *slow);
bool session_is_full(const session_t *s);

/* Whether messages may still go to it. A durable client keeps getting them when its
 * connection ends, there must not be a moment in between where they are lost. */
static inline bool session_accepts(const session_t *s)
{
    return !s->doomed || (s->durable && s->state == SESSION_ACTIVE);
}
void session_stop_reading(session_t *s);

bool session_may(const session_t *s, acl_verb_t verb, slice_t object, slice_t alias);

/* Walks everything a durable client has not acknowledged, oldest first. */
void session_each_stored(session_t *s, void (*visit)(void *arg, const record_t *rec), void *arg);

/* ------------------------------------------------------------------ router */

struct service {
    list_t   members;
    unsigned count;
};

typedef struct topic_node {
    list_t   wildcard_link;
    list_t   subs;
    list_t   groups;
    unsigned sub_count;
    size_t   len;
    char     pattern[];
} topic_node_t;

typedef struct {
    controller_t *ctl;
    msg_t        *msg; /* already carries "retained":true */
    uint64_t      expires;
    uint64_t      wall_expires;
    loop_timer_t  timer; /* runs if it expires */
    size_t        topic_len;
    char          topic[];
} retained_t;

typedef struct {
    map_t    topics;    /* pattern -> topic_node_t */
    list_t   wildcards; /* the topic nodes that are patterns */
    map_t    retained;  /* topic -> retained_t */
    size_t   retained_bytes;
    map_t    instances; /* name -> session_t */
    map_t    services;  /* name -> service_t */
    uint64_t mark;
} router_t;

/* One message on its way to any number of receivers. */
typedef struct {
    session_t        *from; /* NULL: the broker itself */
    const session_t  *skip; /* does not get it, or NULL */
    const envelope_t *env;
    const char       *type;
    send_opts_t       opts;
    msg_t            *plain;   /* as received, for version 1 clients */
    msg_t            *stamped; /* with the verified sender added */
    unsigned          delivered;
    unsigned          dropped;
    unsigned          denied;
} delivery_t;

void router_init(router_t *r);
void router_free(router_t *r);

int  router_register(session_t *s); /* makes its names reachable */
void router_remove(session_t *s);

/* Returns NULL when it worked, otherwise the reason. */
const char *router_subscribe(session_t *s, slice_t pattern);
bool        router_unsubscribe(session_t *s, slice_t pattern);
void        router_send_retained(session_t *s, const slice_t *patterns, size_t count);
void        router_move_subscriptions(session_t *from, session_t *to);
void        router_list_subscriptions(const session_t *s, buf_t *out);

void router_publish(controller_t *c, delivery_t *d, slice_t topic);
void router_send(controller_t *c, delivery_t *d, slice_t target, bool one);
session_t *router_pick(controller_t *c, const session_t *from, slice_t target, acl_verb_t verb, bool *denied);

/* Both return NULL when it worked, otherwise the reason. */
const char *router_check_pattern(const session_t *s, slice_t pattern);
const char *router_retain(controller_t *c, const delivery_t *d, slice_t topic);

int  router_store_retained(controller_t *c, slice_t topic, msg_t *m, uint64_t wall_expires);
void router_drop_retained(controller_t *c, slice_t topic);

void delivery_done(delivery_t *d);

/* ----------------------------------------------------------- request/reply */

void rpc_request(session_t *s, const envelope_t *env);
void rpc_reply(session_t *s, const envelope_t *env);
void rpc_fail(session_t *caller, slice_t id, const char *code, const char *message);
void rpc_session_gone(session_t *s);

/* Requests addressed to the broker itself. */
void control_request(session_t *s, const envelope_t *env);

/* -------------------------------------------------------------- controller */

typedef struct {
    uint64_t connections, refused;
    uint64_t frames_in, frames_out, bytes_in, bytes_out;
    uint64_t dropped_full, dropped_expired, dropped_unfit;
    uint64_t unroutable, denied, malformed;
    uint64_t calls, call_timeouts;
} stats_t;

struct controller {
    config_t      cfg;
    event_loop_t *loop;
    router_t      router;
    storage_t    *storage; /* NULL: nothing is kept across restarts */
    stats_t       stats;

    io_watch_t listener;
    int        spare_fd; /* given up for a moment to refuse clients at the fd limit */
    int        lock_fd;
    bool       inherited_socket;

    list_t   sessions;
    list_t   dirty;
    list_t   ready;
    list_t   doomed;
    list_t   graveyard;
    list_t   monitors;
    unsigned active, pending, offline;
    size_t   queued_bytes;
    size_t   max_queued_fds; /* per client */

    map_t    calls;
    uint64_t next_call;
    uint64_t next_session;
    uint64_t next_store_id;

    uint64_t     started;
    loop_timer_t sync_timer;
    loop_timer_t stop_timer;
    bool         stopping;
    bool         stopped;
};

controller_t *controller_new(config_t *cfg, int inherited_fd); /* takes over `cfg` */
void          controller_free(controller_t *c);
int           controller_run_once(controller_t *c, int max_wait_ms); /* -1: until something happens */
void          controller_stop(controller_t *c);
void          controller_reconfigure(controller_t *c, config_t *cfg); /* takes over `cfg` */

void controller_on_frame(session_t *s, slice_t text);
void controller_announce(session_t *s, bool joined, const char *reason);

/* Shows a routed frame to the clients that watch all traffic. */
void controller_monitor(controller_t *c, const char *kind, const session_t *from, slice_t to,
                        unsigned delivered, slice_t frame);

void controller_store_session(session_t *s);
void controller_forget(session_t *offline); /* drops a durable client and its messages */

/* Turns a wall clock expiry into one for this run. False when it has passed. */
bool controller_expiry(uint64_t wall_expires, uint64_t *expires);

static inline const char *session_name(const session_t *s)
{
    return s->instance ? s->instance : "new client";
}
