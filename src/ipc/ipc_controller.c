/**
 ******************************************************************************
 * @file    ipc_controller.c
 * @brief   The broker: listening socket, handshake, frame dispatch, journal and
 *          shutdown.
 ******************************************************************************
 */

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "controller.h"
#include "json.h"
#include "topic.h"

#define ACCEPTS_PER_TURN 64
#define LISTEN_BACKLOG   4096 /* SOMAXCONN is only 128 with some C libraries */
#define SYNC_INTERVAL_MS 1000

static const slice_t EMPTY = { NULL, 0 };

/* --------------------------------------------------------- broker messages */

void controller_monitor(controller_t *c, const char *kind, const session_t *from, slice_t to,
                        unsigned delivered, slice_t frame)
{
    if (list_empty(&c->monitors))
        return;

    buf_t b = { 0 };
    buf_printf(&b, "{\"type\":\"monitor\",\"kind\":\"%s\",\"from\":", kind);
    json_quote(&b, slice_str(from->instance));
    buf_puts(&b, ",\"to\":");
    json_quote(&b, to);
    buf_printf(&b, ",\"delivered\":%u,\"frame\":", delivered);
    buf_add_slice(&b, frame);
    buf_puts(&b, "}");

    msg_t *m = msg_from_buf(&b, NULL);
    if (!m)
        return;
    list_each(s, &c->monitors, session_t, monitor_link)
        session_send(s, m, &(send_opts_t){ .priority = PRIO_LOW, .tracked = true });
    msg_unref(m);
}

void controller_announce(session_t *s, bool joined, const char *reason)
{
    controller_t *c = s->ctl;
    slice_t topic = joined ? SLICE(IPC_TOPIC_JOINED) : SLICE(IPC_TOPIC_LEFT);
    buf_t b = { 0 };
    envelope_t env;

    if (c->stopping)
        return;

    buf_printf(&b, "{\"type\":\"publish\",\"topic\":\"%.*s\",\"payload\":{\"instance\":", (int)topic.n, topic.p);
    json_quote(&b, slice_str(s->instance));
    buf_puts(&b, ",\"service\":");
    json_quote(&b, slice_str(s->service));
    buf_printf(&b, ",\"pid\":%d,\"uid\":%u", (int)s->pid, (unsigned)s->uid);
    if (reason)
        buf_printf(&b, ",\"reason\":\"%s\"", reason);
    buf_puts(&b, "}}");

    if (!b.failed && !envelope_parse(buf_slice(&b), &env)) {
        delivery_t d = { .skip = s, .env = &env, .type = "publish", .opts = { .priority = PRIO_NORMAL, .tracked = true } };
        router_publish(c, &d, topic);
        delivery_done(&d);
    }
    buf_free(&b);
}

/* ----------------------------------------------------------------- journal */

bool controller_expiry(uint64_t wall_expires, uint64_t *expires)
{
    uint64_t wall = wall_ms();

    *expires = 0;
    if (wall_expires == 0)
        return true;
    if (wall >= wall_expires)
        return false;
    *expires = now_ms() + (wall_expires - wall);
    return true;
}

static void put_session(const session_t *s, storage_t *st)
{
    buf_t b = { 0 };

    buf_puts(&b, "{\"service\":");
    json_quote(&b, slice_str(s->service));
    buf_printf(&b, ",\"groups\":[%u", (unsigned)s->gid); /* the access rules need them while it is away */
    for (size_t i = 0; i < s->group_count; i++)
        buf_printf(&b, ",%u", (unsigned)s->groups[i]);
    buf_puts(&b, "],\"subscriptions\":");
    router_list_subscriptions(s, &b);
    buf_puts(&b, "}");
    if (!b.failed)
        storage_append(st, &(record_t){ .type = REC_SESSION, .key = slice_str(s->instance), .id = s->uid, .body = buf_slice(&b) });
    buf_free(&b);
}

void controller_store_session(session_t *s)
{
    if (s->durable && s->ctl->storage)
        put_session(s, s->ctl->storage);
}

void controller_forget(session_t *offline)
{
    if (offline->ctl->storage)
        storage_append(offline->ctl->storage, &(record_t){ .type = REC_FORGET, .key = slice_str(offline->instance) });
    session_doom(offline, "forgotten");
}

static void append_record(void *arg, const record_t *rec)
{
    storage_append(arg, rec);
}

static void dump_state(void *arg, storage_t *st)
{
    controller_t *c = arg;

    map_each(e, &c->router.retained) {
        const retained_t *kept = e->value;
        storage_append(st, &(record_t){
            .type = REC_RETAIN, .key = map_key(e), .expires = kept->wall_expires, .body = msg_text(kept->msg) });
    }
    list_each(s, &c->sessions, session_t, link) {
        if (!s->durable)
            continue;
        put_session(s, st);
        session_each_stored(s, append_record, st);
    }
}

/* The first one is the primary group. */
static void restore_groups(session_t *s, slice_t body)
{
    slice_t key, value;
    json_iter_t it;
    uint64_t gid;

    s->gid = (gid_t)-1;
    s->group_count = 0;
    if (!json_get(body, "groups", &value) || !json_iter_init(&it, value))
        return;
    for (bool first = true; json_iter_next(&it, &key, &value) > 0; first = false) {
        if (!slice_to_u64(value, &gid))
            return;
        if (first) {
            s->gid = (gid_t)gid;
            continue;
        }
        gid_t *grown = realloc(s->groups, (s->group_count + 1) * sizeof(*grown));
        if (!grown)
            return;
        s->groups = grown;
        s->groups[s->group_count++] = (gid_t)gid;
    }
}

static void restore_session(controller_t *c, const record_t *rec)
{
    session_t *s = map_get(&c->router.instances, rec->key);
    slice_t value, text;
    json_iter_t it;

    if (s) {
        router_remove(s); /* the newest record holds the full list */
    } else if (!(s = session_new_offline(c, rec->key, (uid_t)rec->id))) {
        return;
    }

    if (!s->service && json_get(rec->body, "service", &value) && json_plain_string(value, &text))
        s->service = slice_dup(text);
    if (!s->service)
        s->service = slice_dup(EMPTY);
    if (!s->service || router_register(s) < 0)
        return;
    restore_groups(s, rec->body);
    if (json_get(rec->body, "subscriptions", &value) && json_iter_init(&it, value)) {
        while (json_iter_next(&it, &text, &value) > 0) {
            if (json_plain_string(value, &text))
                router_subscribe(s, text);
        }
    }
}

static void on_replay(void *arg, const record_t *rec)
{
    controller_t *c = arg;
    session_t *s;
    msg_t *m;

    switch (rec->type) {
    case REC_RETAIN:
        if ((m = msg_new(rec->body, NULL))) {
            router_store_retained(c, rec->key, m, rec->expires);
            msg_unref(m);
        }
        break;
    case REC_UNRETAIN:
        router_drop_retained(c, rec->key);
        break;
    case REC_SESSION:
        restore_session(c, rec);
        break;
    case REC_FORGET:
        if ((s = map_get(&c->router.instances, rec->key)))
            session_close(s);
        break;
    case REC_PUSH: {
        send_opts_t opts = { .tracked = true, .wall_expires = rec->expires, .priority = PRIO_NORMAL };
        if (rec->flags < PRIO_COUNT)
            opts.priority = (priority_t)rec->flags;
        if (rec->id > c->next_store_id)
            c->next_store_id = rec->id;
        s = map_get(&c->router.instances, rec->key);
        if (s && controller_expiry(rec->expires, &opts.expires) && (m = msg_new(rec->body, NULL))) {
            session_restore(s, m, &opts, rec->id);
            msg_unref(m);
        }
        break;
    }
    case REC_POP:
        if ((s = map_get(&c->router.instances, rec->key)))
            session_drop_stored(s, rec->id);
        break;
    }
}

static void on_sync(void *arg)
{
    controller_t *c = arg;
    storage_sync(c->storage);
}

static void write_journal(controller_t *c)
{
    if (!c->storage)
        return;
    storage_commit(c->storage);
    if (storage_wants_compaction(c->storage))
        storage_compact(c->storage, dump_state, c);
    if (storage_unsynced(c->storage) && !c->sync_timer.slot)
        event_loop_timer_start(c->loop, &c->sync_timer, SYNC_INTERVAL_MS);
}

/* --------------------------------------------------------------- handshake */

static void refuse(session_t *s, const char *reason)
{
    buf_t b = { 0 };

    LOG_WARN("refused client pid=%d uid=%u: %s", (int)s->pid, (unsigned)s->uid, reason);
    buf_printf(&b, "{\"type\":\"hello\",\"status\":\"error\",\"reason\":\"%s\"}", reason);
    session_reply(s, &b);
    s->ctl->stats.refused++;
    session_doom(s, reason);
}

/* An optional name. Returns NULL when it is fine, otherwise the reason. */
static const char *read_name(const envelope_t *env, field_t f, slice_t *out)
{
    *out = EMPTY;
    if (!(env->present & FIELD(f)))
        return NULL;
    if (!envelope_string(env, f, out) || out->n > IPC_MAX_NAME_LEN)
        return "service and instance must be plain strings of at most 127 bytes";
    if (out->n && out->p[0] == '$')
        return "names that start with $ are reserved";
    return NULL;
}

/* Collects and checks the patterns in "subscriptions". The caller frees *out. */
static const char *read_patterns(const session_t *s, const envelope_t *env, slice_t **out, size_t *count)
{
    json_iter_t it;
    slice_t key, value, text;
    size_t cap = 0;

    *out = NULL;
    *count = 0;
    if (!(env->present & FIELD(F_SUBSCRIPTIONS)))
        return NULL;
    if (!json_iter_init(&it, env->raw[F_SUBSCRIPTIONS]) || it.object)
        return "subscriptions must be an array";

    while (json_iter_next(&it, &key, &value) > 0) {
        if (!json_plain_string(value, &text))
            return "subscriptions must be plain strings";
        if (s->protocol < 2 && memchr(text.p, '*', text.n)) /* where version 1 stopped comparing */
            text.n = (size_t)((const char *)memchr(text.p, '*', text.n) - text.p) + 1;
        const char *error = router_check_pattern(s, text);
        if (error)
            return error;
        if (s->sub_count + *count >= s->ctl->cfg.max_subscriptions)
            return "too many subscriptions";
        if (*count == cap) {
            cap = cap ? cap * 2 : 16;
            slice_t *grown = realloc(*out, cap * sizeof(**out));
            if (!grown)
                return "out of memory";
            *out = grown;
        }
        (*out)[(*count)++] = text;
    }
    return NULL;
}

static bool hung_up(const session_t *s)
{
    struct pollfd p = { .fd = s->io.fd };
    return poll(&p, 1, 0) > 0 && (p.revents & (POLLHUP | POLLERR));
}

/* Makes a name free for a new client. If a durable client by that name is away,
 * `resume` gets it. Returns NULL when the name can be used. */
static const char *claim_instance(session_t *s, slice_t name, bool durable, session_t **resume)
{
    session_t *old = map_get(&s->ctl->router.instances, name);

    *resume = NULL;
    if (!old)
        return NULL;

    if (old->state == SESSION_ACTIVE) {
        /* After a quick restart the old connection may not have been cleaned up
         * yet. What the client sent on it still counts. */
        if (!hung_up(old))
            return "instance name is already in use";
        for (int i = 0; i < 64 && !old->doomed && !old->waiting_on; i++) {
            if (list_empty(&old->ready_link)) {
                session_read(old);
            } else {
                list_remove(&old->ready_link);
                session_process(old);
            }
        }
        session_doom(old, "disconnected");
        session_close(old);
        if (old->state != SESSION_OFFLINE)
            return NULL;
    }

    if (old->uid != s->uid && s->uid != 0)
        return "instance name belongs to another user";
    if (durable) {
        *resume = old;
    } else {
        controller_forget(old);
        session_close(old);
    }
    return NULL;
}

static void welcome(session_t *s, const envelope_t *env, size_t queued, bool resumed)
{
    buf_t b = { 0 };

    buf_puts(&b, "{\"type\":\"hello\",\"status\":\"ok\",\"service\":");
    json_quote(&b, slice_str(s->service));
    buf_puts(&b, ",\"instance\":");
    json_quote(&b, slice_str(s->instance));
    buf_puts(&b, ",\"subscriptions\":");
    if (s->protocol < 2 && (env->present & FIELD(F_SUBSCRIPTIONS)))
        buf_add_slice(&b, env->raw[F_SUBSCRIPTIONS]);
    else
        router_list_subscriptions(s, &b);
    buf_printf(&b, ",\"max_msg_len\":%llu",
               s->protocol < 2 ? (unsigned long long)IPC_V1_MAX_MSG_LEN
                               : (unsigned long long)s->ctl->cfg.max_message_size);
    if (s->protocol >= 2) {
        buf_printf(&b, ",\"protocol\":%u,\"broker\":\"ipc_controller " IPC_VERSION "\"", s->protocol);
        if (s->durable)
            buf_printf(&b, ",\"resumed\":%s,\"queued\":%zu", resumed ? "true" : "false", queued);
    }
    buf_puts(&b, "}");
    session_reply(s, &b);

    /* It has to be the first frame, ahead of anything kept for this client. */
    session_flush(s);
}

/* Messages reach a client through either of its names, so it needs permission for
 * both. A name that the broker made up from the other one is fine as it is. */
static bool may_use_names(const session_t *s, slice_t service, slice_t chosen_instance)
{
    if (chosen_instance.n && !session_may(s, ACL_CONNECT, chosen_instance, EMPTY))
        return false;
    return (chosen_instance.n && !service.n) || session_may(s, ACL_CONNECT, service, EMPTY);
}

/* Fills in the session from the hello. Returns NULL when it may come in. */
static const char *admit(session_t *s, const envelope_t *env, slice_t **patterns, size_t *count, session_t **resume)
{
    controller_t *c = s->ctl;
    slice_t type, service, instance, text;
    uint64_t number;
    const char *error;

    if (!envelope_string(env, F_TYPE, &type) || !slice_is(type, "hello"))
        return "expected hello";
    if ((error = read_name(env, F_SERVICE, &service)) || (error = read_name(env, F_INSTANCE, &instance)))
        return error;

    if (env->present & FIELD(F_PROTOCOL)) {
        if (!envelope_u64(env, F_PROTOCOL, &number) || number == 0)
            return "invalid protocol version";
        s->protocol = number >= IPC_PROTOCOL_VERSION ? IPC_PROTOCOL_VERSION : 1;
    }

    slice_t chosen = instance;
    char name[IPC_MAX_NAME_LEN + 32];
    if (instance.n == 0) {
        snprintf(name, sizeof(name), "%.*s-%d-%llu", service.n ? (int)service.n : 6,
                 service.n ? service.p : "client", (int)s->pid, (unsigned long long)s->id);
        name[IPC_MAX_NAME_LEN] = '\0';
        instance = slice_str(name);
    }

    s->service = slice_dup(service);
    s->instance = slice_dup(instance);
    if (!s->service || !s->instance)
        return "out of memory";
    if (!may_use_names(s, service, chosen))
        return "not allowed to connect under this name";

    bool durable = false;
    if (s->protocol >= 2) {
        s->max_msg_len = (uint32_t)c->cfg.max_message_size + IPC_STAMP_ROOM;
        if (env->present & FIELD(F_MAX_MSG_LEN)) {
            if (!envelope_u64(env, F_MAX_MSG_LEN, &number) || number < 1024)
                return "max_msg_len must be at least 1024";
            if (number < s->max_msg_len)
                s->max_msg_len = (uint32_t)number;
        }
        if (env->present & FIELD(F_OVERFLOW)) {
            if (!envelope_string(env, F_OVERFLOW, &text) || !config_parse_overflow(text, &s->overflow))
                return "overflow must be drop_new, drop_old, disconnect or block";
            /* Such a client can hold up everyone who sends to it. */
            if (s->overflow == OVERFLOW_BLOCK && !session_may(s, ACL_ADMIN, SLICE("block"), EMPTY))
                return "not allowed to block senders";
        }
        durable = envelope_true(env, F_DURABLE);
        if (durable && !(env->present & FIELD(F_INSTANCE)))
            return "a durable client needs an instance name";
    }

    if ((error = read_patterns(s, env, patterns, count)))
        return error;
    if ((error = claim_instance(s, instance, durable, resume)))
        return error;
    s->durable = durable;
    return NULL;
}

static void on_hello(session_t *s, const envelope_t *env, const char *error)
{
    controller_t *c = s->ctl;
    slice_t *patterns = NULL;
    size_t count = 0;
    session_t *old = NULL;

    if (!error)
        error = admit(s, env, &patterns, &count, &old);

    if (!error) {
        if (old) {
            if (!(env->present & FIELD(F_SUBSCRIPTIONS)))
                router_move_subscriptions(old, s);
            router_remove(old);
        }
        if (router_register(s) < 0)
            error = "out of memory";
        for (size_t i = 0; i < count && !error; i++)
            error = router_subscribe(s, patterns[i]);
    }
    if (error) {
        router_remove(s);
        refuse(s, error);
        free(patterns);
        return;
    }

    event_loop_timer_stop(c->loop, &s->timer);
    s->state = SESSION_ACTIVE;
    c->pending--;
    c->active++;

    welcome(s, env, old ? old->queued_msgs : 0, old != NULL);
    if (old) {
        session_adopt(s, old);
        session_close(old);
    }
    controller_store_session(s);
    LOG_INFO("%s joined (service=%s pid=%d uid=%u protocol=%u%s)", s->instance, s->service, (int)s->pid,
             (unsigned)s->uid, s->protocol, old ? " resumed" : "");
    controller_announce(s, true, NULL);
    router_send_retained(s, patterns, count);
    free(patterns);
}

/* ------------------------------------------------------------------ frames */

/* Moves the descriptors that belong to this frame out of the receive queue. */
static bool take_fds(session_t *s, envelope_t *env)
{
    uint64_t count;

    if (!(env->present & FIELD(F_FDS)))
        return true;
    if (!envelope_u64(env, F_FDS, &count) || count > IPC_MAX_FDS || count > s->rx_fd_count)
        return false;
    if (count == 0)
        return true;

    fdset_t *set = malloc(sizeof(*set));
    if (!set)
        return false;
    set->refs = 1;
    set->count = (unsigned)count;
    memcpy(set->fd, s->rx_fds, count * sizeof(int));
    s->rx_fd_count -= (unsigned)count;
    memmove(s->rx_fds, s->rx_fds + count, s->rx_fd_count * sizeof(int));
    env->fds = set;
    return true;
}

/* Reads priority and lifetime. Returns NULL when they are fine. */
static const char *read_options(const envelope_t *env, send_opts_t *opts)
{
    static const char *const names[] = { "high", "normal", "low" };
    slice_t text;
    uint64_t ttl;

    *opts = (send_opts_t){ .priority = PRIO_NORMAL, .tracked = true };
    if (env->present & FIELD(F_PRIORITY)) {
        int found = -1;
        for (int p = 0; envelope_string(env, F_PRIORITY, &text) && p < PRIO_COUNT; p++) {
            if (slice_is(text, names[p]))
                found = p;
        }
        if (found < 0)
            return "priority must be high, normal or low";
        opts->priority = (priority_t)found;
    }
    if (env->present & FIELD(F_TTL)) {
        if (!envelope_u64(env, F_TTL, &ttl) || ttl == 0 || ttl > INT64_MAX / 2)
            return "ttl_ms is invalid";
        opts->expires = now_ms() + ttl;
        opts->wall_expires = wall_ms() + ttl;
    }
    return NULL;
}

/* Tells the sender what became of its message, if it wants to know. */
static void report(session_t *s, const envelope_t *env, const delivery_t *d, const char *code, const char *message)
{
    buf_t b = { 0 };

    if (!envelope_true(env, F_ACK)) {
        if (code && (env->present & FIELD(F_ID)))
            session_error(s, env, code, message);
        return;
    }
    buf_puts(&b, "{\"type\":\"ack\"");
    if ((env->present & FIELD(F_ID)) && env->raw[F_ID].n <= IPC_MAX_ID_LEN)
        buf_printf(&b, ",\"id\":%.*s", (int)env->raw[F_ID].n, env->raw[F_ID].p);
    if (code)
        buf_printf(&b, ",\"status\":\"error\",\"error\":{\"code\":\"%s\",\"message\":\"%s\"}", code, message);
    else
        buf_puts(&b, ",\"status\":\"ok\"");
    if (d)
        buf_printf(&b, ",\"delivered\":%u,\"dropped\":%u", d->delivered, d->dropped);
    buf_puts(&b, "}");
    session_reply(s, &b);
}

static void publish(session_t *s, const envelope_t *env, slice_t topic, const send_opts_t *opts)
{
    controller_t *c = s->ctl;
    delivery_t d = { .from = s, .env = env, .type = "publish", .opts = *opts };

    if (!session_may(s, ACL_PUBLISH, topic, EMPTY)) {
        c->stats.denied++;
        report(s, env, NULL, "denied", "not allowed to publish on this topic");
        return;
    }
    const char *error = s->protocol >= 2 && envelope_true(env, F_RETAIN) ? router_retain(c, &d, topic) : NULL;
    if (error) {
        report(s, env, NULL, "not_retained", error);
        return;
    }
    router_publish(c, &d, topic);
    if (d.delivered + d.dropped == 0)
        c->stats.unroutable++;
    controller_monitor(c, "publish", s, topic, d.delivered, env->text);
    report(s, env, &d, NULL, NULL);
    delivery_done(&d);
}

static void send_direct(session_t *s, const envelope_t *env, slice_t target, const send_opts_t *opts, bool one)
{
    controller_t *c = s->ctl;
    delivery_t d = { .from = s, .env = env, .type = "send", .opts = *opts };

    router_send(c, &d, target, one);
    controller_monitor(c, "send", s, target, d.delivered, env->text);
    if (d.delivered + d.dropped > 0) {
        report(s, env, &d, NULL, NULL);
    } else if (d.denied) {
        c->stats.denied++;
        report(s, env, &d, "denied", "not allowed to send to this service");
    } else {
        c->stats.unroutable++;
        report(s, env, &d, "no_route", "no such service or instance");
    }
    delivery_done(&d);
}

static void on_publish(session_t *s, const envelope_t *env)
{
    slice_t topic;
    send_opts_t opts;
    const char *error = read_options(env, &opts);

    if (!envelope_string(env, F_TOPIC, &topic) || topic.n == 0 || topic.n > IPC_MAX_TOPIC_LEN)
        error = "topic is missing or invalid";
    else if (topic.p[0] == '$')
        error = "topics that start with $ are reserved";
    else if (topic_has_wildcard(topic))
        error = "a message needs a topic without wildcards";
    if (error)
        report(s, env, NULL, "bad_request", error);
    else
        publish(s, env, topic, &opts);
}

static void on_send(session_t *s, const envelope_t *env)
{
    slice_t target, mode = SLICE("all");
    send_opts_t opts;
    const char *error = read_options(env, &opts);

    if (!envelope_string(env, F_TARGET, &target) || target.n == 0)
        error = "target is missing or invalid";
    if ((env->present & FIELD(F_DELIVER)) &&
        (!envelope_string(env, F_DELIVER, &mode) || (!slice_is(mode, "one") && !slice_is(mode, "all"))))
        error = "deliver must be one or all";
    if (error)
        report(s, env, NULL, "bad_request", error);
    else
        send_direct(s, env, target, &opts, slice_is(mode, "one"));
}

static void change_subscriptions(session_t *s, const envelope_t *env, bool add)
{
    slice_t *patterns;
    size_t count;
    const char *error = read_patterns(s, env, &patterns, &count);

    if (!error && count == 0)
        error = "subscriptions is missing or empty";
    for (size_t i = 0; i < count && !error; i++) {
        if (add)
            error = router_subscribe(s, patterns[i]);
        else
            router_unsubscribe(s, patterns[i]);
    }

    if (error) {
        bool denied = strncmp(error, "not allowed", 11) == 0;
        s->ctl->stats.denied += denied;
        session_error(s, env, denied ? "denied" : "bad_request", error);
    } else {
        buf_t b = { 0 };
        buf_puts(&b, "{\"type\":\"ack\"");
        if ((env->present & FIELD(F_ID)) && env->raw[F_ID].n <= IPC_MAX_ID_LEN)
            buf_printf(&b, ",\"id\":%.*s", (int)env->raw[F_ID].n, env->raw[F_ID].p);
        buf_puts(&b, ",\"status\":\"ok\"}");
        session_reply(s, &b);
        controller_store_session(s);
        if (add)
            router_send_retained(s, patterns, count);
    }
    free(patterns);
}

static void on_subscribe(session_t *s, const envelope_t *env)
{
    change_subscriptions(s, env, true);
}

static void on_unsubscribe(session_t *s, const envelope_t *env)
{
    change_subscriptions(s, env, false);
}

static void on_ack(session_t *s, const envelope_t *env)
{
    uint64_t seq;
    if (envelope_u64(env, F_SEQ, &seq))
        session_ack(s, seq);
}

static void on_ping(session_t *s, const envelope_t *env)
{
    buf_t b = { 0 };
    buf_puts(&b, "{\"type\":\"pong\"");
    if ((env->present & FIELD(F_ID)) && env->raw[F_ID].n <= IPC_MAX_ID_LEN)
        buf_printf(&b, ",\"id\":%.*s", (int)env->raw[F_ID].n, env->raw[F_ID].p);
    buf_puts(&b, "}");
    session_reply(s, &b);
}

static const struct {
    const char *type;
    void (*handle)(session_t *s, const envelope_t *env);
} HANDLERS[] = {
    { "publish", on_publish },       { "send", on_send },   { "request", rpc_request },
    { "reply", rpc_reply },          { "ack", on_ack },     { "subscribe", on_subscribe },
    { "unsubscribe", on_unsubscribe }, { "ping", on_ping },
};

/* Version 1 knows two kinds of messages and gets no feedback on either. A field
 * of any other name belongs to the application. */
static void on_v1_frame(session_t *s, const envelope_t *env)
{
    const send_opts_t opts = { .priority = PRIO_NORMAL, .tracked = true };
    slice_t name;

    if (envelope_string(env, F_TARGET, &name) && name.n) {
        send_direct(s, env, name, &opts, false);
    } else if (envelope_string(env, F_TOPIC, &name) && name.n && name.p[0] != '$') {
        publish(s, env, name, &opts);
    } else {
        s->ctl->stats.malformed++;
        LOG_WARN("%s: dropping a message without topic or target", s->instance);
    }
}

void controller_on_frame(session_t *s, slice_t text)
{
    envelope_t env;
    slice_t type;
    const char *error = envelope_parse(text, &env);

    if (s->state == SESSION_HANDSHAKE) {
        on_hello(s, &env, error);
        return;
    }
    if (error) {
        s->ctl->stats.malformed++;
        LOG_WARN("%s: dropping a frame: %s", s->instance, error);
        session_error(s, NULL, "bad_request", error);
        return;
    }
    if (s->protocol < 2) {
        env.present &= ~FIELD(F_ACK) & ~FIELD(F_ID); /* not ours in version 1 */
        on_v1_frame(s, &env);
        return;
    }

    if (!take_fds(s, &env)) {
        session_error(s, &env, "bad_request", "fds does not match the descriptors received");
        session_doom(s, "wrong number of descriptors");
        return;
    }
    if (!(env.present & FIELD(F_TYPE)))
        type = env.present & FIELD(F_TARGET) ? SLICE("send") : SLICE("publish");
    else if (!envelope_string(&env, F_TYPE, &type))
        type = EMPTY;

    bool handled = false;
    for (size_t i = 0; i < ARRAY_LEN(HANDLERS) && !handled; i++) {
        if (slice_is(type, HANDLERS[i].type)) {
            HANDLERS[i].handle(s, &env);
            handled = true;
        }
    }
    if (!handled)
        session_error(s, &env, "bad_request", "unknown frame type");
    fdset_unref(env.fds);
}

/* ----------------------------------------------------------- new clients */

static void turn_away(int fd, const char *reason)
{
    char frame[256];
    int n = snprintf(frame + IPC_FRAME_HEADER, sizeof(frame) - IPC_FRAME_HEADER,
                     "{\"type\":\"hello\",\"status\":\"error\",\"reason\":\"%s\"}", reason);

    frame_put_header(frame, (uint32_t)n);
    ssize_t ignored = send(fd, frame, (size_t)n + IPC_FRAME_HEADER, MSG_NOSIGNAL | MSG_DONTWAIT);
    (void)ignored;
    close(fd);
    LOG_WARN("turned a client away: %s", reason);
}

static size_t clients_of(const controller_t *c, uid_t uid)
{
    size_t count = 0;
    list_each(s, &c->sessions, session_t, link)
        count += s->io.fd >= 0 && s->uid == uid;
    return count;
}

/* Whoever has been silent the longest makes room, so that connections that never
 * say hello cannot keep real clients out. */
static void evict_oldest_pending(controller_t *c)
{
    list_each(s, &c->sessions, session_t, link) {
        if (s->state == SESSION_HANDSHAKE && !s->doomed) {
            refuse(s, "too many pending clients");
            return;
        }
    }
}

static void on_connection(void *arg, uint32_t events)
{
    controller_t *c = arg;
    (void)events;

    for (int i = 0; i < ACCEPTS_PER_TURN; i++) {
        int fd = accept4(c->listener.fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if ((errno == EMFILE || errno == ENFILE) && c->spare_fd >= 0) {
                /* Without this the client would stay in the backlog and wake us
                 * up forever. */
                close(c->spare_fd);
                fd = accept4(c->listener.fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (fd >= 0)
                    turn_away(fd, "too many open files");
                c->spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
            } else if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED) {
                LOG_WARN("accept failed: %s", strerror(errno));
            }
            return;
        }

        c->stats.connections++;
        if (c->active + c->pending >= c->cfg.max_clients) {
            c->stats.refused++;
            turn_away(fd, "too many clients");
            continue;
        }
        if (c->pending >= c->cfg.max_pending)
            evict_oldest_pending(c);

        session_t *s = session_new(c, fd);
        if (!s) {
            turn_away(fd, "out of memory");
            continue;
        }
        if (s->uid != 0 && clients_of(c, s->uid) > c->cfg.max_clients_per_user)
            refuse(s, "too many clients of this user");
    }
}

/* -------------------------------------------------------------- the socket */

static int take_lock(const char *socket_path)
{
    char path[sizeof(((struct sockaddr_un *)0)->sun_path) + 8];
    snprintf(path, sizeof(path), "%s.lock", socket_path);

    for (;;) {
        struct stat ours, current;
        int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0) {
            LOG_ERROR("cannot create %s: %s", path, strerror(errno));
            return -1;
        }
        if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
            LOG_ERROR("another broker is using %s", socket_path);
            close(fd);
            return -1;
        }
        /* The last owner may have removed the file just before we got the lock. */
        if (fstat(fd, &ours) == 0 && stat(path, &current) == 0 && ours.st_ino == current.st_ino)
            return fd;
        close(fd);
    }
}

static int open_listener(controller_t *c)
{
    const config_t *cfg = &c->cfg;
    const char *path = cfg->socket_path;
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    struct stat info;

    if (strlen(path) >= sizeof(addr.sun_path)) {
        LOG_ERROR("socket path is too long: %s", path);
        return -1;
    }
    memcpy(addr.sun_path, path, strlen(path) + 1);
    if ((c->lock_fd = take_lock(path)) < 0)
        return -1;

    if (lstat(path, &info) == 0) {
        if (!S_ISSOCK(info.st_mode)) {
            LOG_ERROR("%s exists and is not a socket", path);
            return -1;
        }
        /* Version 1 brokers do not take the lock, so ask the socket as well. */
        int probe = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        bool alive = probe >= 0 && connect(probe, (struct sockaddr *)&addr, sizeof(addr)) == 0;
        if (probe >= 0)
            close(probe);
        if (alive) {
            LOG_ERROR("another broker is listening on %s", path);
            return -1;
        }
        unlink(path); /* left over from a crash */
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        LOG_ERROR("socket failed: %s", strerror(errno));
        return -1;
    }

    /* With the umask the mode is right from the start, not a moment later. */
    mode_t old = umask((mode_t)(0777 & ~cfg->socket_mode));
    int rc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    umask(old);
    if (rc < 0) {
        LOG_ERROR("cannot bind %s: %s", path, strerror(errno));
        close(fd);
        return -1;
    }

    if (cfg->socket_group) {
        const struct group *gr = getgrnam(cfg->socket_group);
        if (!gr || chown(path, (uid_t)-1, gr->gr_gid) < 0) {
            LOG_ERROR("cannot give %s to group %s", path, cfg->socket_group);
            unlink(path);
            close(fd);
            return -1;
        }
    }
    if (listen(fd, LISTEN_BACKLOG) < 0) {
        LOG_ERROR("listen failed: %s", strerror(errno));
        unlink(path);
        close(fd);
        return -1;
    }
    return fd;
}

/* --------------------------------------------------------------- lifecycle */

static void on_stop_timeout(void *arg)
{
    controller_t *c = arg;
    LOG_WARN("some clients did not take their last messages");
    c->stopped = true;
}

/* Clients that do not fetch their descriptors must not use up the ones that new
 * connections need. */
static size_t queued_fd_limit(void)
{
    struct rlimit limit = { .rlim_cur = 1024 };
    getrlimit(RLIMIT_NOFILE, &limit);
    if (limit.rlim_cur >= 4096)
        return 256;
    return limit.rlim_cur < IPC_MAX_FDS * 16 ? IPC_MAX_FDS : (size_t)limit.rlim_cur / 16;
}

controller_t *controller_new(config_t *cfg, int inherited_fd)
{
    controller_t *c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;

    c->cfg = *cfg;
    memset(cfg, 0, sizeof(*cfg));
    c->started = now_ms();
    c->listener = (io_watch_t){ .fd = -1, .handler = on_connection, .arg = c };
    c->lock_fd = -1;
    c->spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    c->max_queued_fds = queued_fd_limit();
    c->sync_timer = (loop_timer_t){ .handler = on_sync, .arg = c };
    c->stop_timer = (loop_timer_t){ .handler = on_stop_timeout, .arg = c };
    list_init(&c->sessions);
    list_init(&c->dirty);
    list_init(&c->ready);
    list_init(&c->doomed);
    list_init(&c->graveyard);
    list_init(&c->monitors);
    router_init(&c->router);

    if (!(c->loop = event_loop_new()))
        goto fail;
    if (c->cfg.state_dir && !(c->storage = storage_open(c->cfg.state_dir, c->cfg.fsync, on_replay, c)))
        goto fail;

    c->inherited_socket = inherited_fd >= 0;
    c->listener.fd = inherited_fd >= 0 ? inherited_fd : open_listener(c);
    if (c->listener.fd < 0 || event_loop_watch(c->loop, &c->listener, EPOLLIN) < 0)
        goto fail;

    LOG_INFO("listening on %s", c->inherited_socket ? "the socket from the service manager" : c->cfg.socket_path);
    return c;

fail:
    controller_free(c);
    return NULL;
}

static void bury_closed(controller_t *c)
{
    while (!list_empty(&c->graveyard)) {
        session_t *s = list_first(&c->graveyard, session_t, link);
        list_remove(&s->link);
        session_free(s);
    }
}

void controller_free(controller_t *c)
{
    if (!c)
        return;

    if (c->loop) {
        c->stopping = true; /* no more announcements */
        list_each_safe(s, next, &c->sessions, session_t, link) {
            if (!s->doom_reason)
                s->doom_reason = "the broker stops";
            session_close(s);
        }
        list_each_safe(s, next, &c->sessions, session_t, link)
            session_close(s); /* durable ones went offline the first time */
        bury_closed(c);
    }
    storage_close(c->storage);
    router_free(&c->router);
    map_free(&c->calls);

    if (c->listener.fd >= 0) {
        if (!c->inherited_socket)
            unlink(c->cfg.socket_path);
        close(c->listener.fd);
    }
    if (c->lock_fd >= 0) {
        char path[sizeof(((struct sockaddr_un *)0)->sun_path) + 8];
        snprintf(path, sizeof(path), "%s.lock", c->cfg.socket_path);
        unlink(path);
        close(c->lock_fd);
    }
    if (c->spare_fd >= 0)
        close(c->spare_fd);
    event_loop_free(c->loop);
    config_free(&c->cfg);
    free(c);
}

void controller_stop(controller_t *c)
{
    if (c->stopping) {
        c->stopped = true; /* asked twice, so do not wait for anyone */
        return;
    }

    c->stopping = true;
    event_loop_unwatch(c->loop, &c->listener);
    list_each(s, &c->sessions, session_t, link) {
        if (s->state == SESSION_OFFLINE)
            continue;
        session_stop_reading(s);
        if (s->protocol >= 2) {
            buf_t b = { 0 };
            buf_puts(&b, "{\"type\":\"bye\",\"reason\":\"the broker is stopping\"}");
            session_reply(s, &b);
        }
    }
    event_loop_timer_start(c->loop, &c->stop_timer, c->cfg.shutdown_timeout_ms);
}

void controller_reconfigure(controller_t *c, config_t *cfg)
{
    config_t old = c->cfg;

    c->cfg = *cfg;
    /* These only take effect at startup, so keep telling the truth about them. */
    c->cfg.socket_path = old.socket_path;
    c->cfg.socket_group = old.socket_group;
    c->cfg.socket_mode = old.socket_mode;
    c->cfg.state_dir = old.state_dir;
    c->cfg.fsync = old.fsync;

    old.socket_path = cfg->socket_path;
    old.socket_group = cfg->socket_group;
    old.state_dir = cfg->state_dir;
    config_free(&old);
    memset(cfg, 0, sizeof(*cfg));
}

static void run_ready(controller_t *c)
{
    list_t batch;

    list_init(&batch);
    list_splice_front(&batch, &c->ready);
    while (!list_empty(&batch)) {
        session_t *s = list_first(&batch, session_t, ready_link);
        list_remove(&s->ready_link);
        if (!s->doomed)
            session_process(s);
    }
}

static bool all_flushed(const controller_t *c)
{
    list_each(s, &c->sessions, session_t, link) {
        if (s->want_write || !list_empty(&s->dirty_link))
            return false;
    }
    return true;
}

/* Ends a turn. The journal comes first, so that nothing is confirmed to a client
 * before it has been written. */
static void settle(controller_t *c)
{
    list_t batch;

    write_journal(c);

    list_init(&batch);
    list_splice_front(&batch, &c->dirty);
    while (!list_empty(&batch))
        session_flush(list_first(&batch, session_t, dirty_link));

    while (!list_empty(&c->doomed))
        session_close(list_first(&c->doomed, session_t, doom_link));
    bury_closed(c);

    if (c->stopping && list_empty(&c->dirty) && all_flushed(c))
        c->stopped = true;
}

int controller_run_once(controller_t *c, int max_wait_ms)
{
    bool busy = !list_empty(&c->ready) || !list_empty(&c->dirty) || !list_empty(&c->doomed);

    if (event_loop_run_once(c->loop, busy ? 0 : max_wait_ms) < 0)
        return -1;
    run_ready(c);
    settle(c);
    return 0;
}
