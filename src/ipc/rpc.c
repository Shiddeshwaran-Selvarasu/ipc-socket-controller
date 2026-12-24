/**
 ******************************************************************************
 * @file    rpc.c
 * @brief   Request/reply. The broker gives every request an id of its own, so
 *          two callers can use the same id, and only the client that was asked
 *          can answer. Every request gets exactly one reply: from the client, or
 *          an error from the broker.
 ******************************************************************************
 */

#include <stdlib.h>

#include "controller.h"
#include "json.h"

#define MAX_TIMEOUT_MS (24ULL * 3600 * 1000)

typedef struct {
    uint64_t     id;
    session_t   *caller;
    session_t   *callee;
    list_t       caller_link;
    list_t       callee_link;
    loop_timer_t timer;
    size_t       caller_id_len;
    char         caller_id[]; /* as the caller wrote it, quotes included */
} call_t;

static slice_t call_key(const uint64_t *id)
{
    return (slice_t){ (const char *)id, sizeof(*id) };
}

static void call_free(call_t *call)
{
    controller_t *c = call->caller->ctl;

    map_remove(&c->calls, call_key(&call->id));
    event_loop_timer_stop(c->loop, &call->timer);
    list_remove(&call->caller_link);
    list_remove(&call->callee_link);
    call->caller->call_count--;
    free(call);
}

void rpc_fail(session_t *caller, slice_t id, const char *code, const char *message)
{
    buf_t b = { 0 };
    buf_printf(&b, "{\"type\":\"reply\",\"id\":%.*s,\"from\":\"" IPC_BROKER_NAME "\",\"status\":\"error\","
                   "\"error\":{\"code\":\"%s\",\"message\":\"%s\"}}",
               (int)id.n, id.p, code, message);
    session_reply(caller, &b);
}

static void call_fail(call_t *call, const char *code, const char *message)
{
    rpc_fail(call->caller, (slice_t){ call->caller_id, call->caller_id_len }, code, message);
    call_free(call);
}

static void on_timeout(void *arg)
{
    call_t *call = arg;
    call->caller->ctl->stats.call_timeouts++;
    call_fail(call, "timeout", "no reply in time");
}

static call_t *call_new(session_t *caller, session_t *callee, slice_t id, uint64_t timeout_ms)
{
    controller_t *c = caller->ctl;
    call_t *call = calloc(1, sizeof(*call) + id.n);
    if (!call)
        return NULL;

    call->id = ++c->next_call;
    call->caller = caller;
    call->callee = callee;
    call->caller_id_len = id.n;
    memcpy(call->caller_id, id.p, id.n);
    call->timer.handler = on_timeout;
    call->timer.arg = call;

    if (map_put(&c->calls, call_key(&call->id), call) < 0) {
        free(call);
        return NULL;
    }
    list_push_back(&caller->calls_made, &call->caller_link);
    list_push_back(&callee->calls_taken, &call->callee_link);
    caller->call_count++;
    if (event_loop_timer_start(c->loop, &call->timer, timeout_ms) < 0) {
        call_free(call);
        return NULL;
    }
    return call;
}

/* Forwards a frame with some fields replaced. */
static bool forward(session_t *to, const envelope_t *env, uint32_t drop, buf_t *extra)
{
    buf_t frame = { 0 };

    envelope_rewrite(&frame, env, drop, buf_slice(extra));
    frame.failed |= extra->failed;
    buf_free(extra);

    msg_t *m = msg_from_buf(&frame, env->fds);
    bool fits = m && m->len <= to->max_msg_len && (!m->fds || to->protocol >= 2);
    bool ok = fits && session_send(to, m, &(send_opts_t){ .priority = PRIO_NORMAL });
    msg_unref(m);
    return ok;
}

void rpc_request(session_t *s, const envelope_t *env)
{
    controller_t *c = s->ctl;
    slice_t id = env->raw[F_ID];
    slice_t target;
    uint64_t timeout = c->cfg.call_timeout_ms;

    if (!(env->present & FIELD(F_ID)) || id.n > IPC_MAX_ID_LEN || strchr("{[tfn", id.p[0])) {
        session_error(s, NULL, "bad_request", "a request needs an id: a string or a number");
        return;
    }
    if (!envelope_string(env, F_TARGET, &target)) {
        rpc_fail(s, id, "bad_request", "target is missing or invalid");
        return;
    }
    if ((env->present & FIELD(F_TIMEOUT)) && (!envelope_u64(env, F_TIMEOUT, &timeout) || timeout == 0)) {
        rpc_fail(s, id, "bad_request", "timeout_ms is invalid");
        return;
    }
    if (timeout > MAX_TIMEOUT_MS)
        timeout = MAX_TIMEOUT_MS;

    c->stats.calls++;
    if (slice_is(target, IPC_BROKER_NAME)) {
        control_request(s, env);
        return;
    }
    if (s->call_count >= c->cfg.max_calls) {
        rpc_fail(s, id, "overloaded", "too many requests are waiting for a reply");
        return;
    }

    bool denied;
    session_t *callee = router_pick(c, s, target, ACL_CALL, &denied);
    if (!callee) {
        c->stats.unroutable += !denied;
        c->stats.denied += denied;
        rpc_fail(s, id, denied ? "denied" : "no_route", denied ? "not allowed to call this service"
                                                               : "no such service or instance");
        return;
    }
    if (session_is_full(callee)) {
        rpc_fail(s, id, "overloaded", "the receiver is too far behind");
        return;
    }

    call_t *call = call_new(s, callee, id, timeout);
    if (!call) {
        rpc_fail(s, id, "overloaded", "out of memory");
        return;
    }

    buf_t extra = { 0 };
    buf_printf(&extra, "\"id\":\"%llu\",\"from\":", (unsigned long long)call->id);
    json_quote(&extra, slice_str(s->instance));
    bool ok = forward(callee, env, FIELD(F_ID) | FIELD(F_FROM), &extra);
    controller_monitor(c, "request", s, slice_str(callee->instance), ok, env->text);
    if (!ok)
        call_fail(call, "undeliverable", "the receiver cannot take this request");
}

void rpc_reply(session_t *s, const envelope_t *env)
{
    slice_t text;
    uint64_t id;
    call_t *call = NULL;

    if (envelope_string(env, F_ID, &text) && slice_to_u64(text, &id))
        call = map_get(&s->ctl->calls, call_key(&id));
    if (!call || call->callee != s) {
        LOG_DEBUG("%s: reply to a request that is over", s->instance);
        return;
    }

    buf_t extra = { 0 };
    buf_printf(&extra, "\"id\":%.*s,\"from\":", (int)call->caller_id_len, call->caller_id);
    json_quote(&extra, slice_str(s->instance));
    if (!(env->present & FIELD(F_STATUS)))
        buf_puts(&extra, ",\"status\":\"ok\"");

    bool ok = forward(call->caller, env, FIELD(F_ID) | FIELD(F_FROM), &extra);
    controller_monitor(s->ctl, "reply", s, slice_str(call->caller->instance), ok, env->text);
    if (ok)
        call_free(call);
    else
        call_fail(call, "undeliverable", "the caller cannot take this reply");
}

void rpc_session_gone(session_t *s)
{
    while (!list_empty(&s->calls_made))
        call_free(list_first(&s->calls_made, call_t, caller_link));
    while (!list_empty(&s->calls_taken))
        call_fail(list_first(&s->calls_taken, call_t, callee_link), "disconnected", "the receiver went away");
}
