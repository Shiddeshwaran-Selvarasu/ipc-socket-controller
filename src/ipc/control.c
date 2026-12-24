/**
 ******************************************************************************
 * @file    control.c
 * @brief   Requests addressed to "$broker": introspection and administration.
 ******************************************************************************
 */

#include <unistd.h>

#include "controller.h"
#include "json.h"

/* A handler writes its result as JSON. Returning a text means it failed. */
typedef const char *(*method_t)(session_t *s, slice_t args, buf_t *out);

static bool string_arg(slice_t args, const char *key, slice_t *out)
{
    slice_t value;
    return args.n && json_get(args, key, &value) && json_plain_string(value, out);
}

static const char *method_ping(session_t *s, slice_t args, buf_t *out)
{
    (void)s;
    (void)args;
    buf_puts(out, "\"pong\"");
    return NULL;
}

static const char *method_info(session_t *s, slice_t args, buf_t *out)
{
    const controller_t *c = s->ctl;
    const config_t *cfg = &c->cfg;

    (void)args;
    buf_printf(out, "{\"version\":\"" IPC_VERSION "\",\"protocol\":%d,\"pid\":%d,\"uptime_ms\":%llu,",
               IPC_PROTOCOL_VERSION, (int)getpid(), (unsigned long long)(now_ms() - c->started));
    buf_puts(out, "\"socket\":");
    json_quote(out, slice_str(cfg->socket_path));
    buf_printf(out, ",\"persistent\":%s,\"limits\":{\"clients\":%llu,\"message_size\":%llu,"
                    "\"queue_messages\":%llu,\"queue_bytes\":%llu,\"total_bytes\":%llu}}",
               c->storage ? "true" : "false", (unsigned long long)cfg->max_clients,
               (unsigned long long)cfg->max_message_size, (unsigned long long)cfg->queue_max_messages,
               (unsigned long long)cfg->queue_max_bytes, (unsigned long long)cfg->queue_total_bytes);
    return NULL;
}

static const char *method_stats(session_t *s, slice_t args, buf_t *out)
{
    const controller_t *c = s->ctl;
    const stats_t *st = &c->stats;
    const struct {
        const char *name;
        uint64_t    value;
    } counters[] = {
        { "clients", c->active },
        { "clients_offline", c->offline },
        { "connections", st->connections },
        { "refused", st->refused },
        { "frames_in", st->frames_in },
        { "frames_out", st->frames_out },
        { "bytes_in", st->bytes_in },
        { "bytes_out", st->bytes_out },
        { "queued_bytes", c->queued_bytes },
        { "dropped_full", st->dropped_full },
        { "dropped_expired", st->dropped_expired },
        { "dropped_unfit", st->dropped_unfit },
        { "unroutable", st->unroutable },
        { "denied", st->denied },
        { "malformed", st->malformed },
        { "calls", st->calls },
        { "calls_open", c->calls.count },
        { "call_timeouts", st->call_timeouts },
        { "retained", c->router.retained.count },
        { "retained_bytes", c->router.retained_bytes },
        { "journal_bytes", c->storage ? storage_size(c->storage) : 0 },
    };

    (void)args;
    for (size_t i = 0; i < ARRAY_LEN(counters); i++)
        buf_printf(out, "%s\"%s\":%llu", i ? "," : "{", counters[i].name, (unsigned long long)counters[i].value);
    buf_puts(out, "}");
    return NULL;
}

static const char *method_clients(session_t *s, slice_t args, buf_t *out)
{
    const char *separator = "";

    (void)args;
    buf_puts(out, "[");
    list_each(it, &s->ctl->sessions, session_t, link) {
        if (it->state == SESSION_HANDSHAKE)
            continue;
        buf_printf(out, "%s{\"instance\":", separator);
        json_quote(out, slice_str(it->instance));
        buf_puts(out, ",\"service\":");
        json_quote(out, slice_str(it->service));
        buf_printf(out, ",\"online\":%s,\"durable\":%s,\"protocol\":%u,\"pid\":%d,\"uid\":%u,"
                        "\"since_ms\":%llu,\"queued\":%zu,\"queued_bytes\":%zu,\"received\":%llu,"
                        "\"sent\":%llu,\"dropped\":%llu,\"subscriptions\":",
                   it->state == SESSION_ACTIVE ? "true" : "false", it->durable ? "true" : "false",
                   it->protocol, (int)it->pid, (unsigned)it->uid, (unsigned long long)(now_ms() - it->since),
                   it->queued_msgs, it->queued_bytes, (unsigned long long)it->frames_in,
                   (unsigned long long)it->frames_out, (unsigned long long)it->dropped);
        router_list_subscriptions(it, out);
        buf_puts(out, "}");
        separator = ",";
    }
    buf_puts(out, "]");
    return NULL;
}

static const char *method_services(session_t *s, slice_t args, buf_t *out)
{
    const char *separator = "";

    (void)args;
    buf_puts(out, "{");
    map_each(e, &s->ctl->router.services) {
        const service_t *svc = e->value;
        const char *inner = "";

        buf_puts(out, separator);
        json_quote(out, map_key(e));
        buf_puts(out, ":[");
        list_each(member, &svc->members, session_t, service_link) {
            buf_puts(out, inner);
            json_quote(out, slice_str(member->instance));
            inner = ",";
        }
        buf_puts(out, "]");
        separator = ",";
    }
    buf_puts(out, "}");
    return NULL;
}

static const char *method_topics(session_t *s, slice_t args, buf_t *out)
{
    const char *separator = "";

    (void)args;
    buf_puts(out, "{");
    map_each(e, &s->ctl->router.topics) {
        const topic_node_t *node = e->value;
        buf_puts(out, separator);
        json_quote(out, map_key(e));
        buf_printf(out, ":%u", node->sub_count);
        separator = ",";
    }
    buf_puts(out, "}");
    return NULL;
}

static const char *method_retained(session_t *s, slice_t args, buf_t *out)
{
    const char *separator = "";

    (void)args;
    buf_puts(out, "{");
    map_each(e, &s->ctl->router.retained) {
        const retained_t *kept = e->value;
        buf_puts(out, separator);
        json_quote(out, map_key(e));
        buf_printf(out, ":%u", kept->msg->len);
        separator = ",";
    }
    buf_puts(out, "}");
    return NULL;
}

static const char *method_monitor(session_t *s, slice_t args, buf_t *out)
{
    slice_t enable;

    list_remove(&s->monitor_link);
    if (!args.n || !json_get(args, "enable", &enable) || !slice_is(enable, "false"))
        list_push_back(&s->ctl->monitors, &s->monitor_link);
    buf_puts(out, "true");
    return NULL;
}

static const char *method_kick(session_t *s, slice_t args, buf_t *out)
{
    slice_t name;
    session_t *victim = NULL;

    if (string_arg(args, "instance", &name))
        victim = map_get(&s->ctl->router.instances, name);
    if (!victim || victim->state != SESSION_ACTIVE)
        return "no such instance is connected";
    session_doom(victim, "kicked");
    buf_puts(out, "true");
    return NULL;
}

static const char *method_forget(session_t *s, slice_t args, buf_t *out)
{
    slice_t name;
    session_t *away = NULL;

    if (string_arg(args, "instance", &name))
        away = map_get(&s->ctl->router.instances, name);
    if (!away || away->state != SESSION_OFFLINE)
        return "no such instance is offline";
    controller_forget(away);
    buf_puts(out, "true");
    return NULL;
}

static const struct {
    const char *name;
    method_t    run;
    bool        admin;
} METHODS[] = {
    { "ping", method_ping, false },         { "info", method_info, false },
    { "stats", method_stats, false },       { "clients", method_clients, false },
    { "services", method_services, false }, { "topics", method_topics, false },
    { "retained", method_retained, false }, { "monitor", method_monitor, true },
    { "kick", method_kick, true },          { "forget", method_forget, true },
};

void control_request(session_t *s, const envelope_t *env)
{
    slice_t id = env->raw[F_ID];
    slice_t name = { NULL, 0 };

    envelope_string(env, F_METHOD, &name);
    for (size_t i = 0; i < ARRAY_LEN(METHODS); i++) {
        if (!slice_is(name, METHODS[i].name))
            continue;
        const slice_t none = { NULL, 0 };
        bool allowed = METHODS[i].admin ? session_may(s, ACL_ADMIN, name, none)
                                        : session_may(s, ACL_CALL, SLICE(IPC_BROKER_NAME), none);
        if (!allowed) {
            s->ctl->stats.denied++;
            rpc_fail(s, id, "denied", METHODS[i].admin ? "this method is for administrators"
                                                       : "not allowed to call this service");
            return;
        }

        buf_t b = { 0 };
        buf_printf(&b, "{\"type\":\"reply\",\"id\":%.*s,\"from\":\"" IPC_BROKER_NAME "\",\"status\":\"ok\",\"payload\":",
                   (int)id.n, id.p);
        const char *error = METHODS[i].run(s, env->raw[F_PAYLOAD], &b);
        if (error) {
            buf_free(&b);
            rpc_fail(s, id, "failed", error);
            return;
        }
        buf_puts(&b, "}");
        if (b.len > s->max_msg_len) {
            buf_free(&b);
            rpc_fail(s, id, "undeliverable", "the reply is larger than the caller accepts");
            return;
        }
        if (!session_reply(s, &b))
            rpc_fail(s, id, "overloaded", "too many replies are waiting to be read");
        return;
    }
    rpc_fail(s, id, "no_method", "the broker has no such method");
}
