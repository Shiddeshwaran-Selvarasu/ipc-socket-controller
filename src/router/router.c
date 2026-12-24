/**
 ******************************************************************************
 * @file    router.c
 * @brief   Who gets a message: topics, groups, services and instances, plus the
 *          retained message of each topic.
 ******************************************************************************
 */

#include <stdlib.h>

#include "controller.h"
#include "json.h"
#include "topic.h"

/* Fields that only concern the sender and the broker. */
#define HOP_FIELDS                                                             \
    (FIELD(F_FROM) | FIELD(F_ID) | FIELD(F_ACK) | FIELD(F_DELIVER) | FIELD(F_SEQ) | \
     FIELD(F_RETAINED) | FIELD(F_REDELIVERED))

/* Subscribers that share the messages: each one goes to a single member. */
typedef struct {
    list_t   link;
    list_t   members;
    unsigned count;
    char     name[];
} group_t;

typedef struct {
    list_t        session_link;
    list_t        node_link; /* in the topic node, or in the group */
    session_t    *session;
    topic_node_t *node;
    group_t      *group;
} sub_t;

void router_init(router_t *r)
{
    memset(r, 0, sizeof(*r));
    list_init(&r->wildcards);
}

void router_free(router_t *r)
{
    map_each(e, &r->retained) {
        retained_t *kept = e->value;
        msg_unref(kept->msg);
        free(kept);
    }
    map_free(&r->retained);
    map_free(&r->topics);
    map_free(&r->instances);
    map_free(&r->services);
}

/* ------------------------------------------------------------------- names */

int router_register(session_t *s)
{
    router_t *r = &s->ctl->router;

    if (map_put(&r->instances, slice_str(s->instance), s) < 0)
        return -1;
    if (s->service[0] == '\0' || s->service_entry)
        return 0;

    service_t *svc = map_get(&r->services, slice_str(s->service));
    if (!svc) {
        svc = calloc(1, sizeof(*svc));
        if (!svc || map_put(&r->services, slice_str(s->service), svc) < 0) {
            free(svc);
            return -1;
        }
        list_init(&svc->members);
    }
    list_push_back(&svc->members, &s->service_link);
    svc->count++;
    s->service_entry = svc;
    return 0;
}

static void drop_sub(session_t *s, sub_t *sub)
{
    router_t *r = &s->ctl->router;
    topic_node_t *node = sub->node;
    group_t *group = sub->group;

    list_remove(&sub->session_link);
    list_remove(&sub->node_link);
    free(sub);
    s->sub_count--;
    node->sub_count--;

    if (group && --group->count == 0) {
        list_remove(&group->link);
        free(group);
    }
    if (node->sub_count == 0) {
        list_remove(&node->wildcard_link);
        map_remove(&r->topics, (slice_t){ node->pattern, node->len });
        free(node);
    }
}

void router_remove(session_t *s)
{
    router_t *r = &s->ctl->router;

    list_each_safe(sub, next, &s->subs, sub_t, session_link)
        drop_sub(s, sub);

    service_t *svc = s->service_entry;
    if (svc) {
        list_remove(&s->service_link);
        s->service_entry = NULL;
        if (--svc->count == 0) {
            map_remove(&r->services, slice_str(s->service));
            free(svc);
        }
    }

    /* A client that came back may have taken over the name already. */
    if (s->instance && map_get(&r->instances, slice_str(s->instance)) == s)
        map_remove(&r->instances, slice_str(s->instance));
}

/* ----------------------------------------------------------- subscriptions */

/* Splits "$share/<group>/<pattern>". Without a group, `group` is empty. */
static bool split_share(slice_t text, slice_t *group, slice_t *pattern)
{
    const slice_t prefix = SLICE(IPC_SHARE_PREFIX);

    *group = (slice_t){ NULL, 0 };
    *pattern = text;
    if (text.n < prefix.n || memcmp(text.p, prefix.p, prefix.n) != 0)
        return true;

    slice_t rest = { text.p + prefix.n, text.n - prefix.n };
    const char *slash = rest.n ? memchr(rest.p, '/', rest.n) : NULL;
    if (!slash || slash == rest.p)
        return false;
    *group = (slice_t){ rest.p, (size_t)(slash - rest.p) };
    *pattern = (slice_t){ slash + 1, rest.n - group->n - 1 };
    return true;
}

const char *router_check_pattern(const session_t *s, slice_t text)
{
    slice_t group, pattern;

    if (!split_share(text, &group, &pattern) || group.n > IPC_MAX_NAME_LEN)
        return "invalid group";
    if (pattern.n > IPC_MAX_TOPIC_LEN || !topic_pattern_valid(pattern))
        return "invalid topic pattern";

    /* What a wildcard may see is decided message by message. */
    if (!topic_has_wildcard(pattern) && !session_may(s, ACL_SUBSCRIBE, pattern, (slice_t){ NULL, 0 }))
        return "not allowed to subscribe";
    return NULL;
}

static topic_node_t *get_node(router_t *r, slice_t pattern)
{
    topic_node_t *node = map_get(&r->topics, pattern);
    if (node)
        return node;

    node = calloc(1, sizeof(*node) + pattern.n + 1);
    if (!node || map_put(&r->topics, pattern, node) < 0) {
        free(node);
        return NULL;
    }
    list_init(&node->wildcard_link);
    list_init(&node->subs);
    list_init(&node->groups);
    node->len = pattern.n;
    memcpy(node->pattern, pattern.p, pattern.n);
    if (topic_has_wildcard(pattern))
        list_push_back(&r->wildcards, &node->wildcard_link);
    return node;
}

static group_t *get_group(topic_node_t *node, slice_t name)
{
    list_each(g, &node->groups, group_t, link) {
        if (slice_is(name, g->name))
            return g;
    }

    group_t *g = calloc(1, sizeof(*g) + name.n + 1);
    if (!g)
        return NULL;
    memcpy(g->name, name.p, name.n);
    list_init(&g->members);
    list_push_back(&node->groups, &g->link);
    return g;
}

static sub_t *find_sub(const session_t *s, slice_t group, slice_t pattern)
{
    list_each(sub, &s->subs, sub_t, session_link) {
        slice_t have = { sub->node->pattern, sub->node->len };
        slice_t have_group = slice_str(sub->group ? sub->group->name : NULL);
        if (slice_eq(have, pattern) && slice_eq(have_group, group))
            return sub;
    }
    return NULL;
}

const char *router_subscribe(session_t *s, slice_t text)
{
    router_t *r = &s->ctl->router;
    slice_t group, pattern;
    const char *error = router_check_pattern(s, text);

    if (error)
        return error;
    split_share(text, &group, &pattern);
    if (find_sub(s, group, pattern))
        return NULL;
    if (s->sub_count >= s->ctl->cfg.max_subscriptions)
        return "too many subscriptions";

    sub_t *sub = calloc(1, sizeof(*sub));
    topic_node_t *node = sub ? get_node(r, pattern) : NULL;
    if (!node) {
        free(sub);
        return "out of memory";
    }
    if (group.n && !(sub->group = get_group(node, group))) {
        if (node->sub_count == 0) {
            list_remove(&node->wildcard_link);
            map_remove(&r->topics, pattern);
            free(node);
        }
        free(sub);
        return "out of memory";
    }

    sub->session = s;
    sub->node = node;
    list_push_back(&s->subs, &sub->session_link);
    list_push_back(sub->group ? &sub->group->members : &node->subs, &sub->node_link);
    if (sub->group)
        sub->group->count++;
    node->sub_count++;
    s->sub_count++;
    return NULL;
}

bool router_unsubscribe(session_t *s, slice_t text)
{
    slice_t group, pattern;
    sub_t *sub = split_share(text, &group, &pattern) ? find_sub(s, group, pattern) : NULL;

    if (!sub)
        return false;
    drop_sub(s, sub);
    return true;
}

void router_move_subscriptions(session_t *from, session_t *to)
{
    while (!list_empty(&from->subs)) {
        sub_t *sub = list_first(&from->subs, sub_t, session_link);
        list_remove(&sub->session_link);
        list_push_back(&to->subs, &sub->session_link);
        sub->session = to;
        from->sub_count--;
        to->sub_count++;
    }
}

void router_list_subscriptions(const session_t *s, buf_t *out)
{
    const char *separator = "";

    buf_puts(out, "[");
    list_each(sub, &s->subs, sub_t, session_link) {
        buf_printf(out, "%s\"", separator);
        if (sub->group)
            buf_printf(out, IPC_SHARE_PREFIX "%s/", sub->group->name);
        buf_printf(out, "%s\"", sub->node->pattern);
        separator = ",";
    }
    buf_puts(out, "]");
}

/* ---------------------------------------------------------------- delivery */

/* Adds what the broker vouches for. A client cannot forge these, because its own
 * versions of them have been removed. */
static void add_broker_fields(buf_t *extra, const delivery_t *d, uint32_t *drop)
{
    const envelope_t *env = d->env;
    bool v1 = d->from && d->from->protocol < 2;

    *drop = HOP_FIELDS;
    buf_puts(extra, "\"from\":");
    json_quote(extra, slice_str(d->from ? d->from->instance : IPC_BROKER_NAME));

    /* Version 1 used "type" as it liked. Taken literally, such a message could
     * pass for the reply to a request. */
    if (v1 || !(env->present & FIELD(F_TYPE))) {
        *drop |= FIELD(F_TYPE);
        buf_printf(extra, ",\"type\":\"%s\"", d->type);
        if (env->present & FIELD(F_TYPE)) {
            buf_puts(extra, ",\"v1_type\":");
            buf_add_slice(extra, env->raw[F_TYPE]);
        }
    }
}

static msg_t *frame_for(delivery_t *d, const session_t *s)
{
    if (s->protocol < 2) {
        if (!d->plain)
            d->plain = msg_new(d->env->text, d->env->fds);
        return d->plain;
    }

    if (!d->stamped) {
        buf_t extra = { 0 }, frame = { 0 };
        uint32_t drop;
        add_broker_fields(&extra, d, &drop);
        envelope_rewrite(&frame, d->env, drop, buf_slice(&extra));
        frame.failed |= extra.failed;
        buf_free(&extra);
        d->stamped = msg_from_buf(&frame, d->env->fds);
    }
    return d->stamped;
}

void delivery_done(delivery_t *d)
{
    msg_unref(d->plain);
    msg_unref(d->stamped);
    d->plain = d->stamped = NULL;
}

static bool deliver(delivery_t *d, session_t *s)
{
    msg_t *m = frame_for(d, s);

    if (!m || !session_send(s, m, &d->opts)) {
        d->dropped++;
        return false;
    }
    d->delivered++;
    if (d->from && s->overflow == OVERFLOW_BLOCK && s->state == SESSION_ACTIVE && session_is_full(s))
        session_wait_for(d->from, s);
    return true;
}

static bool can_get(const delivery_t *d, const session_t *s, slice_t topic)
{
    return s != d->from && s != d->skip && session_accepts(s) && session_may(s, ACL_SUBSCRIBE, topic, (slice_t){ NULL, 0 });
}

/* One member of the group gets it: whoever has waited longest. Members that are
 * away only get their turn when nobody is there. */
static void deliver_to_group(delivery_t *d, group_t *g, slice_t topic)
{
    unsigned dropped = d->dropped;

    for (int pass = 0; pass < 2; pass++) {
        for (unsigned i = 0; i < g->count; i++) {
            sub_t *sub = list_first(&g->members, sub_t, node_link);
            list_remove(&sub->node_link);
            list_push_back(&g->members, &sub->node_link);

            bool away = sub->session->state == SESSION_OFFLINE || sub->session->doomed;
            if (away == (pass == 1) && can_get(d, sub->session, topic) && deliver(d, sub->session)) {
                d->dropped = dropped; /* another member had no room, but nothing is lost */
                return;
            }
        }
    }
}

static void deliver_to_node(controller_t *c, delivery_t *d, topic_node_t *node, slice_t topic)
{
    list_each(sub, &node->subs, sub_t, node_link) {
        session_t *s = sub->session;
        if (s->mark == c->router.mark || !can_get(d, s, topic))
            continue;
        s->mark = c->router.mark; /* one copy, however many patterns match */
        deliver(d, s);
    }
    list_each(g, &node->groups, group_t, link)
        deliver_to_group(d, g, topic);
}

void router_publish(controller_t *c, delivery_t *d, slice_t topic)
{
    router_t *r = &c->router;

    r->mark++;
    topic_node_t *exact = map_get(&r->topics, topic);
    if (exact && list_empty(&exact->wildcard_link))
        deliver_to_node(c, d, exact, topic);
    list_each(node, &r->wildcards, topic_node_t, wildcard_link) {
        if (topic_match((slice_t){ node->pattern, node->len }, topic))
            deliver_to_node(c, d, node, topic);
    }
}

static bool may_reach(const session_t *from, const session_t *to, acl_verb_t verb, bool *denied)
{
    if (!from || session_may(from, verb, slice_str(to->service), slice_str(to->instance)))
        return true;
    *denied = true;
    return false;
}

session_t *router_pick(controller_t *c, const session_t *from, slice_t target, acl_verb_t verb, bool *denied)
{
    session_t *s = map_get(&c->router.instances, target);
    *denied = false;
    if (s && s != from && !s->doomed && s->state == SESSION_ACTIVE)
        return may_reach(from, s, verb, denied) ? s : NULL;

    service_t *svc = map_get(&c->router.services, target);
    for (unsigned i = 0; svc && i < svc->count; i++) {
        s = list_first(&svc->members, session_t, service_link);
        list_remove(&s->service_link);
        list_push_back(&svc->members, &s->service_link);
        if (s != from && !s->doomed && s->state == SESSION_ACTIVE && may_reach(from, s, verb, denied))
            return s;
    }
    return NULL;
}

void router_send(controller_t *c, delivery_t *d, slice_t target, bool one)
{
    bool denied = false;

    if (one) {
        session_t *s = router_pick(c, d->from, target, ACL_SEND, &denied);
        if (s)
            deliver(d, s);
        d->denied += denied;
        return;
    }

    /* A name can be both a service and an instance, then both are meant. */
    session_t *named = map_get(&c->router.instances, target);
    service_t *svc = map_get(&c->router.services, target);

    if (named && named != d->from && session_accepts(named) && (!svc || named->service_entry != svc)) {
        if (may_reach(d->from, named, ACL_SEND, &denied))
            deliver(d, named);
        d->denied += denied;
    }
    if (!svc)
        return;
    list_each(s, &svc->members, session_t, service_link) {
        if (s == d->from || !session_accepts(s))
            continue;
        denied = false;
        if (may_reach(d->from, s, ACL_SEND, &denied))
            deliver(d, s);
        d->denied += denied;
    }
}

/* ------------------------------------------------------- retained messages */

void router_drop_retained(controller_t *c, slice_t topic)
{
    retained_t *kept = map_remove(&c->router.retained, topic);
    if (!kept)
        return;
    c->router.retained_bytes -= kept->msg->len;
    event_loop_timer_stop(c->loop, &kept->timer);
    msg_unref(kept->msg);
    free(kept);
}

static void on_retained_expired(void *arg)
{
    retained_t *kept = arg;
    router_drop_retained(kept->ctl, (slice_t){ kept->topic, kept->topic_len });
}

int router_store_retained(controller_t *c, slice_t topic, msg_t *m, uint64_t wall_expires)
{
    uint64_t expires;

    /* It replaces the last one even if it has expired by now. */
    router_drop_retained(c, topic);
    if (!controller_expiry(wall_expires, &expires))
        return 0;

    retained_t *kept = calloc(1, sizeof(*kept) + topic.n);
    if (!kept || map_put(&c->router.retained, topic, kept) < 0) {
        free(kept);
        return -1;
    }
    kept->ctl = c;
    kept->msg = msg_ref(m);
    kept->expires = expires;
    kept->wall_expires = wall_expires;
    kept->timer = (loop_timer_t){ .handler = on_retained_expired, .arg = kept };
    kept->topic_len = topic.n;
    memcpy(kept->topic, topic.p, topic.n);
    c->router.retained_bytes += m->len;
    if (expires) {
        uint64_t now = now_ms();
        event_loop_timer_start(c->loop, &kept->timer, expires > now ? expires - now : 0);
    }
    return 0;
}

const char *router_retain(controller_t *c, const delivery_t *d, slice_t topic)
{
    const envelope_t *env = d->env;
    router_t *r = &c->router;
    record_t rec = { .type = REC_UNRETAIN, .key = topic };

    if (!(env->present & FIELD(F_PAYLOAD)) || slice_is(env->raw[F_PAYLOAD], "null")) {
        router_drop_retained(c, topic);
        if (c->storage)
            storage_append(c->storage, &rec);
        return NULL;
    }
    if (env->fds)
        return "a message with descriptors cannot be retained";
    if (!map_get(&r->retained, topic) && r->retained.count >= c->cfg.max_retained)
        return "too many retained messages";
    if (r->retained_bytes + env->text.n > c->cfg.queue_total_bytes / 2)
        return "retained messages use too much memory";

    buf_t extra = { 0 }, frame = { 0 };
    uint32_t drop;
    add_broker_fields(&extra, d, &drop);
    buf_puts(&extra, ",\"retained\":true");
    envelope_rewrite(&frame, env, drop, buf_slice(&extra));
    frame.failed |= extra.failed;
    buf_free(&extra);

    msg_t *m = msg_from_buf(&frame, NULL);
    if (!m || router_store_retained(c, topic, m, d->opts.wall_expires) < 0) {
        msg_unref(m);
        return "out of memory";
    }
    if (c->storage) {
        rec.type = REC_RETAIN;
        rec.expires = d->opts.wall_expires;
        rec.body = msg_text(m);
        storage_append(c->storage, &rec);
    }
    msg_unref(m);
    return NULL;
}

static void send_retained(session_t *s, slice_t topic, const retained_t *kept)
{
    if (kept->expires && now_ms() >= kept->expires)
        return;
    if (!session_may(s, ACL_SUBSCRIBE, topic, (slice_t){ NULL, 0 }))
        return;
    session_send(s, kept->msg, &(send_opts_t){
        .priority = PRIO_NORMAL,
        .expires = kept->expires,
        .wall_expires = kept->wall_expires,
        .tracked = true,
    });
}

void router_send_retained(session_t *s, const slice_t *patterns, size_t count)
{
    router_t *r = &s->ctl->router;
    slice_t group, pattern;
    bool wildcards = false;

    /* For a group it is unclear who should get it, so nobody does. */
    for (size_t i = 0; i < count && !wildcards; i++)
        wildcards = split_share(patterns[i], &group, &pattern) && !group.n && topic_has_wildcard(pattern);

    if (!wildcards) {
        for (size_t i = 0; i < count; i++) {
            retained_t *kept = map_get(&r->retained, patterns[i]);
            if (kept)
                send_retained(s, patterns[i], kept);
        }
        return;
    }
    map_each(e, &r->retained) {
        for (size_t i = 0; i < count; i++) {
            if (split_share(patterns[i], &group, &pattern) && !group.n && topic_match(pattern, map_key(e))) {
                send_retained(s, map_key(e), e->value);
                break;
            }
        }
    }
}
