/**
 ******************************************************************************
 * @file    message.c
 * @brief   Envelope parsing and shared frames.
 ******************************************************************************
 */

#include "message.h"

#include <endian.h>
#include <stdlib.h>
#include <unistd.h>

#include "json.h"

static const slice_t FIELD_NAMES[F_COUNT] = {
    [F_TYPE] = SLICE("type"),
    [F_ID] = SLICE("id"),
    [F_TARGET] = SLICE("target"),
    [F_TOPIC] = SLICE("topic"),
    [F_METHOD] = SLICE("method"),
    [F_PAYLOAD] = SLICE("payload"),
    [F_FROM] = SLICE("from"),
    [F_SERVICE] = SLICE("service"),
    [F_INSTANCE] = SLICE("instance"),
    [F_SUBSCRIPTIONS] = SLICE("subscriptions"),
    [F_STATUS] = SLICE("status"),
    [F_RETAIN] = SLICE("retain"),
    [F_ACK] = SLICE("ack"),
    [F_DURABLE] = SLICE("durable"),
    [F_PRIORITY] = SLICE("priority"),
    [F_OVERFLOW] = SLICE("overflow"),
    [F_DELIVER] = SLICE("deliver"),
    [F_FDS] = SLICE("fds"),
    [F_TTL] = SLICE("ttl_ms"),
    [F_TIMEOUT] = SLICE("timeout_ms"),
    [F_SEQ] = SLICE("seq"),
    [F_MAX_MSG_LEN] = SLICE("max_msg_len"),
    [F_PROTOCOL] = SLICE("protocol"),
    [F_RETAINED] = SLICE("retained"),
    [F_REDELIVERED] = SLICE("redelivered"),
};

static int find_field(slice_t key)
{
    for (int f = 0; f < F_COUNT; f++) {
        if (slice_eq(FIELD_NAMES[f], key))
            return f;
    }
    return -1;
}

/* "\u0066rom" and "from" are the same key to the receiver's JSON parser. If one
 * slipped through unnoticed, a client could forge the fields the broker sets. */
static bool hides_known_field(slice_t key)
{
    if (!memchr(key.p, '\\', key.n))
        return false;

    buf_t plain = { 0 };
    slice_t quoted = { key.p - 1, key.n + 2 };
    bool hidden = !json_unescape(quoted, &plain) || find_field(buf_slice(&plain)) >= 0;
    buf_free(&plain);
    return hidden;
}

const char *envelope_parse(slice_t text, envelope_t *env)
{
    json_iter_t it;
    slice_t key, value;
    int rc;

    memset(env, 0, sizeof(*env));
    env->text = text;

    if (!json_iter_init(&it, text) || !it.object)
        return "frame is not a JSON object";

    while ((rc = json_iter_next(&it, &key, &value)) > 0) {
        int f = find_field(key);
        if (f < 0) {
            if (hides_known_field(key))
                return "reserved field name is written with escapes";
            continue;
        }
        if (env->present & FIELD(f))
            return "field appears twice";
        env->raw[f] = value;
        env->present |= FIELD(f);
    }
    return rc < 0 ? "malformed JSON" : NULL;
}

bool envelope_string(const envelope_t *env, field_t f, slice_t *out)
{
    return (env->present & FIELD(f)) && json_plain_string(env->raw[f], out);
}

bool envelope_u64(const envelope_t *env, field_t f, uint64_t *out)
{
    return (env->present & FIELD(f)) && slice_to_u64(env->raw[f], out);
}

bool envelope_true(const envelope_t *env, field_t f)
{
    return (env->present & FIELD(f)) && slice_is(env->raw[f], "true");
}

static bool is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* The first field from `drop` that starts at or after `from`, or F_COUNT. */
static int next_dropped(const envelope_t *env, uint32_t drop, const char *from)
{
    int next = F_COUNT;

    for (int f = 0; f < F_COUNT; f++) {
        if ((env->present & drop & FIELD(f)) && env->raw[f].p >= from &&
            (next == F_COUNT || env->raw[f].p < env->raw[next].p))
            next = f;
    }
    return next;
}

/* The text has been validated, so this only cuts and pastes. */
void envelope_rewrite(buf_t *out, const envelope_t *env, uint32_t drop, slice_t extra)
{
    const char *p = env->text.p, *end = p + env->text.n;
    int f;

    buf_reserve(out, env->text.n + extra.n + 2);
    while (*--end != '}')
        ;

    while ((f = next_dropped(env, drop, p)) != F_COUNT) {
        /* Back from the value to the quote that opens its key. */
        const char *key = env->raw[f].p;
        while (*--key != '"')
            ;
        key -= FIELD_NAMES[f].n + 1;
        buf_add(out, p, (size_t)(key - p));

        p = env->raw[f].p + env->raw[f].n;
        while (is_space(*p))
            p++;
        if (*p == ',')
            p++;
    }
    buf_add(out, p, (size_t)(end - p));

    if (out->failed)
        return;
    while (is_space(out->data[out->len - 1]))
        out->len--;
    if (extra.n) {
        if (out->data[out->len - 1] != '{' && out->data[out->len - 1] != ',')
            buf_puts(out, ",");
        buf_add_slice(out, extra);
    } else if (out->data[out->len - 1] == ',') {
        out->len--;
    }
    buf_puts(out, "}");
}

fdset_t *fdset_ref(fdset_t *set)
{
    if (set)
        set->refs++;
    return set;
}

void fdset_unref(fdset_t *set)
{
    if (!set || --set->refs > 0)
        return;
    for (unsigned i = 0; i < set->count; i++)
        close(set->fd[i]);
    free(set);
}

void frame_put_header(char *dst, uint32_t payload_len)
{
    uint32_t le = htole32(payload_len);
    memcpy(dst, &le, sizeof(le));
}

uint32_t frame_get_header(const char *src)
{
    uint32_t le;
    memcpy(&le, src, sizeof(le));
    return le32toh(le);
}

msg_t *msg_new(slice_t payload, fdset_t *fds)
{
    if (payload.n == 0 || payload.n > UINT32_MAX - IPC_FRAME_HEADER)
        return NULL;

    msg_t *m = malloc(sizeof(*m) + IPC_FRAME_HEADER + payload.n);
    if (!m)
        return NULL;
    m->refs = 1;
    m->len = (uint32_t)payload.n;
    m->fds = fdset_ref(fds);
    frame_put_header(m->data, m->len);
    memcpy(m->data + IPC_FRAME_HEADER, payload.p, payload.n);
    return m;
}

msg_t *msg_from_buf(buf_t *b, fdset_t *fds)
{
    msg_t *m = b->failed ? NULL : msg_new(buf_slice(b), fds);
    buf_free(b);
    return m;
}

msg_t *msg_ref(msg_t *m)
{
    m->refs++;
    return m;
}

void msg_unref(msg_t *m)
{
    if (!m || --m->refs > 0)
        return;
    fdset_unref(m->fds);
    free(m);
}
