/**
 ******************************************************************************
 * @file    message.h
 * @brief   Envelopes (the routing fields of a frame) and the shared,
 *          reference-counted frames that sit in client queues.
 ******************************************************************************
 */

#pragma once

#include "ipc_protocol.h"
#include "util.h"

typedef enum {
    F_TYPE, F_ID, F_TARGET, F_TOPIC, F_METHOD, F_PAYLOAD, F_FROM, F_SERVICE,
    F_INSTANCE, F_SUBSCRIPTIONS, F_STATUS, F_RETAIN, F_ACK, F_DURABLE,
    F_PRIORITY, F_OVERFLOW, F_DELIVER, F_FDS, F_TTL, F_TIMEOUT, F_SEQ,
    F_MAX_MSG_LEN, F_PROTOCOL, F_RETAINED, F_REDELIVERED, F_COUNT
} field_t;

#define FIELD(f) (1u << (f))

/* File descriptors that travel with a frame, closed with its last reference. */
typedef struct {
    unsigned refs;
    unsigned count;
    int      fd[IPC_MAX_FDS];
} fdset_t;

fdset_t *fdset_ref(fdset_t *set);
void     fdset_unref(fdset_t *set);

typedef struct {
    slice_t  text;         /* the whole JSON object */
    slice_t  raw[F_COUNT]; /* raw JSON value of each known top-level field */
    uint32_t present;
    fdset_t *fds;          /* what came along with it, or NULL */
} envelope_t;

/* Validates the text and finds its routing fields. Returns NULL when it is
 * fine, otherwise what is wrong with it. */
const char *envelope_parse(slice_t text, envelope_t *env);

/* Typed access. Each returns false when the field is missing or of another type. */
bool envelope_string(const envelope_t *env, field_t f, slice_t *out);
bool envelope_u64(const envelope_t *env, field_t f, uint64_t *out);
bool envelope_true(const envelope_t *env, field_t f);

/* Copies an envelope without the fields in `drop`, and appends `extra`, which is
 * one or more "key":value pairs. Fields this broker does not know are kept. */
void envelope_rewrite(buf_t *out, const envelope_t *env, uint32_t drop, slice_t extra);

/* One frame, header included, shared by every queue it sits in. */
typedef struct {
    unsigned refs;
    uint32_t len; /* payload only */
    fdset_t *fds;
    char     data[];
} msg_t;

msg_t *msg_new(slice_t payload, fdset_t *fds);
msg_t *msg_from_buf(buf_t *b, fdset_t *fds); /* frees the buffer; NULL if it had failed */
msg_t *msg_ref(msg_t *m);
void   msg_unref(msg_t *m);

static inline slice_t msg_text(const msg_t *m)
{
    return (slice_t){ m->data + IPC_FRAME_HEADER, m->len };
}

void     frame_put_header(char *dst, uint32_t payload_len);
uint32_t frame_get_header(const char *src);
