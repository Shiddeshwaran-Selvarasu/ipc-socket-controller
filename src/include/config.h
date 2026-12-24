/**
 ******************************************************************************
 * @file    config.h
 * @brief   Broker settings. config/ipc_controller.conf documents each of them.
 ******************************************************************************
 */

#pragma once

#include "acl.h"
#include "logger.h"
#include "storage.h"

/* What happens to a client that does not read fast enough. */
typedef enum {
    OVERFLOW_DROP_NEW,   /* keep the queue, lose the new message */
    OVERFLOW_DROP_OLD,   /* make room by losing the oldest message */
    OVERFLOW_DISCONNECT, /* drop the client */
    OVERFLOW_BLOCK,      /* lose nothing: stop reading from the senders */
} overflow_t;

typedef struct {
    /* fixed at startup */
    char        *socket_path;
    char        *socket_group;
    unsigned     socket_mode;
    char        *state_dir;
    fsync_mode_t fsync;

    /* applied again on SIGHUP */
    logLevel_t   log_level;
    uint64_t     max_clients;
    uint64_t     max_clients_per_user;
    uint64_t     max_pending;
    uint64_t     max_subscriptions;
    uint64_t     max_calls;
    uint64_t     max_message_size;
    uint64_t     max_retained;
    uint64_t     queue_max_messages;
    uint64_t     queue_max_bytes;
    uint64_t     queue_total_bytes;
    overflow_t   overflow;
    uint64_t     handshake_timeout_ms;
    uint64_t     stall_timeout_ms;
    uint64_t     call_timeout_ms;
    uint64_t     shutdown_timeout_ms;
    uint64_t     durable_expiry_ms;
    acl_t        acl;
} config_t;

int  config_init(config_t *cfg);
void config_free(config_t *cfg);

/* Both print what is wrong and return -1 on failure. */
int config_set(config_t *cfg, const char *assignment); /* "key = value", or an access rule */
int config_load(config_t *cfg, const char *path);

bool config_parse_overflow(slice_t name, overflow_t *out);
