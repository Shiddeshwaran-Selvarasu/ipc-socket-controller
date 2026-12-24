/**
 ******************************************************************************
 * @file    config.c
 * @brief   Broker settings.
 ******************************************************************************
 */

#include "config.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#include "ipc_protocol.h"

typedef enum { T_STRING, T_MODE, T_COUNT, T_SIZE, T_TIME, T_LEVEL, T_OVERFLOW, T_FSYNC, T_POLICY } type_t;

typedef struct {
    const char *key;
    type_t      type;
    size_t      offset;
    uint64_t    min;
    uint64_t    max;
} setting_t;

#define AT(field) offsetof(config_t, field)
#define KB 1024ULL
#define MB (1024 * KB)
#define SECOND 1000ULL
#define DAY (86400 * SECOND)

static const setting_t SETTINGS[] = {
    { "socket",               T_STRING,   AT(socket_path),          0, 0 },
    { "socket_group",         T_STRING,   AT(socket_group),         0, 0 },
    { "socket_mode",          T_MODE,     AT(socket_mode),          0, 0 },
    { "state_dir",            T_STRING,   AT(state_dir),            0, 0 },
    { "fsync",                T_FSYNC,    AT(fsync),                0, 0 },
    { "log_level",            T_LEVEL,    AT(log_level),            0, 0 },
    { "max_clients",          T_COUNT,    AT(max_clients),          1, 100000 },
    { "max_clients_per_user", T_COUNT,    AT(max_clients_per_user), 1, 100000 },
    { "max_pending",          T_COUNT,    AT(max_pending),          1, 10000 },
    { "max_subscriptions",    T_COUNT,    AT(max_subscriptions),    0, 100000 },
    { "max_calls",            T_COUNT,    AT(max_calls),            0, 100000 },
    { "max_message_size",     T_SIZE,     AT(max_message_size),     4 * KB, 64 * MB },
    { "max_retained",         T_COUNT,    AT(max_retained),         0, 1000000 },
    { "queue_max_messages",   T_COUNT,    AT(queue_max_messages),   1, 10000000 },
    { "queue_max_bytes",      T_SIZE,     AT(queue_max_bytes),      4 * KB, 4096 * MB },
    { "queue_total_bytes",    T_SIZE,     AT(queue_total_bytes),    64 * KB, 65536 * MB },
    { "overflow",             T_OVERFLOW, AT(overflow),             0, 0 },
    { "handshake_timeout",    T_TIME,     AT(handshake_timeout_ms), 10, 3600 * SECOND },
    { "stall_timeout",        T_TIME,     AT(stall_timeout_ms),     10, DAY },
    { "call_timeout",         T_TIME,     AT(call_timeout_ms),      1, DAY },
    { "shutdown_timeout",     T_TIME,     AT(shutdown_timeout_ms),  0, 3600 * SECOND },
    { "durable_expiry",       T_TIME,     AT(durable_expiry_ms),    SECOND, 3650 * DAY },
    { "acl_default",          T_POLICY,   AT(acl.default_deny),     0, 0 },
};

static const char *const OVERFLOW_NAMES[] = { "drop_new", "drop_old", "disconnect", "block" };
static const char *const FSYNC_NAMES[] = { "never", "interval", "always" };

int config_init(config_t *cfg)
{
    *cfg = (config_t){
        .socket_mode = 0660,
        .fsync = FSYNC_INTERVAL,
        .log_level = LOG_LEVEL_INFO,
        .max_clients = 1024,
        .max_clients_per_user = 512,
        .max_pending = 64,
        .max_subscriptions = 256,
        .max_calls = 1024,
        .max_message_size = 1 * MB,
        .max_retained = 4096,
        .queue_max_messages = 1000,
        .queue_max_bytes = 8 * MB,
        .queue_total_bytes = 64 * MB,
        .overflow = OVERFLOW_DROP_NEW,
        .handshake_timeout_ms = 5 * SECOND,
        .stall_timeout_ms = 10 * SECOND,
        .call_timeout_ms = 5 * SECOND,
        .shutdown_timeout_ms = 1 * SECOND,
        .durable_expiry_ms = 7 * DAY,
    };
    cfg->socket_path = slice_dup(SLICE(IPC_SOCKET_PATH));
    return cfg->socket_path ? 0 : -1;
}

void config_free(config_t *cfg)
{
    free(cfg->socket_path);
    free(cfg->socket_group);
    free(cfg->state_dir);
    acl_free(&cfg->acl);
    memset(cfg, 0, sizeof(*cfg));
}

static int find_name(const char *const *names, size_t count, slice_t name)
{
    for (size_t i = 0; i < count; i++) {
        if (slice_is(name, names[i]))
            return (int)i;
    }
    return -1;
}

bool config_parse_overflow(slice_t name, overflow_t *out)
{
    int i = find_name(OVERFLOW_NAMES, ARRAY_LEN(OVERFLOW_NAMES), name);
    if (i < 0)
        return false;
    *out = (overflow_t)i;
    return true;
}

/* A number with a unit, such as 64K or 30s. Without one, times are in ms. */
static bool parse_scaled(slice_t text, type_t type, uint64_t *out)
{
    static const struct {
        const char *unit;
        type_t      type;
        uint64_t    factor;
    } UNITS[] = {
        { "", T_COUNT, 1 },  { "", T_SIZE, 1 },   { "K", T_SIZE, KB },     { "M", T_SIZE, MB },
        { "G", T_SIZE, 1024 * MB }, { "", T_TIME, 1 }, { "ms", T_TIME, 1 }, { "s", T_TIME, SECOND },
        { "m", T_TIME, 60 * SECOND }, { "h", T_TIME, 3600 * SECOND }, { "d", T_TIME, DAY },
    };

    size_t digits = 0;
    while (digits < text.n && text.p[digits] >= '0' && text.p[digits] <= '9')
        digits++;

    slice_t unit = { text.p + digits, text.n - digits };
    uint64_t number;
    if (!slice_to_u64((slice_t){ text.p, digits }, &number))
        return false;

    for (size_t i = 0; i < ARRAY_LEN(UNITS); i++) {
        if (UNITS[i].type == type && slice_is(unit, UNITS[i].unit)) {
            if (number > UINT64_MAX / UNITS[i].factor)
                return false;
            *out = number * UNITS[i].factor;
            return true;
        }
    }
    return false;
}

static const char *apply(config_t *cfg, const setting_t *s, slice_t value)
{
    void *field = (char *)cfg + s->offset;
    char *text = slice_dup(value);
    const char *error = NULL;
    uint64_t number;
    int i;

    if (!text)
        return "out of memory";

    switch (s->type) {
    case T_STRING:
        free(*(char **)field);
        *(char **)field = value.n ? text : NULL;
        if (value.n)
            return NULL;
        break;
    case T_MODE: {
        char *end;
        unsigned long mode = strtoul(text, &end, 8);
        if (*end || value.n == 0 || mode > 0777)
            error = "expected an octal mode such as 0660";
        else
            *(unsigned *)field = (unsigned)mode;
        break;
    }
    case T_COUNT:
    case T_SIZE:
    case T_TIME:
        if (!parse_scaled(value, s->type, &number))
            error = "not a valid number";
        else if (number < s->min || number > s->max)
            error = "out of range";
        else
            *(uint64_t *)field = number;
        break;
    case T_LEVEL:
        if (!logger_parse_level(text, (logLevel_t *)field))
            error = "expected none, error, warn, info or debug";
        break;
    case T_OVERFLOW:
        if (!config_parse_overflow(value, (overflow_t *)field))
            error = "expected drop_new, drop_old, disconnect or block";
        break;
    case T_FSYNC:
        if ((i = find_name(FSYNC_NAMES, ARRAY_LEN(FSYNC_NAMES), value)) < 0)
            error = "expected never, interval or always";
        else
            *(fsync_mode_t *)field = (fsync_mode_t)i;
        break;
    case T_POLICY:
        if (!slice_is(value, "allow") && !slice_is(value, "deny"))
            error = "expected allow or deny";
        else
            *(bool *)field = slice_is(value, "deny");
        break;
    }

    free(text);
    return error;
}

static slice_t trim(slice_t s)
{
    while (s.n && strchr(" \t\r\n", s.p[0])) {
        s.p++;
        s.n--;
    }
    while (s.n && strchr(" \t\r\n", s.p[s.n - 1]))
        s.n--;
    return s;
}

static const char *set_line(config_t *cfg, slice_t line)
{
    const char *error;
    const char *equals = memchr(line.p, '=', line.n);

    if (!equals)
        return acl_add(&cfg->acl, line, &error) < 0 ? error : NULL;

    slice_t key = trim((slice_t){ line.p, (size_t)(equals - line.p) });
    slice_t value = trim((slice_t){ equals + 1, line.n - (size_t)(equals - line.p) - 1 });
    for (size_t i = 0; i < ARRAY_LEN(SETTINGS); i++) {
        if (slice_is(key, SETTINGS[i].key))
            return apply(cfg, &SETTINGS[i], value);
    }
    return "unknown setting";
}

int config_set(config_t *cfg, const char *assignment)
{
    slice_t line = trim(slice_str(assignment));
    const char *error = set_line(cfg, line);
    if (error) {
        LOG_ERROR("option \"%s\": %s", assignment, error);
        return -1;
    }
    return 0;
}

int config_load(config_t *cfg, const char *path)
{
    FILE *f = fopen(path, "re");
    if (!f) {
        LOG_ERROR("cannot read %s: %s", path, strerror(errno));
        return -1;
    }

    char *text = NULL;
    size_t cap = 0;
    int number = 0, rc = 0;

    while (getline(&text, &cap, f) >= 0) {
        number++;
        slice_t line = trim(slice_str(text));
        if (line.n == 0 || line.p[0] == '#')
            continue;
        const char *error = set_line(cfg, line);
        if (error) {
            LOG_ERROR("%s:%d: %s: %.*s", path, number, error, (int)line.n, line.p);
            rc = -1;
        }
    }

    free(text);
    fclose(f);
    return rc;
}
