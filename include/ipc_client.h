/**
 ******************************************************************************
 * @file    ipc_client.h
 * @brief   Client library for the IPC socket controller.
 *
 *     ipc_client_t *c;
 *     if (ipc_connect(&c, &(ipc_options_t){ .service = "thermostat" }) == IPC_OK) {
 *         ipc_subscribe(c, "sensor.#", on_reading, NULL);
 *         ipc_publish(c, "thermostat.started", "{\"version\":3}", NULL);
 *         while (ipc_dispatch(c, -1) >= 0)
 *             ;
 *         ipc_close(c);
 *     }
 *
 * Payloads are JSON text in both directions. A client is not thread-safe, so
 * use one per thread. Callbacks only ever run inside ipc_dispatch(), and they
 * may call anything here except ipc_dispatch() and ipc_close().
 ******************************************************************************
 */

#ifndef IPC_CLIENT_H
#define IPC_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define IPC_API __attribute__((visibility("default")))

typedef struct ipc_client ipc_client_t;

/* Functions that can fail return one of these. */
enum {
    IPC_OK               = 0,
    IPC_ERR_ARGUMENT     = -1,
    IPC_ERR_MEMORY       = -2,
    IPC_ERR_CONNECT      = -3, /* cannot reach the broker, errno tells why */
    IPC_ERR_REFUSED      = -4, /* the broker turned the client away */
    IPC_ERR_DISCONNECTED = -5,
    IPC_ERR_TIMEOUT      = -6,
    IPC_ERR_PROTOCOL     = -7, /* the other end does not speak this protocol */
    IPC_ERR_REMOTE       = -8, /* the request failed, see ipc_last_error() */
    IPC_ERR_TOO_LARGE    = -9,
};

IPC_API const char *ipc_strerror(int error);

/* What went wrong last, in words: "no_route: no such service or instance". After
 * ipc_connect() has failed there is no client, so pass NULL. */
IPC_API const char *ipc_last_error(const ipc_client_t *c);

/* ------------------------------------------------------------- connecting */

typedef struct {
    const char *socket_path; /* NULL: $IPC_CONTROLLER_SOCKET, or the default */
    const char *service;     /* what this program is, may be shared by many */
    const char *instance;    /* unique name, NULL: the broker makes one up */
    const char *overflow;    /* "drop_new", "drop_old", "disconnect" or "block" */
    bool        durable;     /* keep messages while away, needs `instance` */
    bool        reconnect;   /* come back when the broker has been restarted */
    int         timeout_ms;  /* for connecting and sending, 0: 5000 */
} ipc_options_t;

IPC_API int  ipc_connect(ipc_client_t **out, const ipc_options_t *options);
IPC_API void ipc_close(ipc_client_t *c);

IPC_API bool        ipc_connected(const ipc_client_t *c);
IPC_API const char *ipc_instance(const ipc_client_t *c);

/* Called when the connection is lost and when it is back. */
typedef void (*ipc_connection_cb)(ipc_client_t *c, bool connected, void *user);
IPC_API void ipc_on_connection(ipc_client_t *c, ipc_connection_cb cb, void *user);

/* ---------------------------------------------------------------- receiving */

/* Everything here is only valid until the callback returns. */
typedef struct {
    const char *from;    /* sender's instance name, verified by the broker */
    const char *topic;   /* NULL for a direct message */
    const char *method;  /* requests only */
    const char *id;      /* requests only, for ipc_reply() */
    const char *payload; /* "null" when there was none */
    size_t      payload_len;
    const int  *fds;     /* closed after the callback, dup() what you keep */
    size_t      fd_count;
    bool        retained;    /* was published before this client subscribed */
    bool        redelivered; /* may have been handled before a disconnect */
    const char *frame;       /* the whole frame, for any other field */
    size_t      frame_len;
} ipc_message_t;

typedef void (*ipc_message_cb)(ipc_client_t *c, const ipc_message_t *msg, void *user);

/* Waits up to `timeout_ms` (-1: as long as it takes) for messages and runs their
 * callbacks. Returns how many it handled, or an error. With `reconnect` set it
 * does not fail when the broker goes away. */
IPC_API int ipc_dispatch(ipc_client_t *c, int timeout_ms);

/* For use with another event loop: when this is readable, or after any other
 * call here, run ipc_dispatch(c, 0). It changes on a reconnect. */
IPC_API int ipc_fd(const ipc_client_t *c);

/* Patterns: "+" is one level, "#" any number of them at the end. Or "*" for any
 * text, which does not mix with the other two. With "$share/<group>/<pattern>"
 * each message goes to one member of the group. */
IPC_API int ipc_subscribe(ipc_client_t *c, const char *pattern, ipc_message_cb cb, void *user);
IPC_API int ipc_unsubscribe(ipc_client_t *c, const char *pattern);

/* Messages sent directly to this client or its service. */
IPC_API int ipc_on_message(ipc_client_t *c, ipc_message_cb cb, void *user);

/* Frames of any other type, such as "monitor" and "bye". See `frame`. */
IPC_API int ipc_on_frame(ipc_client_t *c, ipc_message_cb cb, void *user);

/* ------------------------------------------------------------------ sending */

typedef struct {
    bool        retain;     /* publish: keep it for later subscribers */
    bool        one;        /* send: to one instance of the service, not all */
    bool        confirm;    /* wait, and return how many clients got it */
    uint64_t    ttl_ms;     /* drop it if it is still queued after this, 0: never */
    const char *priority;   /* "high", "normal" or "low" */
    const int  *fds;        /* descriptors to pass along, at most 16 */
    size_t      fd_count;
} ipc_send_options_t;

/* `payload` may be NULL. `options` may be NULL. */
IPC_API int ipc_publish(ipc_client_t *c, const char *topic, const char *payload, const ipc_send_options_t *options);
IPC_API int ipc_send(ipc_client_t *c, const char *target, const char *payload, const ipc_send_options_t *options);

/* -------------------------------------------------------- request and reply */

/* Asks a service or an instance and waits for the answer. `*reply` receives the
 * payload, to be released with free(). It may be NULL. */
IPC_API int ipc_call(ipc_client_t *c, const char *target, const char *method, const char *payload,
                     int timeout_ms, char **reply);

/* The same without waiting. `status` is IPC_OK or an error, and `reply` is NULL
 * when the connection was lost. */
typedef void (*ipc_reply_cb)(ipc_client_t *c, int status, const ipc_message_t *reply, void *user);
IPC_API int ipc_call_async(ipc_client_t *c, const char *target, const char *method, const char *payload,
                           int timeout_ms, ipc_reply_cb cb, void *user);

/* Handles requests for `method`, or with NULL those that no other handler takes.
 * Answer with ipc_reply() from the callback, or later with a copy of the id. */
IPC_API int ipc_on_request(ipc_client_t *c, const char *method, ipc_message_cb cb, void *user);
IPC_API int ipc_reply(ipc_client_t *c, const char *id, const char *payload);
IPC_API int ipc_reply_error(ipc_client_t *c, const char *id, const char *code, const char *message);

#ifdef __cplusplus
}
#endif

#endif /* IPC_CLIENT_H */
