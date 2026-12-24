/**
 ******************************************************************************
 * @file    ipc_client.c
 * @brief   Client library.
 ******************************************************************************
 */

#include "ipc_client.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "ipc_protocol.h"
#include "json.h"
#include "list.h"
#include "message.h"
#include "topic.h"
#include "util.h"

#define DEFAULT_TIMEOUT_MS 5000
#define BACKOFF_MIN_MS     50
#define BACKOFF_MAX_MS     2000
#define RX_CHUNK           (64 * 1024)
#define FOREVER            UINT64_MAX

/* A callback for a pattern, or for a method. */
typedef struct {
    list_t         link;
    char          *name;
    ipc_message_cb cb;
    void          *user;
    bool           removed; /* freed once no callback is running */
} handler_t;

/* A frame on its way to a callback. */
typedef struct {
    list_t     link;
    envelope_t env;
    size_t     len;
    char       text[];
} frame_t;

/* A request, or a message that waits to be confirmed. */
typedef struct {
    list_t       link;
    uint64_t     id;
    bool         done;
    frame_t     *reply; /* NULL when the connection was lost */
    ipc_reply_cb cb;    /* NULL: somebody is waiting for it right now */
    void        *user;
} pending_t;

struct ipc_client {
    int      fd;
    char    *socket_path;
    char    *service;
    char    *wanted_instance;
    char    *instance;
    char    *overflow;
    bool     durable;
    bool     reconnect;
    uint64_t timeout_ms;

    buf_t    rx;
    size_t   rx_off;
    int      rx_fds[IPC_MAX_FDS * 4];
    unsigned rx_fd_count;
    size_t   max_msg_len;

    list_t   inbox;     /* frame_t */
    list_t   waiting;   /* pending_t without an answer */
    list_t   answered;  /* pending_t whose callback has not run yet */
    list_t   subs;      /* handler_t */
    list_t   methods;   /* handler_t */
    handler_t on_message;
    handler_t on_frame;
    ipc_connection_cb on_connection;
    void    *on_connection_user;

    uint64_t next_id;
    uint64_t acked;      /* durable: last sequence number confirmed */
    unsigned generation; /* counts connections, sequence numbers belong to one */
    bool     told_connected;
    unsigned dispatching;
    uint64_t retry_at;
    uint64_t backoff_ms;
    char     error[256]; /* as large as connect_error */
};

const char *ipc_strerror(int error)
{
    switch (error) {
    case IPC_OK:               return "success";
    case IPC_ERR_ARGUMENT:     return "invalid argument";
    case IPC_ERR_MEMORY:       return "out of memory";
    case IPC_ERR_CONNECT:      return "cannot connect to the broker";
    case IPC_ERR_REFUSED:      return "refused by the broker";
    case IPC_ERR_DISCONNECTED: return "not connected";
    case IPC_ERR_TIMEOUT:      return "timed out";
    case IPC_ERR_PROTOCOL:     return "protocol error";
    case IPC_ERR_REMOTE:       return "request failed";
    case IPC_ERR_TOO_LARGE:    return "message too large";
    default:                   return "unknown error";
    }
}

static _Thread_local char connect_error[256];

const char *ipc_last_error(const ipc_client_t *c)
{
    return c ? c->error : connect_error;
}

static int fail(ipc_client_t *c, int error, const char *text)
{
    snprintf(c->error, sizeof(c->error), "%s", text ? text : ipc_strerror(error));
    return error;
}

static uint64_t deadline_after(int timeout_ms)
{
    return timeout_ms < 0 ? FOREVER : now_ms() + (uint64_t)timeout_ms;
}

/* ------------------------------------------------------------------- frames */

static void frame_free(frame_t *f)
{
    if (!f)
        return;
    fdset_unref(f->env.fds);
    free(f);
}

static void pending_free(pending_t *p)
{
    list_remove(&p->link);
    frame_free(p->reply);
    free(p);
}

/* The connection is gone: everything that waits for an answer will not get one. */
static void lost(ipc_client_t *c)
{
    if (c->fd < 0)
        return;
    close(c->fd);
    c->fd = -1;
    while (c->rx_fd_count)
        close(c->rx_fds[--c->rx_fd_count]);
    c->rx.len = c->rx_off = 0;
    c->acked = 0;
    c->generation++;
    c->retry_at = now_ms();

    /* The broker sends unconfirmed messages again, under new numbers. */
    list_each_safe(f, next, &c->inbox, frame_t, link) {
        if (f->env.present & FIELD(F_SEQ)) {
            list_remove(&f->link);
            frame_free(f);
        }
    }
    c->backoff_ms = BACKOFF_MIN_MS;

    list_each_safe(p, next, &c->waiting, pending_t, link) {
        p->done = true;
        list_remove(&p->link);
        if (p->cb)
            list_push_back(&c->answered, &p->link);
    }
}

static pending_t *find_pending(ipc_client_t *c, const envelope_t *env)
{
    uint64_t id;
    if (!envelope_u64(env, F_ID, &id))
        return NULL;
    list_each(p, &c->waiting, pending_t, link) {
        if (p->id == id)
            return p;
    }
    return NULL;
}

static int take_frame(ipc_client_t *c, slice_t text)
{
    frame_t *f = malloc(sizeof(*f) + text.n + 1);
    if (!f)
        return fail(c, IPC_ERR_MEMORY, NULL);

    memcpy(f->text, text.p, text.n);
    f->text[text.n] = '\0';
    f->len = text.n;
    list_init(&f->link);
    if (envelope_parse((slice_t){ f->text, text.n }, &f->env)) {
        free(f);
        return fail(c, IPC_ERR_PROTOCOL, "the broker sent a malformed frame");
    }

    uint64_t count = 0;
    envelope_u64(&f->env, F_FDS, &count);
    if (count > IPC_MAX_FDS || count > c->rx_fd_count)
        count = 0; /* redelivered after a restart, the descriptors are gone */
    if (count > 0 && (f->env.fds = malloc(sizeof(fdset_t)))) {
        f->env.fds->refs = 1;
        f->env.fds->count = (unsigned)count;
        memcpy(f->env.fds->fd, c->rx_fds, count * sizeof(int));
        c->rx_fd_count -= (unsigned)count;
        memmove(c->rx_fds, c->rx_fds + count, c->rx_fd_count * sizeof(int));
    }

    slice_t type = { NULL, 0 };
    envelope_string(&f->env, F_TYPE, &type);
    if (slice_is(type, "reply") || slice_is(type, "ack") || slice_is(type, "error")) {
        pending_t *p = find_pending(c, &f->env);
        if (p) {
            p->done = true;
            p->reply = f;
            list_remove(&p->link);
            if (p->cb)
                list_push_back(&c->answered, &p->link);
            return IPC_OK;
        }
        if (slice_is(type, "error")) {
            slice_t error, value, message;
            if (json_get(f->env.text, "error", &error) && json_get(error, "message", &value) &&
                json_plain_string(value, &message))
                snprintf(c->error, sizeof(c->error), "%.*s", (int)message.n, message.p);
        }
        frame_free(f);
        return IPC_OK;
    }
    list_push_back(&c->inbox, &f->link);
    return IPC_OK;
}

/* Reads what is there and sorts it into the inbox and the pending requests. */
static int receive(ipc_client_t *c)
{
    union {
        char           buf[CMSG_SPACE(sizeof(int) * IPC_MAX_FDS * 4)];
        struct cmsghdr align;
    } control;

    if (!buf_reserve(&c->rx, RX_CHUNK))
        return fail(c, IPC_ERR_MEMORY, NULL);

    struct iovec iov = { c->rx.data + c->rx.len, c->rx.cap - c->rx.len };
    struct msghdr mh = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = control.buf,
        .msg_controllen = sizeof(control.buf),
    };
    ssize_t n = recvmsg(c->fd, &mh, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return IPC_OK;
    if (n <= 0) {
        lost(c);
        return fail(c, IPC_ERR_DISCONNECTED, "the broker closed the connection");
    }

    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
        if (cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS)
            continue;
        size_t count = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < count; i++) {
            int fd;
            memcpy(&fd, CMSG_DATA(cm) + i * sizeof(int), sizeof(fd));
            if (c->rx_fd_count < ARRAY_LEN(c->rx_fds))
                c->rx_fds[c->rx_fd_count++] = fd;
            else
                close(fd);
        }
    }

    c->rx.len += (size_t)n;
    int rc = IPC_OK;
    while (rc == IPC_OK && c->rx.len - c->rx_off >= IPC_FRAME_HEADER) {
        size_t len = frame_get_header(c->rx.data + c->rx_off);
        if (len == 0 || len > c->max_msg_len + IPC_STAMP_ROOM) {
            lost(c);
            return fail(c, IPC_ERR_PROTOCOL, "the broker sent an invalid frame length");
        }
        if (c->rx.len - c->rx_off < IPC_FRAME_HEADER + len)
            break;
        rc = take_frame(c, (slice_t){ c->rx.data + c->rx_off + IPC_FRAME_HEADER, len });
        c->rx_off += IPC_FRAME_HEADER + len;
    }

    if (c->rx_off > 0) {
        memmove(c->rx.data, c->rx.data + c->rx_off, c->rx.len - c->rx_off);
        c->rx.len -= c->rx_off;
        c->rx_off = 0;
    }
    return rc;
}

/* Waits until the socket is readable, or writable if asked, and reads whatever
 * has arrived. Returns 1 when something happened, 0 on timeout. */
static int wait_socket(ipc_client_t *c, bool to_write, uint64_t deadline)
{
    for (;;) {
        struct pollfd p = { .fd = c->fd, .events = (short)(POLLIN | (to_write ? POLLOUT : 0)) };
        int wait = -1;
        if (deadline != FOREVER) {
            uint64_t now = now_ms();
            uint64_t left = deadline > now ? deadline - now : 0;
            wait = left > INT32_MAX ? INT32_MAX : (int)left;
        }

        int rc = poll(&p, 1, wait);
        if (rc < 0 && errno == EINTR)
            continue;
        if (rc < 0)
            return fail(c, IPC_ERR_DISCONNECTED, strerror(errno));
        if (rc == 0)
            return 0;
        if (p.revents & (POLLIN | POLLHUP | POLLERR)) {
            rc = receive(c);
            if (rc < 0)
                return rc;
        }
        return 1;
    }
}

/* Sends one frame and frees the buffer, which starts with room for the header.
 * While the socket is full it keeps reading, or two clients that both send a lot
 * could wait for each other forever. */
static int transmit(ipc_client_t *c, buf_t *b, const int *fds, size_t fd_count)
{
    uint64_t deadline = now_ms() + c->timeout_ms;
    size_t off = 0, len = b->len;
    int rc = IPC_OK;

    if (b->failed)
        rc = fail(c, IPC_ERR_MEMORY, NULL);
    else if (c->fd < 0)
        rc = fail(c, IPC_ERR_DISCONNECTED, NULL);
    else if (len - IPC_FRAME_HEADER > c->max_msg_len)
        rc = fail(c, IPC_ERR_TOO_LARGE, NULL);
    else
        frame_put_header(b->data, (uint32_t)(len - IPC_FRAME_HEADER));

    while (rc == IPC_OK && off < len) {
        union {
            char           buf[CMSG_SPACE(sizeof(int) * IPC_MAX_FDS)];
            struct cmsghdr align;
        } control;
        struct iovec iov = { b->data + off, len - off };
        struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1 };

        if (fd_count > 0 && off == 0) {
            memset(&control, 0, sizeof(control));
            mh.msg_control = control.buf;
            mh.msg_controllen = CMSG_SPACE(fd_count * sizeof(int));
            struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
            cm->cmsg_level = SOL_SOCKET;
            cm->cmsg_type = SCM_RIGHTS;
            cm->cmsg_len = CMSG_LEN(fd_count * sizeof(int));
            memcpy(CMSG_DATA(cm), fds, fd_count * sizeof(int));
        }

        ssize_t n = sendmsg(c->fd, &mh, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n >= 0) {
            off += (size_t)n;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int ready = wait_socket(c, true, deadline);
            if (ready < 0) {
                rc = ready;
            } else if (ready == 0) {
                if (off > 0)
                    lost(c); /* half a frame is out, there is no way to go on */
                rc = fail(c, IPC_ERR_TIMEOUT, "the broker does not take more messages");
            }
        } else if (errno != EINTR) {
            int error = errno;
            lost(c);
            rc = fail(c, IPC_ERR_DISCONNECTED, strerror(error));
        }
    }
    buf_free(b);
    return rc;
}

static void begin(buf_t *b, const char *type)
{
    static const char header[IPC_FRAME_HEADER];
    buf_add(b, header, sizeof(header));
    buf_printf(b, "{\"type\":\"%s\"", type);
}

static void add_string(buf_t *b, const char *key, const char *value)
{
    buf_printf(b, ",\"%s\":", key);
    json_quote(b, slice_str(value));
}

/* ---------------------------------------------------------------- connecting */

static int say_hello(ipc_client_t *c, uint64_t deadline)
{
    buf_t b = { 0 };
    const char *separator = "";

    begin(&b, "hello");
    buf_printf(&b, ",\"protocol\":%d", IPC_PROTOCOL_VERSION);
    if (c->service)
        add_string(&b, "service", c->service);
    if (c->wanted_instance)
        add_string(&b, "instance", c->wanted_instance);
    if (c->overflow)
        add_string(&b, "overflow", c->overflow);
    if (c->durable)
        buf_puts(&b, ",\"durable\":true");
    /* A durable client that starts without subscriptions keeps the old ones. */
    if (!c->durable || !list_empty(&c->subs)) {
        buf_puts(&b, ",\"subscriptions\":[");
        list_each(sub, &c->subs, handler_t, link) {
            if (sub->removed)
                continue;
            buf_puts(&b, separator);
            json_quote(&b, slice_str(sub->name));
            separator = ",";
        }
        buf_puts(&b, "]");
    }
    buf_puts(&b, "}");

    c->max_msg_len = 64 * 1024;
    int rc = transmit(c, &b, NULL, 0);
    while (rc == IPC_OK && list_empty(&c->inbox)) {
        int ready = wait_socket(c, false, deadline);
        if (ready == 0)
            rc = fail(c, IPC_ERR_TIMEOUT, "the broker does not answer");
        else if (ready < 0 && list_empty(&c->inbox))
            rc = ready;
    }
    if (rc != IPC_OK)
        return rc;

    /* The answer is always the first frame. Others may have come with it. */
    frame_t *f = list_first(&c->inbox, frame_t, link);
    slice_t text, value;
    list_remove(&f->link);
    if (!envelope_string(&f->env, F_TYPE, &text) || !slice_is(text, "hello")) {
        rc = fail(c, IPC_ERR_PROTOCOL, "expected an answer to hello");
    } else if (!envelope_string(&f->env, F_STATUS, &text) || !slice_is(text, "ok")) {
        rc = IPC_ERR_REFUSED;
        if (json_get(f->env.text, "reason", &value) && json_plain_string(value, &text))
            snprintf(c->error, sizeof(c->error), "%.*s", (int)text.n, text.p);
        else
            fail(c, rc, NULL);
    } else if (!(f->env.present & FIELD(F_PROTOCOL))) {
        rc = fail(c, IPC_ERR_PROTOCOL, "the broker is too old for this library");
    } else {
        uint64_t max_len;
        free(c->instance);
        c->instance = envelope_string(&f->env, F_INSTANCE, &text) ? slice_dup(text) : NULL;
        if (envelope_u64(&f->env, F_MAX_MSG_LEN, &max_len))
            c->max_msg_len = (size_t)max_len;
        if (!c->instance)
            rc = fail(c, IPC_ERR_MEMORY, NULL);
    }
    frame_free(f);
    return rc;
}

static int open_connection(ipc_client_t *c)
{
    uint64_t deadline = now_ms() + c->timeout_ms;
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    list_t older;

    if (strlen(c->socket_path) >= sizeof(addr.sun_path))
        return fail(c, IPC_ERR_ARGUMENT, "socket path is too long");
    memcpy(addr.sun_path, c->socket_path, strlen(c->socket_path) + 1);

    c->fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (c->fd < 0 || connect(c->fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int error = errno;
        if (c->fd >= 0)
            close(c->fd);
        c->fd = -1;
        snprintf(c->error, sizeof(c->error), "%s: %s", c->socket_path, strerror(error));
        errno = error;
        return IPC_ERR_CONNECT;
    }

    /* What arrived before the connection was lost waits until after the hello. */
    list_init(&older);
    list_splice_front(&older, &c->inbox);
    int rc = say_hello(c, deadline);
    if (rc != IPC_OK)
        lost(c);
    list_splice_front(&c->inbox, &older);
    return rc;
}

/* Tries again with growing pauses. Returns IPC_OK once connected. */
static int try_reconnect(ipc_client_t *c)
{
    if (c->fd >= 0)
        return IPC_OK;
    if (!c->reconnect)
        return fail(c, IPC_ERR_DISCONNECTED, NULL);
    if (now_ms() < c->retry_at)
        return IPC_ERR_DISCONNECTED;

    uint64_t backoff = c->backoff_ms;
    if (open_connection(c) == IPC_OK) {
        c->backoff_ms = BACKOFF_MIN_MS;
        return IPC_OK;
    }
    c->retry_at = now_ms() + backoff;
    c->backoff_ms = backoff * 2 > BACKOFF_MAX_MS ? BACKOFF_MAX_MS : backoff * 2;
    return IPC_ERR_DISCONNECTED;
}

static bool copy_string(char **to, const char *from)
{
    *to = from ? strdup(from) : NULL;
    return !from || *to;
}

int ipc_connect(ipc_client_t **out, const ipc_options_t *options)
{
    static const ipc_options_t defaults;
    const ipc_options_t *o = options ? options : &defaults;
    const char *path = o->socket_path ? o->socket_path : getenv(IPC_SOCKET_ENV);

    connect_error[0] = '\0';
    if (!out || (o->durable && !o->instance))
        return IPC_ERR_ARGUMENT;
    *out = NULL;

    ipc_client_t *c = calloc(1, sizeof(*c));
    if (!c)
        return IPC_ERR_MEMORY;
    c->fd = -1;
    c->durable = o->durable;
    c->reconnect = o->reconnect;
    c->timeout_ms = o->timeout_ms > 0 ? (uint64_t)o->timeout_ms : DEFAULT_TIMEOUT_MS;
    c->backoff_ms = BACKOFF_MIN_MS;
    c->told_connected = true;
    list_init(&c->inbox);
    list_init(&c->waiting);
    list_init(&c->answered);
    list_init(&c->subs);
    list_init(&c->methods);

    int rc = IPC_ERR_MEMORY;
    if (copy_string(&c->socket_path, path && *path ? path : IPC_SOCKET_PATH) &&
        copy_string(&c->service, o->service) && copy_string(&c->wanted_instance, o->instance) &&
        copy_string(&c->overflow, o->overflow))
        rc = open_connection(c);
    if (rc != IPC_OK) {
        int error = errno;
        memcpy(connect_error, c->error, sizeof(connect_error));
        ipc_close(c);
        errno = error;
        return rc;
    }
    *out = c;
    return IPC_OK;
}

static void free_handlers(list_t *list)
{
    list_each_safe(h, next, list, handler_t, link) {
        list_remove(&h->link);
        free(h->name);
        free(h);
    }
}

void ipc_close(ipc_client_t *c)
{
    if (!c)
        return;
    c->reconnect = false;
    lost(c);
    list_each_safe(f, next, &c->inbox, frame_t, link) {
        list_remove(&f->link);
        frame_free(f);
    }
    list_each_safe(p, next, &c->answered, pending_t, link)
        pending_free(p);
    free_handlers(&c->subs);
    free_handlers(&c->methods);
    buf_free(&c->rx);
    free(c->socket_path);
    free(c->service);
    free(c->wanted_instance);
    free(c->instance);
    free(c->overflow);
    free(c);
}

bool ipc_connected(const ipc_client_t *c)
{
    return c->fd >= 0;
}

const char *ipc_instance(const ipc_client_t *c)
{
    return c->instance ? c->instance : "";
}

int ipc_fd(const ipc_client_t *c)
{
    return c->fd;
}

void ipc_on_connection(ipc_client_t *c, ipc_connection_cb cb, void *user)
{
    c->on_connection = cb;
    c->on_connection_user = user;
}

/* ------------------------------------------------- requests and confirmations */

static pending_t *expect(ipc_client_t *c, ipc_reply_cb cb, void *user)
{
    pending_t *p = calloc(1, sizeof(*p));
    if (!p)
        return NULL;
    p->id = ++c->next_id;
    p->cb = cb;
    p->user = user;
    list_push_back(&c->waiting, &p->link);
    return p;
}

/* IPC_OK, or the error in a reply, which also ends up in ipc_last_error(). */
static int reply_status(ipc_client_t *c, const frame_t *reply)
{
    slice_t status, error, value, code = SLICE("failed"), message = { NULL, 0 };

    if (!reply)
        return fail(c, IPC_ERR_DISCONNECTED, NULL);
    if (envelope_string(&reply->env, F_STATUS, &status) && slice_is(status, "ok"))
        return IPC_OK;
    if (json_get(reply->env.text, "error", &error)) {
        if (json_get(error, "code", &value))
            json_plain_string(value, &code);
        if (json_get(error, "message", &value))
            json_plain_string(value, &message);
    }
    snprintf(c->error, sizeof(c->error), "%.*s%s%.*s", (int)code.n, code.p, message.n ? ": " : "",
             (int)message.n, message.n ? message.p : "");
    return slice_is(code, "timeout") ? IPC_ERR_TIMEOUT : IPC_ERR_REMOTE;
}

static int wait_for(ipc_client_t *c, pending_t *p, uint64_t deadline)
{
    while (!p->done) {
        int rc = wait_socket(c, false, deadline);
        if (rc == 0)
            return fail(c, IPC_ERR_TIMEOUT, NULL);
        if (rc < 0 && !p->done)
            return rc;
    }
    return reply_status(c, p->reply);
}

/* Transmits a frame that ends in an open object, adding an id and waiting for the
 * broker to confirm it if wanted. */
static int finish(ipc_client_t *c, buf_t *b, const int *fds, size_t fd_count, bool confirm)
{
    pending_t *p = NULL;

    int rc = try_reconnect(c);
    if (rc != IPC_OK) {
        buf_free(b);
        return rc;
    }
    if (confirm) {
        if (!(p = expect(c, NULL, NULL))) {
            buf_free(b);
            return fail(c, IPC_ERR_MEMORY, NULL);
        }
        buf_printf(b, ",\"id\":%llu,\"ack\":true", (unsigned long long)p->id);
    }
    buf_puts(b, "}");
    rc = transmit(c, b, fds, fd_count);
    if (!p)
        return rc;
    if (rc == IPC_OK)
        rc = wait_for(c, p, now_ms() + c->timeout_ms);
    if (rc == IPC_OK) {
        slice_t value;
        uint64_t delivered;
        if (json_get(p->reply->env.text, "delivered", &value) && slice_to_u64(value, &delivered))
            rc = (int)delivered;
    }
    pending_free(p);
    return rc;
}

static int post(ipc_client_t *c, const char *type, const char *key, const char *name, const char *payload,
                const ipc_send_options_t *options)
{
    static const ipc_send_options_t defaults;
    const ipc_send_options_t *o = options ? options : &defaults;
    buf_t b = { 0 };

    if (!name || !*name || o->fd_count > IPC_MAX_FDS || (o->fd_count > 0 && !o->fds))
        return fail(c, IPC_ERR_ARGUMENT, NULL);
    if (payload && !json_valid(slice_str(payload)))
        return fail(c, IPC_ERR_ARGUMENT, "payload is not valid JSON");

    begin(&b, type);
    add_string(&b, key, name);
    if (o->retain)
        buf_puts(&b, ",\"retain\":true");
    if (o->one)
        buf_puts(&b, ",\"deliver\":\"one\"");
    if (o->ttl_ms)
        buf_printf(&b, ",\"ttl_ms\":%llu", (unsigned long long)o->ttl_ms);
    if (o->priority)
        add_string(&b, "priority", o->priority);
    if (o->fd_count)
        buf_printf(&b, ",\"fds\":%zu", o->fd_count);
    if (payload) {
        buf_puts(&b, ",\"payload\":");
        buf_puts(&b, payload);
    }
    return finish(c, &b, o->fds, o->fd_count, o->confirm);
}

int ipc_publish(ipc_client_t *c, const char *topic, const char *payload, const ipc_send_options_t *options)
{
    return post(c, "publish", "topic", topic, payload, options);
}

int ipc_send(ipc_client_t *c, const char *target, const char *payload, const ipc_send_options_t *options)
{
    return post(c, "send", "target", target, payload, options);
}

static int request(ipc_client_t *c, const char *target, const char *method, const char *payload, int timeout_ms,
                   ipc_reply_cb cb, void *user, pending_t **out)
{
    buf_t b = { 0 };

    if (!target || !*target || !method)
        return fail(c, IPC_ERR_ARGUMENT, NULL);
    if (payload && !json_valid(slice_str(payload)))
        return fail(c, IPC_ERR_ARGUMENT, "payload is not valid JSON");
    int rc = try_reconnect(c);
    if (rc != IPC_OK)
        return rc;

    pending_t *p = expect(c, cb, user);
    if (!p)
        return fail(c, IPC_ERR_MEMORY, NULL);
    begin(&b, "request");
    buf_printf(&b, ",\"id\":%llu", (unsigned long long)p->id);
    add_string(&b, "target", target);
    add_string(&b, "method", method);
    if (timeout_ms > 0)
        buf_printf(&b, ",\"timeout_ms\":%d", timeout_ms);
    if (payload) {
        buf_puts(&b, ",\"payload\":");
        buf_puts(&b, payload);
    }
    buf_puts(&b, "}");
    rc = transmit(c, &b, NULL, 0);
    if (rc != IPC_OK) {
        pending_free(p);
        return rc;
    }
    if (out)
        *out = p;
    return IPC_OK;
}

int ipc_call(ipc_client_t *c, const char *target, const char *method, const char *payload, int timeout_ms,
             char **reply)
{
    pending_t *p;

    if (reply)
        *reply = NULL;
    int rc = request(c, target, method, payload, timeout_ms, NULL, NULL, &p);
    if (rc != IPC_OK)
        return rc;

    /* The broker enforces the timeout. This one is only a safety net. */
    rc = wait_for(c, p, timeout_ms > 0 ? now_ms() + (uint64_t)timeout_ms + 1000 : FOREVER);
    if (rc == IPC_OK && reply) {
        slice_t value = p->reply->env.raw[F_PAYLOAD];
        *reply = slice_dup(value.n ? value : SLICE("null"));
        if (!*reply)
            rc = fail(c, IPC_ERR_MEMORY, NULL);
    }
    pending_free(p);
    return rc;
}

int ipc_call_async(ipc_client_t *c, const char *target, const char *method, const char *payload, int timeout_ms,
                   ipc_reply_cb cb, void *user)
{
    if (!cb)
        return fail(c, IPC_ERR_ARGUMENT, NULL);
    return request(c, target, method, payload, timeout_ms, cb, user, NULL);
}

int ipc_reply(ipc_client_t *c, const char *id, const char *payload)
{
    buf_t b = { 0 };

    if (!id || (payload && !json_valid(slice_str(payload))))
        return fail(c, IPC_ERR_ARGUMENT, NULL);
    begin(&b, "reply");
    add_string(&b, "id", id);
    buf_puts(&b, ",\"status\":\"ok\"");
    if (payload) {
        buf_puts(&b, ",\"payload\":");
        buf_puts(&b, payload);
    }
    buf_puts(&b, "}");
    return transmit(c, &b, NULL, 0);
}

int ipc_reply_error(ipc_client_t *c, const char *id, const char *code, const char *message)
{
    buf_t b = { 0 };

    if (!id || !code)
        return fail(c, IPC_ERR_ARGUMENT, NULL);
    begin(&b, "reply");
    add_string(&b, "id", id);
    buf_puts(&b, ",\"status\":\"error\",\"error\":{\"code\":");
    json_quote(&b, slice_str(code));
    add_string(&b, "message", message ? message : "");
    buf_puts(&b, "}}");
    return transmit(c, &b, NULL, 0);
}

/* ------------------------------------------------------------------ handlers */

static handler_t *find_handler(list_t *list, const char *name)
{
    list_each(h, list, handler_t, link) {
        if (!h->removed && strcmp(h->name, name) == 0)
            return h;
    }
    return NULL;
}

static handler_t *set_handler(list_t *list, const char *name, ipc_message_cb cb, void *user)
{
    handler_t *h = find_handler(list, name);
    if (!h) {
        h = calloc(1, sizeof(*h));
        if (!h || !(h->name = strdup(name))) {
            free(h);
            return NULL;
        }
        list_push_back(list, &h->link);
    }
    h->cb = cb;
    h->user = user;
    return h;
}

static void sweep_handlers(list_t *list)
{
    list_each_safe(h, next, list, handler_t, link) {
        if (!h->removed)
            continue;
        list_remove(&h->link);
        free(h->name);
        free(h);
    }
}

static int change_subscription(ipc_client_t *c, const char *type, const char *pattern)
{
    buf_t b = { 0 };
    begin(&b, type);
    buf_puts(&b, ",\"subscriptions\":[");
    json_quote(&b, slice_str(pattern));
    buf_puts(&b, "]");
    int rc = finish(c, &b, NULL, 0, true);
    return rc > 0 ? IPC_OK : rc;
}

int ipc_subscribe(ipc_client_t *c, const char *pattern, ipc_message_cb cb, void *user)
{
    if (!pattern || !*pattern || !cb)
        return fail(c, IPC_ERR_ARGUMENT, NULL);
    bool known = find_handler(&c->subs, pattern) != NULL;
    handler_t *h = set_handler(&c->subs, pattern, cb, user);
    if (!h)
        return fail(c, IPC_ERR_MEMORY, NULL);

    int rc = change_subscription(c, "subscribe", pattern);
    /* While the broker is away, the pattern goes out with the next hello. */
    if (rc == IPC_ERR_DISCONNECTED && c->reconnect)
        return IPC_OK;
    if (rc != IPC_OK && !known)
        h->removed = true;
    return rc;
}

int ipc_unsubscribe(ipc_client_t *c, const char *pattern)
{
    handler_t *h = pattern ? find_handler(&c->subs, pattern) : NULL;
    if (!h)
        return fail(c, IPC_ERR_ARGUMENT, "no such subscription");
    h->removed = true;
    int rc = change_subscription(c, "unsubscribe", pattern);
    return rc == IPC_ERR_DISCONNECTED && c->reconnect ? IPC_OK : rc;
}

int ipc_on_message(ipc_client_t *c, ipc_message_cb cb, void *user)
{
    c->on_message.cb = cb;
    c->on_message.user = user;
    return IPC_OK;
}

int ipc_on_frame(ipc_client_t *c, ipc_message_cb cb, void *user)
{
    c->on_frame.cb = cb;
    c->on_frame.user = user;
    return IPC_OK;
}

int ipc_on_request(ipc_client_t *c, const char *method, ipc_message_cb cb, void *user)
{
    if (!cb)
        return fail(c, IPC_ERR_ARGUMENT, NULL);
    return set_handler(&c->methods, method ? method : "", cb, user) ? IPC_OK : fail(c, IPC_ERR_MEMORY, NULL);
}

/* --------------------------------------------------------------- dispatching */

/* Cuts a string or value out of the frame, in place. The frame is ours, and each
 * value is followed by a quote, comma or brace that is no longer needed. */
static const char *cut(slice_t s)
{
    if (!s.p)
        return NULL;
    ((char *)(uintptr_t)s.p)[s.n] = '\0';
    return s.p;
}

typedef struct {
    ipc_message_t msg;
    char         *copy; /* the frame before it was cut up */
    slice_t       topic;
    slice_t       method;
} view_t;

static bool open_view(frame_t *f, view_t *v)
{
    const envelope_t *env = &f->env;
    slice_t from = { NULL, 0 }, id = { NULL, 0 }, payload = env->raw[F_PAYLOAD];

    memset(v, 0, sizeof(*v));
    v->copy = slice_dup((slice_t){ f->text, f->len });
    if (!v->copy)
        return false;
    envelope_string(env, F_FROM, &from);
    envelope_string(env, F_TOPIC, &v->topic);
    envelope_string(env, F_METHOD, &v->method);
    envelope_string(env, F_ID, &id);
    v->msg = (ipc_message_t){
        .from = cut(from),
        .topic = cut(v->topic),
        .method = cut(v->method),
        .id = cut(id),
        .payload = payload.n ? cut(payload) : "null",
        .payload_len = payload.n ? payload.n : 4,
        .fds = env->fds ? env->fds->fd : NULL,
        .fd_count = env->fds ? env->fds->count : 0,
        .retained = envelope_true(env, F_RETAINED),
        .redelivered = envelope_true(env, F_REDELIVERED),
        .frame = v->copy,
        .frame_len = f->len,
    };
    return true;
}

static bool sub_matches(const handler_t *sub, slice_t topic)
{
    slice_t pattern = slice_str(sub->name);

    if (strncmp(sub->name, IPC_SHARE_PREFIX, strlen(IPC_SHARE_PREFIX)) == 0) {
        const char *slash = strchr(sub->name + strlen(IPC_SHARE_PREFIX), '/');
        if (slash)
            pattern = slice_str(slash + 1);
    }
    return topic_match(pattern, topic);
}

static void handle(ipc_client_t *c, frame_t *f)
{
    slice_t type = { NULL, 0 };
    view_t v;

    envelope_string(&f->env, F_TYPE, &type);
    bool is_request = slice_is(type, "request");
    bool is_publish = slice_is(type, "publish");
    bool is_send = slice_is(type, "send");
    if (!open_view(f, &v))
        return;

    if (is_publish) {
        list_each(sub, &c->subs, handler_t, link) {
            if (!sub->removed && sub_matches(sub, v.topic))
                sub->cb(c, &v.msg, sub->user);
        }
    } else if (is_request) {
        handler_t *h = v.msg.method ? find_handler(&c->methods, v.msg.method) : NULL;
        if (!h)
            h = find_handler(&c->methods, "");
        if (h)
            h->cb(c, &v.msg, h->user);
        else
            ipc_reply_error(c, v.msg.id, "no_method", "this client does not handle that method");
    } else {
        const handler_t *h = is_send ? &c->on_message : &c->on_frame;
        if (h->cb)
            h->cb(c, &v.msg, h->user);
    }
    free(v.copy);
}

static void acknowledge(ipc_client_t *c, uint64_t seq)
{
    buf_t b = { 0 };

    if (seq <= c->acked || c->fd < 0)
        return;
    begin(&b, "ack");
    buf_printf(&b, ",\"seq\":%llu}", (unsigned long long)seq);
    if (transmit(c, &b, NULL, 0) == IPC_OK)
        c->acked = seq;
}

static void tell_connection(ipc_client_t *c)
{
    bool connected = c->fd >= 0;
    if (connected == c->told_connected)
        return;
    c->told_connected = connected;
    if (c->on_connection)
        c->on_connection(c, connected, c->on_connection_user);
}

static int run_callbacks(ipc_client_t *c)
{
    list_t frames, answers;
    uint64_t seq = 0, last_seq = 0;
    unsigned generation = c->generation;
    int handled = 0;

    /* Only what is here now, or a callback that sends to itself could keep this
     * going forever. */
    list_init(&frames);
    list_init(&answers);
    list_splice_front(&frames, &c->inbox);
    list_splice_front(&answers, &c->answered);

    c->dispatching++;
    while (!list_empty(&answers)) {
        pending_t *p = list_first(&answers, pending_t, link);
        view_t v = { 0 };
        list_remove(&p->link);
        int status = reply_status(c, p->reply);
        bool has_view = p->reply && open_view(p->reply, &v);
        p->cb(c, status, has_view ? &v.msg : NULL, p->user);
        free(v.copy);
        pending_free(p);
        handled++;
    }
    while (!list_empty(&frames)) {
        frame_t *f = list_first(&frames, frame_t, link);
        list_remove(&f->link);
        if (envelope_u64(&f->env, F_SEQ, &seq)) {
            if (c->generation != generation) {
                frame_free(f); /* a callback lost the connection, it will come again */
                continue;
            }
            last_seq = seq;
        }
        handle(c, f);
        frame_free(f);
        handled++;
    }
    c->dispatching--;

    if (last_seq && c->generation == generation)
        acknowledge(c, last_seq);
    if (c->dispatching == 0) {
        sweep_handlers(&c->subs);
        sweep_handlers(&c->methods);
    }
    return handled;
}

int ipc_dispatch(ipc_client_t *c, int timeout_ms)
{
    uint64_t deadline = deadline_after(timeout_ms);

    if (c->dispatching)
        return fail(c, IPC_ERR_ARGUMENT, "ipc_dispatch() called from a callback");

    for (;;) {
        tell_connection(c);
        if (!list_empty(&c->inbox) || !list_empty(&c->answered))
            return run_callbacks(c);

        if (c->fd < 0) {
            if (!c->reconnect)
                return fail(c, IPC_ERR_DISCONNECTED, NULL);
            if (try_reconnect(c) == IPC_OK)
                continue;
            uint64_t now = now_ms();
            uint64_t until = c->retry_at < deadline ? c->retry_at : deadline;
            if (until > now)
                poll(NULL, 0, (int)(until - now));
            if (now_ms() >= deadline)
                return 0;
            continue;
        }

        int rc = wait_socket(c, false, deadline);
        if (rc == 0)
            return 0;
        if (rc < 0 && rc != IPC_ERR_DISCONNECTED)
            return rc;
    }
}
