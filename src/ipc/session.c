/**
 ******************************************************************************
 * @file    session.c
 * @brief   One connected client: reading frames, the output queue, flow control
 *          and what is kept for a durable client that is away.
 ******************************************************************************
 */

#include <errno.h>
#include <stdlib.h>
#include <sys/uio.h>
#include <unistd.h>

#include "controller.h"
#include "json.h"

#define RX_CHUNK        (16 * 1024)
#define RX_KEEP         (64 * 1024) /* larger idle buffers are given back */
#define HELLO_MAX_LEN   (64 * 1024)
#define READS_PER_TURN  4
#define FRAMES_PER_TURN 256
#define MS_PER_TURN     5 /* some frames take much more work than others */
#define TX_BATCH        64
#define TX_BATCH_BYTES  (64 * 1024)
#define WRITES_PER_TURN 16
#define SCM_MAX_FDS     253 /* the kernel's limit for one message */
#define SMALL_REPLY     4096

/* A frame in the queue of one client. */
typedef struct {
    list_t     link;
    msg_t     *msg;
    msg_t     *wire; /* copy with "seq", for tracked messages only */
    uint64_t   expires;
    uint64_t   wall_expires;
    uint64_t   store_id;
    uint64_t   seq;
    priority_t priority;
    bool       tracked;
    bool       redelivered;
} out_t;

static void on_io(void *arg, uint32_t events);
static void on_timer(void *arg);

/* --------------------------------------------------------------- lifecycle */

static session_t *session_alloc(controller_t *c)
{
    session_t *s = calloc(1, sizeof(*s));
    if (!s)
        return NULL;

    s->ctl = c;
    s->id = ++c->next_session;
    s->protocol = 1;
    s->max_msg_len = IPC_V1_MAX_MSG_LEN;
    s->overflow = c->cfg.overflow;
    s->since = now_ms();
    s->timer.handler = on_timer;
    s->timer.arg = s;
    s->io = (io_watch_t){ .fd = -1, .handler = on_io, .arg = s };

    for (int p = 0; p < PRIO_COUNT; p++)
        list_init(&s->queue[p]);
    list_init(&s->inflight);
    list_init(&s->unacked);
    list_init(&s->subs);
    list_init(&s->waiters);
    list_init(&s->calls_made);
    list_init(&s->calls_taken);
    list_init(&s->ready_link);
    list_init(&s->dirty_link);
    list_init(&s->wait_link);
    list_init(&s->service_link);
    list_init(&s->monitor_link);
    list_init(&s->doom_link);
    list_push_back(&c->sessions, &s->link);
    return s;
}

static void read_groups(session_t *s, int fd)
{
#ifdef SO_PEERGROUPS
    socklen_t len = 0;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERGROUPS, NULL, &len) == 0 || errno != ERANGE)
        return;
    s->groups = malloc(len);
    if (s->groups && getsockopt(fd, SOL_SOCKET, SO_PEERGROUPS, s->groups, &len) == 0)
        s->group_count = len / sizeof(gid_t);
#else
    (void)s;
    (void)fd;
#endif
}

session_t *session_new(controller_t *c, int fd)
{
    session_t *s = session_alloc(c);
    if (!s)
        return NULL;

    struct ucred cred = { .pid = 0, .uid = (uid_t)-1, .gid = (gid_t)-1 };
    socklen_t len = sizeof(cred);
    getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len);
    s->pid = cred.pid;
    s->uid = cred.uid;
    s->gid = cred.gid;
    read_groups(s, fd);

    s->io.fd = fd;
    if (event_loop_watch(c->loop, &s->io, EPOLLIN) < 0 ||
        event_loop_timer_start(c->loop, &s->timer, c->cfg.handshake_timeout_ms) < 0) {
        event_loop_unwatch(c->loop, &s->io);
        s->io.fd = -1; /* the caller still owns it */
        list_remove(&s->link);
        session_free(s);
        return NULL;
    }
    c->pending++;
    return s;
}

session_t *session_new_offline(controller_t *c, slice_t instance, uid_t owner)
{
    session_t *s = session_alloc(c);
    if (!s)
        return NULL;
    s->state = SESSION_OFFLINE;
    s->protocol = IPC_PROTOCOL_VERSION;
    s->max_msg_len = (uint32_t)c->cfg.max_message_size + IPC_STAMP_ROOM;
    s->durable = true;
    s->uid = owner;
    s->instance = slice_dup(instance);
    if (!s->instance) {
        list_remove(&s->link);
        session_free(s);
        return NULL;
    }
    event_loop_timer_start(c->loop, &s->timer, c->cfg.durable_expiry_ms);
    c->offline++;
    return s;
}

static void journal(session_t *s, record_type_t type, const out_t *o)
{
    if (!s->ctl->storage || !s->durable)
        return;
    storage_append(s->ctl->storage, &(record_t){
        .type = type,
        .key = slice_str(s->instance),
        .id = o->store_id,
        .flags = (uint32_t)o->priority,
        .expires = o->wall_expires,
        .body = type == REC_PUSH ? msg_text(o->msg) : (slice_t){ NULL, 0 },
    });
}

static void note_expiry(session_t *s, uint64_t expires)
{
    if (expires && (s->next_expiry == 0 || expires < s->next_expiry))
        s->next_expiry = expires;
}

static size_t fds_of(const msg_t *m)
{
    return m->fds ? m->fds->count : 0;
}

/* Forgets a frame that is no longer in any list. */
static void out_done(session_t *s, out_t *o)
{
    size_t size = o->msg->len + IPC_FRAME_HEADER;

    if (o->store_id)
        journal(s, REC_POP, o);
    s->queued_msgs--;
    s->queued_bytes -= size;
    s->queued_fds -= fds_of(o->msg);
    s->ctl->queued_bytes -= size;
    msg_unref(o->msg);
    msg_unref(o->wire);
    free(o);
}

static void drain_list(session_t *s, list_t *list)
{
    while (!list_empty(list)) {
        out_t *o = list_first(list, out_t, link);
        list_remove(&o->link);
        o->store_id = 0; /* whoever drops a whole queue records that once */
        out_done(s, o);
    }
}

static void purge_queue(session_t *s)
{
    for (int p = 0; p < PRIO_COUNT; p++)
        drain_list(s, &s->queue[p]);
    drain_list(s, &s->inflight);
    drain_list(s, &s->unacked);
    s->inflight_count = 0;
    s->inflight_bytes = 0;
    s->tx_off = 0;
}

void session_free(session_t *s)
{
    purge_queue(s);
    free(s->service);
    free(s->instance);
    free(s->groups);
    buf_free(&s->rx);
    free(s);
}

void session_doom(session_t *s, const char *reason)
{
    if (s->doomed)
        return;
    s->doomed = true;
    s->doom_reason = reason;
    list_push_back(&s->ctl->doomed, &s->doom_link);
}

/* ------------------------------------------------------------ flow control */

static void update_interest(session_t *s)
{
    uint32_t events = 0;
    if (!s->waiting_on && !s->rx_closed)
        events |= EPOLLIN;
    if (s->want_write && !s->tx_dead)
        events |= EPOLLOUT;
    event_loop_watch(s->ctl->loop, &s->io, events);
}

static void mark_ready(session_t *s)
{
    list_remove(&s->ready_link);
    list_push_back(&s->ctl->ready, &s->ready_link);
}

bool session_is_full(const session_t *s)
{
    return s->queued_msgs >= s->ctl->cfg.queue_max_messages || s->queued_bytes >= s->ctl->cfg.queue_max_bytes ||
           s->queued_fds >= s->ctl->max_queued_fds;
}

void session_wait_for(session_t *sender, session_t *slow)
{
    if (sender->waiting_on || sender->doomed)
        return;
    sender->waiting_on = slow;
    list_push_back(&slow->waiters, &sender->wait_link);
    update_interest(sender);
    if (!slow->timer.slot)
        event_loop_timer_start(slow->ctl->loop, &slow->timer, slow->ctl->cfg.stall_timeout_ms);
}

static void release_waiters(session_t *s)
{
    if (list_empty(&s->waiters))
        return;
    while (!list_empty(&s->waiters)) {
        session_t *w = list_first(&s->waiters, session_t, wait_link);
        list_remove(&w->wait_link);
        w->waiting_on = NULL;
        update_interest(w);
        mark_ready(w); /* it may have frames buffered already */
    }
    event_loop_timer_stop(s->ctl->loop, &s->timer);
}

/* Called after some output has left the queue. */
static void made_progress(session_t *s)
{
    const config_t *cfg = &s->ctl->cfg;

    if (list_empty(&s->waiters))
        return;
    if (s->queued_msgs <= cfg->queue_max_messages / 2 && s->queued_bytes <= cfg->queue_max_bytes / 2 &&
        s->queued_fds <= s->ctl->max_queued_fds / 2)
        release_waiters(s);
    else
        event_loop_timer_start(s->ctl->loop, &s->timer, cfg->stall_timeout_ms);
}

void session_stop_reading(session_t *s)
{
    s->rx_closed = true;
    list_remove(&s->ready_link);
    update_interest(s);
}

/* ------------------------------------------------------------------ output */

static bool drop_oldest(session_t *s)
{
    for (int p = PRIO_COUNT - 1; p >= 0; p--) {
        list_each(o, &s->queue[p], out_t, link) {
            if (!o->tracked)
                continue; /* somebody is waiting for this reply */
            list_remove(&o->link);
            out_done(s, o);
            return true;
        }
    }
    return false;
}

static bool has_room(const session_t *s, const msg_t *m)
{
    const config_t *cfg = &s->ctl->cfg;
    return s->queued_msgs < cfg->queue_max_messages &&
           s->queued_bytes + m->len + IPC_FRAME_HEADER <= cfg->queue_max_bytes &&
           s->queued_fds + fds_of(m) <= s->ctl->max_queued_fds;
}

/* A burst can fill the queue within one turn, before the client had a chance to take
 * anything. The journal still goes first. */
static void flush_early(session_t *s)
{
    if (s->state != SESSION_ACTIVE || s->want_write)
        return;
    if (s->ctl->storage)
        storage_commit(s->ctl->storage);
    session_flush(s);
}

/* Messages normally expire when it is their turn to be sent. In a full queue they
 * must not be in the way until then. */
static void drop_expired(session_t *s)
{
    uint64_t now = now_ms();

    if (s->next_expiry == 0 || now < s->next_expiry)
        return;
    s->next_expiry = 0;
    for (int p = 0; p < PRIO_COUNT; p++) {
        list_each_safe(o, next, &s->queue[p], out_t, link) {
            if (o->expires && now >= o->expires) {
                s->ctl->stats.dropped_expired++;
                list_remove(&o->link);
                out_done(s, o);
            } else {
                note_expiry(s, o->expires);
            }
        }
    }
}

/* Applies the overflow policy. Returns whether the frame may be queued. */
static bool make_room(session_t *s, const msg_t *m)
{
    if (has_room(s, m))
        return true;
    drop_expired(s);
    if (has_room(s, m))
        return true;
    flush_early(s);
    if (s->tx_dead && !s->durable)
        return false;
    if (has_room(s, m))
        return true;

    /* While a client is away, there is nobody to wait for or to disconnect. */
    overflow_t policy = s->overflow;
    if (s->state == SESSION_OFFLINE && policy != OVERFLOW_DROP_OLD)
        policy = OVERFLOW_DROP_NEW;

    switch (policy) {
    case OVERFLOW_BLOCK:
        return true; /* the sender is stopped after this message */
    case OVERFLOW_DROP_OLD:
        while (!has_room(s, m)) {
            if (!drop_oldest(s))
                return false;
            s->dropped++;
            s->ctl->stats.dropped_full++;
        }
        return true;
    case OVERFLOW_DISCONNECT:
        session_doom(s, "reads too slowly");
        return false;
    case OVERFLOW_DROP_NEW:
        return false;
    }
    return false;
}

/* The policy is not for replies, because somebody waits for them. They get twice the
 * room, and a client that still does not read them has to go. */
static bool reply_fits(const session_t *s, const msg_t *m)
{
    const config_t *cfg = &s->ctl->cfg;
    return s->queued_msgs == 0 || (s->queued_msgs < cfg->queue_max_messages * 2 &&
                                   s->queued_bytes + m->len <= cfg->queue_max_bytes * 2);
}

static bool make_room_for_reply(session_t *s, const msg_t *m)
{
    const controller_t *c = s->ctl;

    if (s->queued_fds + fds_of(m) > c->max_queued_fds)
        return false;
    if (m->len > SMALL_REPLY && c->queued_bytes + m->len > c->cfg.queue_total_bytes)
        return false;
    if (reply_fits(s, m))
        return true;
    flush_early(s);
    if (s->tx_dead)
        return false;
    if (reply_fits(s, m))
        return true;
    session_doom(s, "does not read its replies");
    return false;
}

static bool enqueue(session_t *s, msg_t *m, const send_opts_t *opts, uint64_t store_id)
{
    out_t *o = calloc(1, sizeof(*o));
    if (!o)
        return false;

    o->msg = msg_ref(m);
    o->expires = opts->expires;
    o->wall_expires = opts->wall_expires;
    o->priority = opts->priority;
    o->tracked = opts->tracked;
    o->store_id = store_id;
    list_push_back(&s->queue[o->priority], &o->link);

    size_t size = m->len + IPC_FRAME_HEADER;
    s->queued_msgs++;
    s->queued_bytes += size;
    s->queued_fds += fds_of(m);
    s->ctl->queued_bytes += size;
    note_expiry(s, o->expires);

    if (s->state != SESSION_OFFLINE && list_empty(&s->dirty_link))
        list_push_back(&s->ctl->dirty, &s->dirty_link);
    return true;
}

bool session_send(session_t *s, msg_t *m, const send_opts_t *opts)
{
    controller_t *c = s->ctl;
    size_t size = m->len + IPC_FRAME_HEADER;

    if (s->tx_dead && !s->durable)
        return false;

    if (opts->tracked) {
        if (!session_accepts(s))
            return false;
        if (m->len > s->max_msg_len || (m->fds && s->protocol < 2)) {
            LOG_WARN("%s cannot take a message of %u bytes, dropping it", s->instance, m->len);
            s->dropped++;
            c->stats.dropped_unfit++;
            return false;
        }
        if (!make_room(s, m) || c->queued_bytes + size > c->cfg.queue_total_bytes) {
            LOG_DEBUG("queue of %s is full, dropping a message", s->instance);
            s->dropped++;
            c->stats.dropped_full++;
            return false;
        }
    } else if (!make_room_for_reply(s, m)) {
        return false;
    }

    uint64_t store_id = 0;
    if (s->durable && opts->tracked)
        store_id = ++c->next_store_id;
    if (!enqueue(s, m, opts, store_id))
        return false;

    /* Descriptors cannot be written to disk, so such a message is not kept. */
    if (store_id && !m->fds)
        journal(s, REC_PUSH, list_entry(s->queue[opts->priority].prev, out_t, link));
    return true;
}

bool session_reply(session_t *s, buf_t *frame)
{
    msg_t *m = msg_from_buf(frame, NULL);
    if (!m) {
        session_doom(s, "out of memory");
        return false;
    }
    bool ok = session_send(s, m, &(send_opts_t){ .priority = PRIO_NORMAL });
    msg_unref(m);
    return ok;
}

void session_error(session_t *s, const envelope_t *env, const char *code, const char *message)
{
    buf_t b = { 0 };

    LOG_DEBUG("%s: %s: %s", session_name(s), code, message);
    if (s->protocol < 2)
        return; /* version 1 has no error frames */
    buf_puts(&b, "{\"type\":\"error\",");
    if (env && (env->present & FIELD(F_ID)) && env->raw[F_ID].n <= IPC_MAX_ID_LEN)
        buf_printf(&b, "\"id\":%.*s,", (int)env->raw[F_ID].n, env->raw[F_ID].p);
    buf_printf(&b, "\"error\":{\"code\":\"%s\",\"message\":\"%s\"}}", code, message);
    session_reply(s, &b);
}

/* The copy of a tracked message that goes to a durable client. */
static msg_t *numbered(const out_t *o)
{
    slice_t text = msg_text(o->msg);
    buf_t b = { 0 };

    /* Stored frames come from envelope_rewrite(), so they end in '}'. */
    buf_add(&b, text.p, text.n - 1);
    buf_printf(&b, ",\"seq\":%llu%s}", (unsigned long long)o->seq, o->redelivered ? ",\"redelivered\":true" : "");
    return msg_from_buf(&b, o->msg->fds);
}

static const msg_t *wire_msg(const out_t *o)
{
    return o->wire ? o->wire : o->msg;
}

/* Settles the order of the next frames. After this they can no longer be
 * overtaken, expire or be dropped, so it does not take more than one write is
 * likely to get rid of. */
static void fill_inflight(session_t *s)
{
    uint64_t now = now_ms();

    for (int p = 0; p < PRIO_COUNT; p++) {
        while (s->inflight_count < TX_BATCH && s->inflight_bytes < TX_BATCH_BYTES && !list_empty(&s->queue[p])) {
            out_t *o = list_first(&s->queue[p], out_t, link);
            list_remove(&o->link);

            if (o->expires && now >= o->expires) {
                s->ctl->stats.dropped_expired++;
                out_done(s, o);
                continue;
            }
            if (s->durable && o->tracked) {
                o->seq = ++s->tx_seq;
                o->wire = numbered(o);
                if (!o->wire) {
                    list_push_front(&s->queue[p], &o->link);
                    session_doom(s, "out of memory");
                    return;
                }
            }
            list_push_back(&s->inflight, &o->link);
            s->inflight_count++;
            s->inflight_bytes += wire_msg(o)->len;
        }
    }
}

static ssize_t write_batch(session_t *s)
{
    struct iovec iov[TX_BATCH];
    size_t count = 0;
    const fdset_t *fds = NULL;

    list_each(o, &s->inflight, out_t, link) {
        const msg_t *m = wire_msg(o);
        size_t skip = count == 0 ? s->tx_off : 0;

        /* Descriptors arrive with the first byte of a write, so a frame that
         * has some must start one. */
        if (m->fds && skip == 0) {
            if (count > 0)
                break;
            fds = m->fds;
        }
        iov[count].iov_base = (void *)(uintptr_t)(m->data + skip);
        iov[count].iov_len = IPC_FRAME_HEADER + m->len - skip;
        if (++count == TX_BATCH)
            break;
    }

    union {
        char           buf[CMSG_SPACE(sizeof(int) * IPC_MAX_FDS)];
        struct cmsghdr align;
    } control;
    struct msghdr mh = { .msg_iov = iov, .msg_iovlen = count };

    if (fds) {
        size_t bytes = fds->count * sizeof(int);
        memset(&control, 0, sizeof(control));
        mh.msg_control = control.buf;
        mh.msg_controllen = CMSG_SPACE(bytes);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(bytes);
        memcpy(CMSG_DATA(cm), fds->fd, bytes);
    }

    ssize_t n;
    do {
        n = sendmsg(s->io.fd, &mh, MSG_NOSIGNAL | MSG_DONTWAIT);
    } while (n < 0 && errno == EINTR);
    return n;
}

static void sent(session_t *s, size_t n)
{
    s->bytes_out += n;
    s->ctl->stats.bytes_out += n;

    while (n > 0) {
        out_t *o = list_first(&s->inflight, out_t, link);
        size_t left = IPC_FRAME_HEADER + wire_msg(o)->len - s->tx_off;
        if (n < left) {
            s->tx_off += n;
            return;
        }
        n -= left;
        s->tx_off = 0;
        s->inflight_count--;
        s->inflight_bytes -= wire_msg(o)->len;
        s->frames_out++;
        s->ctl->stats.frames_out++;
        list_remove(&o->link);
        if (o->wire)
            list_push_back(&s->unacked, &o->link);
        else
            out_done(s, o);
    }
}

/* The client is gone or stopped reading. What it sent before may still be in the
 * socket, so the connection stays open until that has been read. */
static void stop_writing(session_t *s)
{
    s->tx_dead = true;
    if (!s->durable)
        purge_queue(s);
    release_waiters(s);
    update_interest(s);
}

void session_flush(session_t *s)
{
    list_remove(&s->dirty_link);
    if (s->io.fd < 0 || s->tx_dead)
        return;

    for (int i = 0; i < WRITES_PER_TURN; i++) {
        fill_inflight(s);
        if (s->inflight_count == 0) {
            s->want_write = false;
            update_interest(s);
            return;
        }

        ssize_t n = write_batch(s);
        if (n >= 0) {
            sent(s, (size_t)n);
            made_progress(s);
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            s->want_write = true;
            update_interest(s);
            return;
        }
        if (errno == ETOOMANYREFS && s->tx_off == 0) {
            /* Too many descriptors are in transit. Only this message is lost. */
            out_t *o = list_first(&s->inflight, out_t, link);
            LOG_WARN("%s: descriptors could not be passed on", s->instance);
            list_remove(&o->link);
            s->inflight_count--;
            s->inflight_bytes -= wire_msg(o)->len;
            s->dropped++;
            s->ctl->stats.dropped_unfit++;
            out_done(s, o);
            continue;
        }
        if (errno != EPIPE && errno != ECONNRESET)
            LOG_WARN("%s: write failed: %s", session_name(s), strerror(errno));
        stop_writing(s);
        return;
    }

    /* Plenty left, but it is someone else's turn. */
    list_push_back(&s->ctl->dirty, &s->dirty_link);
}

/* ------------------------------------------------------------------- input */

/* Reads into the free part of rx and keeps any descriptors that came along. */
static ssize_t receive(session_t *s, size_t room)
{
    union {
        char           buf[CMSG_SPACE(sizeof(int) * SCM_MAX_FDS)];
        struct cmsghdr align;
    } control;
    struct iovec iov = { s->rx.data + s->rx.len, room };
    struct msghdr mh = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = control.buf,
        .msg_controllen = sizeof(control.buf),
    };

    ssize_t n;
    do {
        n = recvmsg(s->io.fd, &mh, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    } while (n < 0 && errno == EINTR);
    if (n < 0)
        return -1;

    bool lost = (mh.msg_flags & MSG_CTRUNC) != 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
        if (cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS)
            continue;
        size_t count = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < count; i++) {
            int fd;
            memcpy(&fd, CMSG_DATA(cm) + i * sizeof(int), sizeof(fd));
            if (s->rx_fd_count < ARRAY_LEN(s->rx_fds)) {
                s->rx_fds[s->rx_fd_count++] = fd;
            } else {
                close(fd);
                lost = true;
            }
        }
    }
    if (lost) {
        errno = EMSGSIZE;
        return -1;
    }
    return n;
}

/* What a client may use up before the others get their turn. */
typedef struct {
    unsigned frames;
    uint64_t until;
} budget_t;

static budget_t new_budget(void)
{
    return (budget_t){ FRAMES_PER_TURN, now_ms() + MS_PER_TURN };
}

static void process(session_t *s, budget_t *budget);

void session_read(session_t *s)
{
    budget_t budget = new_budget();

    for (int i = 0; i < READS_PER_TURN; i++) {
        size_t want = RX_CHUNK;
        size_t have = s->rx.len - s->rx_off;

        /* With a large frame under way, make room for all of it at once. */
        if (have >= IPC_FRAME_HEADER) {
            size_t need = IPC_FRAME_HEADER + (size_t)frame_get_header(s->rx.data + s->rx_off);
            if (need > have && need - have > want)
                want = need - have;
        }
        if (!buf_reserve(&s->rx, want)) {
            session_doom(s, "out of memory");
            return;
        }

        size_t room = s->rx.cap - s->rx.len;
        ssize_t n = receive(s, room);
        if (n == 0) {
            session_doom(s, "disconnected");
            return;
        }
        if (n < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                session_doom(s, errno == ECONNRESET ? "disconnected" : "read failed");
            return;
        }

        s->rx.len += (size_t)n;
        s->bytes_in += (uint64_t)n;
        s->ctl->stats.bytes_in += (uint64_t)n;
        process(s, &budget);

        bool more = !s->doomed && !s->waiting_on && list_empty(&s->ready_link);
        if (!more || (size_t)n < room)
            return;
    }
}

void session_process(session_t *s)
{
    budget_t budget = new_budget();
    process(s, &budget);
}

static void process(session_t *s, budget_t *budget)
{
    size_t limit = s->state == SESSION_HANDSHAKE ? HELLO_MAX_LEN : s->ctl->cfg.max_message_size;

    while (!s->doomed && !s->waiting_on && !s->rx_closed) {
        size_t have = s->rx.len - s->rx_off;
        if (have < IPC_FRAME_HEADER)
            break;

        size_t len = frame_get_header(s->rx.data + s->rx_off);
        if (len == 0 || len > limit) {
            LOG_WARN("%s: invalid frame length %zu", session_name(s), len);
            session_error(s, NULL, "too_large", "frame length is out of range");
            session_doom(s, "invalid frame length");
            break;
        }
        if (have < IPC_FRAME_HEADER + len)
            break;
        if (budget->frames == 0 || now_ms() > budget->until) {
            mark_ready(s);
            break;
        }
        budget->frames--;

        slice_t text = { s->rx.data + s->rx_off + IPC_FRAME_HEADER, len };
        s->rx_off += IPC_FRAME_HEADER + len;
        s->frames_in++;
        s->ctl->stats.frames_in++;
        controller_on_frame(s, text);
        limit = s->ctl->cfg.max_message_size;
    }

    if (s->rx_off == s->rx.len) {
        s->rx.len = 0;
        if (s->rx.cap > RX_KEEP)
            buf_free(&s->rx);
    } else if (s->rx_off > 0) {
        memmove(s->rx.data, s->rx.data + s->rx_off, s->rx.len - s->rx_off);
        s->rx.len -= s->rx_off;
    }
    s->rx_off = 0;
}

static void on_io(void *arg, uint32_t events)
{
    session_t *s = arg;

    if (events & EPOLLOUT)
        session_flush(s);
    /* While frames are still waiting in rx, reading more would only pile up. */
    if ((events & (EPOLLIN | EPOLLHUP | EPOLLERR)) && !s->doomed && !s->waiting_on && !s->rx_closed &&
        list_empty(&s->ready_link))
        session_read(s);
}

/* -------------------------------------------------------- durable delivery */

void session_ack(session_t *s, uint64_t seq)
{
    while (!list_empty(&s->unacked)) {
        out_t *o = list_first(&s->unacked, out_t, link);
        if (o->seq > seq)
            break;
        list_remove(&o->link);
        out_done(s, o);
    }
    made_progress(s);
}

/* Puts frames back in front of the queue they came from. */
static void requeue(session_t *s, list_t *from, bool redelivered)
{
    while (!list_empty(from)) {
        out_t *o = list_entry(from->prev, out_t, link);
        list_remove(&o->link);
        msg_unref(o->wire);
        o->wire = NULL;
        o->redelivered |= redelivered;
        list_push_front(&s->queue[o->priority], &o->link);
    }
}

static void go_offline(session_t *s)
{
    requeue(s, &s->inflight, false);
    requeue(s, &s->unacked, true);
    s->inflight_count = 0;
    s->inflight_bytes = 0;
    s->tx_off = 0;
    s->tx_seq = 0;

    /* Replies and errors mean nothing to the next connection. */
    for (int p = 0; p < PRIO_COUNT; p++) {
        list_each_safe(o, next, &s->queue[p], out_t, link) {
            if (!o->tracked) {
                list_remove(&o->link);
                out_done(s, o);
            }
        }
    }

    s->state = SESSION_OFFLINE;
    s->since = now_ms();
    s->doomed = false;
    s->tx_dead = false;
    s->want_write = false;
    event_loop_timer_start(s->ctl->loop, &s->timer, s->ctl->cfg.durable_expiry_ms);
    s->ctl->offline++;
}

void session_adopt(session_t *s, session_t *old)
{
    for (int p = 0; p < PRIO_COUNT; p++)
        list_splice_front(&s->queue[p], &old->queue[p]);
    s->queued_msgs += old->queued_msgs;
    s->queued_bytes += old->queued_bytes;
    s->queued_fds += old->queued_fds;
    note_expiry(s, old->next_expiry);
    s->dropped = old->dropped;
    old->queued_msgs = 0;
    old->queued_bytes = 0;
    old->queued_fds = 0;
    if (s->queued_msgs && list_empty(&s->dirty_link))
        list_push_back(&s->ctl->dirty, &s->dirty_link);
}

void session_restore(session_t *s, msg_t *m, const send_opts_t *opts, uint64_t store_id)
{
    /* The journal does not say whether it was sent before the restart. A receiver
     * that checks in vain is better off than one that does not know to check. */
    if (enqueue(s, m, opts, store_id))
        list_entry(s->queue[opts->priority].prev, out_t, link)->redelivered = true;
}

void session_drop_stored(session_t *s, uint64_t store_id)
{
    for (int p = 0; p < PRIO_COUNT; p++) {
        list_each(o, &s->queue[p], out_t, link) {
            if (o->store_id == store_id) {
                list_remove(&o->link);
                o->store_id = 0;
                out_done(s, o);
                return;
            }
        }
    }
}

void session_each_stored(session_t *s, void (*visit)(void *arg, const record_t *rec), void *arg)
{
    list_t *lists[] = { &s->unacked, &s->inflight, &s->queue[0], &s->queue[1], &s->queue[2] };

    for (size_t i = 0; i < ARRAY_LEN(lists); i++) {
        list_each(o, lists[i], out_t, link) {
            if (!o->store_id || o->msg->fds)
                continue;
            visit(arg, &(record_t){
                .type = REC_PUSH,
                .key = slice_str(s->instance),
                .id = o->store_id,
                .flags = (uint32_t)o->priority,
                .expires = o->wall_expires,
                .body = msg_text(o->msg),
            });
        }
    }
}

/* ----------------------------------------------------------------- closing */

static void on_timer(void *arg)
{
    session_t *s = arg;
    buf_t b = { 0 };

    switch (s->state) {
    case SESSION_HANDSHAKE:
        LOG_WARN("client pid=%d did not say hello in time", (int)s->pid);
        buf_puts(&b, "{\"type\":\"hello\",\"status\":\"error\",\"reason\":\"timeout\"}");
        session_reply(s, &b);
        s->ctl->stats.refused++;
        session_doom(s, "handshake timeout");
        break;
    case SESSION_ACTIVE:
        LOG_WARN("%s blocks its senders and reads nothing, dropping it", s->instance);
        session_doom(s, "stalled");
        break;
    case SESSION_OFFLINE:
        LOG_INFO("%s stayed away too long, dropping its messages", s->instance);
        controller_forget(s);
        break;
    }
}

void session_close(session_t *s)
{
    controller_t *c = s->ctl;
    session_state_t was = s->state;
    const char *reason = s->doom_reason;

    if (s->io.fd >= 0) {
        session_flush(s); /* so that a final error gets through */
        event_loop_unwatch(c->loop, &s->io);
        close(s->io.fd);
        s->io.fd = -1;
    }

    release_waiters(s);
    event_loop_timer_stop(c->loop, &s->timer);
    s->waiting_on = NULL;
    list_remove(&s->wait_link);
    list_remove(&s->ready_link);
    list_remove(&s->dirty_link);
    list_remove(&s->doom_link);
    list_remove(&s->monitor_link);
    while (s->rx_fd_count)
        close(s->rx_fds[--s->rx_fd_count]);
    buf_free(&s->rx);
    s->rx_off = 0;
    rpc_session_gone(s);

    if (was == SESSION_HANDSHAKE)
        c->pending--;
    else if (was == SESSION_ACTIVE)
        c->active--;
    else
        c->offline--;

    if (was == SESSION_ACTIVE) {
        LOG_INFO("%s left: %s", s->instance, reason);
        if (s->durable) {
            go_offline(s);
            controller_announce(s, false, reason);
            return;
        }
    }

    router_remove(s);
    if (was == SESSION_ACTIVE)
        controller_announce(s, false, reason);
    purge_queue(s);
    list_remove(&s->link);
    list_push_back(&c->graveyard, &s->link);
}

bool session_may(const session_t *s, acl_verb_t verb, slice_t object, slice_t alias)
{
    const acl_t *acl = &s->ctl->cfg.acl;

    if (verb != ACL_ADMIN && !acl_active(acl))
        return true;
    acl_subject_t who = {
        .uid = s->uid,
        .gid = s->gid,
        .groups = s->groups,
        .group_count = s->group_count,
        .service = slice_str(s->service),
    };
    return acl_check(acl, &who, verb, object, alias);
}
