/* A whole broker with four clients. Two of them send whatever the fuzzer likes,
 * the other two check that what comes out is well-formed and honestly labelled. */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/un.h>
#include <unistd.h>

#include "controller.h"
#include "json.h"

#define CLIENTS 4

static int  fds[CLIENTS];
static char rx[CLIENTS][1 << 20];
static size_t have[CLIENTS];
static char path[64];

static void turn(controller_t *c)
{
    for (int i = 0; i < 4; i++) {
        if (controller_run_once(c, 0) < 0)
            abort();
    }
}

static bool known(slice_t name)
{
    return slice_is(name, "c0") || slice_is(name, "c1") || slice_is(name, "c2") || slice_is(name, "c3") ||
           slice_is(name, IPC_BROKER_NAME);
}

static void check(int i, slice_t text)
{
    envelope_t env;
    slice_t type, from;

    if (envelope_parse(text, &env) || !envelope_string(&env, F_TYPE, &type))
        abort();
    if (slice_is(type, "publish") || slice_is(type, "send") || slice_is(type, "request") || slice_is(type, "reply")) {
        if (!envelope_string(&env, F_FROM, &from) || (i >= 2 && !known(from)))
            abort();
    }
}

static void receive(int i)
{
    ssize_t n;
    while (fds[i] >= 0 && (n = recv(fds[i], rx[i] + have[i], sizeof(rx[i]) - have[i], MSG_DONTWAIT)) > 0) {
        size_t off = 0;
        have[i] += (size_t)n;
        while (have[i] - off >= 4) {
            uint32_t len = frame_get_header(rx[i] + off);
            if (len == 0 || len > sizeof(rx[i]) - 4)
                abort();
            if (have[i] - off - 4 < len)
                break;
            if (i >= 2)
                check(i, (slice_t){ rx[i] + off + 4, len });
            off += 4 + len;
        }
        memmove(rx[i], rx[i] + off, have[i] - off);
        have[i] -= off;
    }
}

static void put(int i, const void *data, size_t n)
{
    if (fds[i] >= 0 && send(fds[i], data, n, MSG_NOSIGNAL | MSG_DONTWAIT) < 0 && errno != EAGAIN) {
        close(fds[i]);
        fds[i] = -1;
    }
}

static void put_frame(int i, const void *data, size_t n)
{
    char header[4];
    frame_put_header(header, (uint32_t)n);
    put(i, header, 4);
    put(i, data, n);
}

static void join(controller_t *c, int i)
{
    static const char *const extra[CLIENTS] = {
        "\"protocol\":2,\"service\":\"s\",\"subscriptions\":[\"a.#\",\"$share/g/b\"]", "\"service\":\"s\",\"subscriptions\":[\"*\"]",
        "\"protocol\":2,\"service\":\"s\",\"durable\":true,\"subscriptions\":[\"#\",\"$sys.#\"]",
        "\"protocol\":2,\"overflow\":\"drop_old\",\"subscriptions\":[\"$share/g/b\",\"a.+\"]",
    };
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    char hello[256];

    memcpy(addr.sun_path, path, strlen(path) + 1);
    fds[i] = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    have[i] = 0;
    if (connect(fds[i], (struct sockaddr *)&addr, sizeof(addr)) < 0)
        abort();
    int n = snprintf(hello, sizeof(hello), "{\"type\":\"hello\",\"instance\":\"c%d\",%s}", i, extra[i]);
    put_frame(i, hello, (size_t)n);
    turn(c);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    config_t cfg;
    char option[128];

    logger_level = LOG_LEVEL_NONE;
    snprintf(path, sizeof(path), "/tmp/ipc-fuzz-%d", (int)getpid());
    snprintf(option, sizeof(option), "socket=%s", path);
    if (config_init(&cfg) < 0 || config_set(&cfg, option) < 0 || config_set(&cfg, "queue_max_messages=20") < 0 ||
        config_set(&cfg, "max_calls=5") < 0)
        abort();
    controller_t *c = controller_new(&cfg, -1);
    if (!c)
        abort();
    for (int i = 0; i < CLIENTS; i++)
        join(c, i);

    /* Each step is a control byte, a length and that much data. */
    while (size >= 2) {
        int i = data[0] & 1;
        int action = (data[0] >> 1) & 7;
        size_t n = data[1];
        data += 2;
        size -= 2;
        if (n > size)
            n = size;
        if (action == 0) {
            put(i, data, n); /* as it is, framing included */
        } else if (action == 1 && fds[i] >= 0) {
            close(fds[i]);
            fds[i] = -1;
            turn(c);
            join(c, i);
            n = 0;
        } else if (action == 2 && fds[2] >= 0) {
            close(fds[2]); /* the durable one goes and comes back */
            turn(c);
            put_frame(i, data, n);
            turn(c);
            join(c, 2);
        } else if (n > 0) {
            put_frame(i, data, n);
        }
        turn(c);
        for (int k = 0; k < CLIENTS; k++)
            receive(k);
        data += n;
        size -= n;
    }

    for (int i = 0; i < CLIENTS; i++) {
        if (fds[i] >= 0)
            close(fds[i]);
    }
    controller_free(c);
    return 0;
}
