/* Exercises the C library against the broker at argv[1]. Prints "restart" when it
 * wants the broker to crash and come back, and waits for a line on stdin. */

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ipc_client.h"

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #cond);         \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

static const char *path;
static char seen[4096];
static int events;

static ipc_client_t *join(ipc_options_t options)
{
    ipc_client_t *c;
    options.socket_path = path;
    CHECK(ipc_connect(&c, &options) == IPC_OK);
    return c;
}

/* Adds "topic=payload;" to `seen`. */
static void note(ipc_client_t *c, const ipc_message_t *msg, void *user)
{
    size_t used = strlen(seen);
    (void)c;
    snprintf(seen + used, sizeof(seen) - used, "%s%s=%s%s;", user ? (const char *)user : "",
             msg->topic ? msg->topic : msg->from, msg->payload, msg->redelivered ? "!" : "");
}

/* Runs callbacks until `seen` is as expected. */
static void expect(ipc_client_t *c, const char *expected)
{
    for (int i = 0; i < 100 && strlen(seen) < strlen(expected); i++)
        CHECK(ipc_dispatch(c, 100) >= 0);
    if (strcmp(seen, expected) != 0) {
        fprintf(stderr, "expected %s\n     got %s (%s)\n", expected, seen, ipc_last_error(c));
        exit(1);
    }
    seen[0] = '\0';
}

/* Waits until something has arrived, without reading it. */
static void wait_readable(const ipc_client_t *c)
{
    struct pollfd p = { .fd = ipc_fd(c), .events = POLLIN };
    CHECK(poll(&p, 1, 10000) == 1);
}

static void restart_broker(void)
{
    char line[16];
    puts("restart");
    fflush(stdout);
    CHECK(fgets(line, sizeof(line), stdin));
}

static void test_messages(void)
{
    ipc_client_t *a = join((ipc_options_t){ .instance = "a" });
    ipc_client_t *b = join((ipc_options_t){ .service = "svc", .instance = "b" });
    ipc_send_options_t confirm = { .confirm = true };

    CHECK(strcmp(ipc_instance(a), "a") == 0 && ipc_connected(a) && ipc_fd(a) >= 0);
    CHECK(ipc_subscribe(b, "t.+", note, NULL) == IPC_OK);
    CHECK(ipc_subscribe(b, "$share/g/t.1", note, "shared:") == IPC_OK);
    CHECK(ipc_on_message(b, note, NULL) == IPC_OK);

    CHECK(ipc_publish(a, "t.1", "{\"x\": 1}", &confirm) == 2);
    CHECK(ipc_publish(a, "nobody", NULL, &confirm) == 0);
    CHECK(ipc_send(a, "svc", "[]", &confirm) == 1);
    CHECK(ipc_send(a, "nobody", NULL, &confirm) == IPC_ERR_REMOTE);
    CHECK(strcmp(ipc_last_error(a), "no_route: no such service or instance") == 0);
    /* Both callbacks match both copies. */
    expect(b, "t.1={\"x\": 1};shared:t.1={\"x\": 1};t.1={\"x\": 1};shared:t.1={\"x\": 1};a=[];");

    CHECK(ipc_unsubscribe(b, "$share/g/t.1") == IPC_OK);
    CHECK(ipc_unsubscribe(b, "never") == IPC_ERR_ARGUMENT);
    CHECK(ipc_publish(a, "t.2", NULL, NULL) == IPC_OK);
    expect(b, "t.2=null;");
    CHECK(ipc_dispatch(b, 0) == 0);

    CHECK(ipc_publish(a, "t", "{broken", NULL) == IPC_ERR_ARGUMENT);
    CHECK(ipc_publish(a, "", NULL, NULL) == IPC_ERR_ARGUMENT);
    CHECK(ipc_publish(a, "a.*", NULL, &confirm) == IPC_ERR_REMOTE);
    CHECK(ipc_subscribe(a, "a.#.b", note, NULL) == IPC_ERR_REMOTE);

    char *big = malloc(2000000);
    memset(big, ' ', 1999999);
    big[1999999] = '\0';
    big[0] = '1';
    CHECK(ipc_publish(a, "t", big, NULL) == IPC_ERR_TOO_LARGE);
    big[900000] = '\0';
    CHECK(ipc_publish(a, "t.big", big, NULL) == IPC_OK);
    CHECK(ipc_dispatch(b, 5000) == 1);
    seen[0] = '\0';
    free(big);
    ipc_close(a);
    ipc_close(b);
}

static void on_echo(ipc_client_t *c, const ipc_message_t *msg, void *user)
{
    (void)user;
    CHECK(strcmp(msg->method, "echo") == 0);
    CHECK(ipc_reply(c, msg->id, msg->payload) == IPC_OK);
}

static void on_any(ipc_client_t *c, const ipc_message_t *msg, void *user)
{
    (void)user;
    CHECK(ipc_reply_error(c, msg->id, "refused", msg->method) == IPC_OK);
}

static void on_answer(ipc_client_t *c, int status, const ipc_message_t *reply, void *user)
{
    int *count = user;
    (void)c;
    if (*count == 0)
        CHECK(status == IPC_OK && strcmp(reply->payload, "5") == 0);
    else
        CHECK(status == IPC_ERR_REMOTE && strcmp(ipc_last_error(c), "refused: other") == 0);
    ++*count;
}

/* A callback may make calls of its own. */
static void on_nested(ipc_client_t *c, const ipc_message_t *msg, void *user)
{
    char *reply;
    (void)user;
    CHECK(ipc_call(c, "$broker", "ping", NULL, 1000, &reply) == IPC_OK);
    CHECK(strcmp(reply, "\"pong\"") == 0);
    CHECK(ipc_dispatch(c, 0) == IPC_ERR_ARGUMENT);
    free(reply);
    note(c, msg, NULL);
}

static void test_calls(void)
{
    ipc_client_t *server = join((ipc_options_t){ .service = "server" });
    ipc_client_t *c = join((ipc_options_t){ .instance = "caller" });
    char *reply;
    int answers = 0;

    CHECK(ipc_on_request(server, "echo", on_echo, NULL) == IPC_OK);
    CHECK(ipc_call_async(c, "server", "echo", "5", 0, on_answer, &answers) == IPC_OK);
    CHECK(ipc_dispatch(server, 1000) == 1);
    CHECK(ipc_dispatch(c, 1000) == 1 && answers == 1);
    CHECK(ipc_on_request(server, NULL, on_any, NULL) == IPC_OK);
    CHECK(ipc_call_async(c, "server", "other", NULL, 0, on_answer, &answers) == IPC_OK);
    CHECK(ipc_dispatch(server, 1000) == 1);
    CHECK(ipc_dispatch(c, 1000) == 1 && answers == 2);

    CHECK(ipc_call(c, "server", "slow", NULL, 50, &reply) == IPC_ERR_TIMEOUT && !reply);
    CHECK(ipc_call(c, "nobody", "x", NULL, 0, NULL) == IPC_ERR_REMOTE);
    CHECK(ipc_call(c, "$broker", "stats", NULL, 0, &reply) == IPC_OK && strstr(reply, "\"clients\":2"));
    free(reply);

    CHECK(ipc_subscribe(c, "n", on_nested, NULL) == IPC_OK);
    CHECK(ipc_publish(server, "n", "1", NULL) == IPC_OK && ipc_publish(server, "n", "2", NULL) == IPC_OK);
    expect(c, "n=1;n=2;");
    ipc_close(server);
    ipc_close(c);
}

static void on_fd(ipc_client_t *c, const ipc_message_t *msg, void *user)
{
    (void)c;
    CHECK(msg->fd_count == 1);
    CHECK(write(msg->fds[0], "x", 1) == 1);
    ++*(int *)user;
}

static void test_descriptors(void)
{
    ipc_client_t *a = join((ipc_options_t){ 0 });
    ipc_client_t *b = join((ipc_options_t){ .instance = "b" });
    int pipe_fds[2], count = 0;
    char byte;

    CHECK(pipe(pipe_fds) == 0);
    CHECK(ipc_on_message(b, on_fd, &count) == IPC_OK);
    CHECK(ipc_send(a, "b", NULL, &(ipc_send_options_t){ .fds = &pipe_fds[1], .fd_count = 1 }) == IPC_OK);
    close(pipe_fds[1]);
    CHECK(ipc_dispatch(b, 1000) == 1 && count == 1);
    CHECK(read(pipe_fds[0], &byte, 1) == 1 && read(pipe_fds[0], &byte, 1) == 0); /* closed everywhere */
    close(pipe_fds[0]);
    ipc_close(a);
    ipc_close(b);
}

static void on_connection(ipc_client_t *c, bool connected, void *user)
{
    (void)c;
    (void)user;
    events = events * 10 + (connected ? 1 : 2);
}

static void on_lost(ipc_client_t *c, int status, const ipc_message_t *reply, void *user)
{
    (void)c;
    *(bool *)user = status == IPC_ERR_DISCONNECTED && !reply;
}

static void test_restart(void)
{
    ipc_client_t *plain = join((ipc_options_t){ 0 });
    ipc_client_t *c = join((ipc_options_t){ .instance = "back", .reconnect = true });
    ipc_client_t *d = join((ipc_options_t){ .instance = "durable", .durable = true, .reconnect = true });
    bool lost = false;

    ipc_on_connection(c, on_connection, NULL);
    CHECK(ipc_subscribe(c, "r", note, NULL) == IPC_OK);
    CHECK(ipc_subscribe(d, "r", note, "d:") == IPC_OK);
    CHECK(ipc_call_async(c, ipc_instance(plain), "never", NULL, 60000, on_lost, &lost) == IPC_OK);
    CHECK(ipc_publish(plain, "r", "1", &(ipc_send_options_t){ .confirm = true }) == 2);
    wait_readable(c);
    wait_readable(d);

    restart_broker();

    CHECK(ipc_publish(plain, "r", "2", NULL) == IPC_ERR_DISCONNECTED);
    CHECK(ipc_dispatch(plain, 10) == 1); /* the request from before, too late to answer */
    CHECK(ipc_dispatch(plain, 10) == IPC_ERR_DISCONNECTED && !ipc_connected(plain));
    ipc_close(plain);
    expect(c, "r=1;");
    for (int i = 0; i < 50 && events != 21; i++)
        CHECK(ipc_dispatch(c, 100) >= 0);
    CHECK(events == 21 && lost);
    /* `c` sends on the new connection at once, `d` has yet to notice. */
    CHECK(ipc_publish(c, "r", "3", NULL) == IPC_OK);
    /* `d` handled the first message but could not confirm it any more. */
    expect(d, "d:r=1;d:r=1!;d:r=3;");
    CHECK(ipc_publish(d, "r", "4", NULL) == IPC_OK);
    expect(c, "r=4;");
    ipc_close(c);
    ipc_close(d);

    /* What `d` handled has been confirmed and does not come again. */
    d = join((ipc_options_t){ .instance = "durable", .durable = true });
    CHECK(ipc_dispatch(d, 50) == 0);
    ipc_close(d);
}

static void test_errors(void)
{
    ipc_client_t *c, *taken = join((ipc_options_t){ .instance = "taken" });

    CHECK(ipc_connect(&c, &(ipc_options_t){ .socket_path = "/nonexistent" }) == IPC_ERR_CONNECT && errno == ENOENT);
    CHECK(strcmp(ipc_last_error(NULL), "/nonexistent: No such file or directory") == 0);
    CHECK(ipc_connect(&c, &(ipc_options_t){ .socket_path = path, .instance = "taken" }) == IPC_ERR_REFUSED && !c);
    CHECK(strcmp(ipc_last_error(NULL), "instance name is already in use") == 0);
    CHECK(ipc_connect(&c, &(ipc_options_t){ .socket_path = path, .durable = true }) == IPC_ERR_ARGUMENT);
    CHECK(ipc_connect(NULL, NULL) == IPC_ERR_ARGUMENT);
    for (int e = 0; e >= -10; e--)
        CHECK(ipc_strerror(e));
    ipc_close(taken);
    ipc_close(NULL);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    path = argv[1];
    test_messages();
    test_calls();
    test_descriptors();
    test_errors();
    test_restart();
    return 0;
}
