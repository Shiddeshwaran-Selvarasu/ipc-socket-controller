/**
 ******************************************************************************
 * @file    ipcctl.c
 * @brief   Command line tool: publish, subscribe, call and look inside a broker.
 ******************************************************************************
 */

#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ipc_client.h"
#include "ipc_protocol.h"
#include "json.h"

typedef struct {
    const char *socket_path;
    const char *service;
    const char *instance;
    const char *priority;
    const char *group;
    long        count;
    long        timeout_ms;
    long        ttl_ms;
    bool        retain;
    bool        one;
    bool        durable;
    bool        full;
    bool        raw;
} options_t;

static options_t opt = { .count = -1, .timeout_ms = 5000 };
static volatile sig_atomic_t interrupted;
static long seen;

static void usage(FILE *out)
{
    fputs("Usage: ipcctl [options] COMMAND [arguments]\n"
          "\n"
          "Messages:\n"
          "  pub TOPIC [JSON]           publish a message (\"-\" reads JSON from stdin)\n"
          "  sub PATTERN...             print messages as they arrive\n"
          "  send TARGET [JSON]         send to a service or an instance\n"
          "  call TARGET METHOD [JSON]  send a request and print the reply\n"
          "  serve METHOD COMMAND...    answer requests with the output of a command\n"
          "\n"
          "Inspection:\n"
          "  clients, services, topics, retained, stats, info, ping\n"
          "  monitor                    print all traffic\n"
          "\n"
          "Administration:\n"
          "  kick INSTANCE              disconnect a client\n"
          "  forget INSTANCE            drop an offline durable client and its messages\n"
          "\n"
          "Options:\n"
          "  -s, --socket PATH          broker socket (default $" IPC_SOCKET_ENV "\n"
          "                             or " IPC_SOCKET_PATH ")\n"
          "  -S, --service NAME         connect as this service\n"
          "  -i, --instance NAME        connect under this instance name\n"
          "  -t, --timeout MS           wait this long for a reply (default 5000)\n"
          "  -n, --count N              sub, monitor, serve: exit after N messages\n"
          "  -r, --retain               pub: keep the message for later subscribers\n"
          "  -x, --ttl MS               pub, send: drop it if not delivered in time\n"
          "  -p, --priority P           pub, send: high, normal or low\n"
          "  -1, --one                  send: to one instance of the service only\n"
          "  -d, --durable              sub: keep messages while away (needs -i)\n"
          "  -g, --group NAME           sub: share the messages with this group\n"
          "  -f, --full                 sub: print whole frames, not just payloads\n"
          "  -R, --raw                  print JSON exactly as received\n"
          "  -V, --version              print the version and exit\n"
          "  -h, --help                 print this help and exit\n",
          out);
}

static int complain(const char *what, int rc, const ipc_client_t *c)
{
    const char *detail = ipc_last_error(c);
    fprintf(stderr, "ipcctl: %s: %s\n", what, *detail ? detail : ipc_strerror(rc));
    return 1;
}

/* ----------------------------------------------------------------- printing */

static void print_indented(slice_t value, int depth)
{
    json_iter_t it;
    slice_t key, item;
    bool any = false;

    if (!json_iter_init(&it, value)) {
        fwrite(value.p, 1, value.n, stdout);
        return;
    }
    putchar(it.object ? '{' : '[');
    while (json_iter_next(&it, &key, &item) > 0) {
        printf("%s\n%*s", any ? "," : "", (depth + 1) * 2, "");
        if (it.object)
            printf("\"%.*s\": ", (int)key.n, key.p);
        print_indented(item, depth + 1);
        any = true;
    }
    if (any)
        printf("\n%*s", depth * 2, "");
    putchar(it.object ? '}' : ']');
}

static void print_json(const char *json)
{
    if (opt.raw || !isatty(STDOUT_FILENO))
        fputs(json, stdout);
    else
        print_indented(slice_str(json), 0);
    putchar('\n');
}

static void number(slice_t object, const char *key, char *out, size_t size)
{
    slice_t value = { "", 0 };
    json_get(object, key, &value);
    snprintf(out, size, "%.*s", (int)value.n, value.p);
}

static slice_t text(slice_t object, const char *key)
{
    slice_t value, plain = { "", 0 };
    if (json_get(object, key, &value) && !json_plain_string(value, &plain))
        plain = value;
    return plain;
}

static void print_clients(slice_t list)
{
    json_iter_t it;
    slice_t key, item;

    printf("%-24s %-18s %-8s %7s %6s %7s %9s %9s %8s\n", "INSTANCE", "SERVICE", "STATE", "PID", "UID",
           "QUEUED", "SENT", "RECEIVED", "DROPPED");
    if (!json_iter_init(&it, list))
        return;
    while (json_iter_next(&it, &key, &item) > 0) {
        char pid[16], uid[16], queued[24], received[24], sent[24], dropped[24];
        slice_t online = text(item, "online"), durable = text(item, "durable");
        slice_t instance = text(item, "instance"), service = text(item, "service");
        const char *state = !slice_is(online, "true") ? "away" : slice_is(durable, "true") ? "durable" : "online";

        number(item, "pid", pid, sizeof(pid));
        number(item, "uid", uid, sizeof(uid));
        number(item, "queued", queued, sizeof(queued));
        number(item, "received", received, sizeof(received));
        number(item, "sent", sent, sizeof(sent));
        number(item, "dropped", dropped, sizeof(dropped));
        printf("%-24.*s %-18.*s %-8s %7s %6s %7s %9s %9s %8s\n", (int)instance.n, instance.p, (int)service.n,
               service.p, state, pid, uid, queued, sent, received, dropped);
    }
}

static void print_table(slice_t object)
{
    json_iter_t it;
    slice_t key, value;

    if (!json_iter_init(&it, object) || !it.object) {
        printf("%.*s\n", (int)object.n, object.p);
        return;
    }
    while (json_iter_next(&it, &key, &value) > 0)
        printf("%-24.*s %.*s\n", (int)key.n, key.p, (int)value.n, value.p);
}

/* ----------------------------------------------------------------- commands */

static char *read_stdin(void)
{
    buf_t b = { 0 };
    while (buf_reserve(&b, 4096)) {
        size_t n = fread(b.data + b.len, 1, 4095, stdin);
        if (n == 0)
            break;
        b.len += n;
    }
    if (b.failed || !b.data)
        return NULL;
    while (b.len && strchr(" \t\r\n", b.data[b.len - 1]))
        b.len--;
    b.data[b.len] = '\0';
    return b.data;
}

static int post(ipc_client_t *c, bool publish, int argc, char **argv)
{
    char *input = argc > 1 && strcmp(argv[1], "-") == 0 ? read_stdin() : NULL;
    const char *payload = input ? input : argc > 1 ? argv[1] : NULL;
    ipc_send_options_t options = {
        .retain = opt.retain,
        .one = opt.one,
        .confirm = true,
        .ttl_ms = opt.ttl_ms > 0 ? (uint64_t)opt.ttl_ms : 0,
        .priority = opt.priority,
    };

    int rc = publish ? ipc_publish(c, argv[0], payload, &options) : ipc_send(c, argv[0], payload, &options);
    free(input);
    if (rc < 0)
        return complain(argv[0], rc, c);
    if (isatty(STDOUT_FILENO))
        printf("delivered to %d client%s\n", rc, rc == 1 ? "" : "s");
    return 0;
}

static void on_message(ipc_client_t *c, const ipc_message_t *msg, void *user)
{
    (void)c;
    (void)user;
    if (opt.full) {
        print_json(msg->frame);
    } else {
        printf("%s ", msg->topic ? msg->topic : msg->from);
        print_json(msg->payload);
    }
    fflush(stdout);
    seen++;
}

static int run(ipc_client_t *c)
{
    while (!interrupted && (opt.count < 0 || seen < opt.count)) {
        int rc = ipc_dispatch(c, 200);
        if (rc < 0)
            return complain("connection", rc, c);
    }
    return 0;
}

static int subscribe(ipc_client_t *c, int argc, char **argv)
{
    ipc_on_message(c, on_message, NULL);
    for (int i = 0; i < argc; i++) {
        char pattern[512];
        if (opt.group)
            snprintf(pattern, sizeof(pattern), IPC_SHARE_PREFIX "%s/%s", opt.group, argv[i]);
        else
            snprintf(pattern, sizeof(pattern), "%s", argv[i]);
        int rc = ipc_subscribe(c, pattern, on_message, NULL);
        if (rc < 0)
            return complain(argv[i], rc, c);
    }
    return run(c);
}

static int call(ipc_client_t *c, const char *target, const char *method, const char *payload, char **reply)
{
    int rc = ipc_call(c, target, method, payload, (int)opt.timeout_ms, reply);
    return rc < 0 ? complain(target, rc, c) : 0;
}

/* Runs the command with the payload on stdin. Its output is the reply. */
static void on_request(ipc_client_t *c, const ipc_message_t *msg, void *user)
{
    char path[] = "/tmp/ipcctl.XXXXXX";
    int fd = mkstemp(path);
    buf_t command = { 0 }, output = { 0 };

    seen++;
    if (fd < 0 || write(fd, msg->payload, msg->payload_len) != (ssize_t)msg->payload_len) {
        ipc_reply_error(c, msg->id, "failed", "cannot store the payload");
        goto out;
    }
    buf_printf(&command, "%s < %s", (const char *)user, path);
    buf_add(&command, "", 1);
    FILE *pipe = command.failed ? NULL : popen(command.data, "r");
    if (pipe) {
        while (buf_reserve(&output, 4096)) {
            size_t n = fread(output.data + output.len, 1, 4095, pipe);
            if (n == 0)
                break;
            output.len += n;
        }
    }
    int status = pipe ? pclose(pipe) : -1;
    while (output.len && output.data[output.len - 1] == '\n')
        output.len--;

    if (status != 0) {
        ipc_reply_error(c, msg->id, "failed", "the command failed");
    } else if (json_valid(buf_slice(&output))) {
        output.data[output.len] = '\0';
        ipc_reply(c, msg->id, output.data);
    } else {
        buf_t quoted = { 0 };
        json_quote(&quoted, buf_slice(&output));
        buf_add(&quoted, "", 1);
        if (quoted.failed || ipc_reply(c, msg->id, quoted.data) < 0)
            ipc_reply_error(c, msg->id, "failed", "the output is not text");
        buf_free(&quoted);
    }
out:
    if (fd >= 0) {
        close(fd);
        unlink(path);
    }
    buf_free(&command);
    buf_free(&output);
}

static int serve(ipc_client_t *c, int argc, char **argv)
{
    buf_t command = { 0 };

    for (int i = 1; i < argc; i++)
        buf_printf(&command, "%s%s", i > 1 ? " " : "", argv[i]);
    buf_add(&command, "", 1);
    int rc = command.failed ? IPC_ERR_MEMORY : ipc_on_request(c, argv[0], on_request, command.data);
    rc = rc < 0 ? complain("serve", rc, c) : run(c);
    buf_free(&command);
    return rc;
}

static int inspect(ipc_client_t *c, const char *method)
{
    char *reply;
    if (call(c, IPC_BROKER_NAME, method, NULL, &reply))
        return 1;
    if (opt.raw || !isatty(STDOUT_FILENO))
        puts(reply);
    else if (strcmp(method, "clients") == 0)
        print_clients(slice_str(reply));
    else
        print_table(slice_str(reply));
    free(reply);
    return 0;
}

static int administer(ipc_client_t *c, const char *method, const char *instance)
{
    buf_t b = { 0 };
    buf_puts(&b, "{\"instance\":");
    json_quote(&b, slice_str(instance));
    buf_puts(&b, "}");
    buf_add(&b, "", 1);
    int rc = b.failed ? 1 : call(c, IPC_BROKER_NAME, method, b.data, NULL);
    buf_free(&b);
    return rc;
}

static void on_monitor(ipc_client_t *c, const ipc_message_t *msg, void *user)
{
    slice_t frame = { msg->frame, msg->frame_len };
    slice_t kind = text(frame, "kind"), from = text(frame, "from"), to = text(frame, "to");
    slice_t delivered = text(frame, "delivered"), inner = { "", 0 };
    char stamp[16];
    struct timespec now;
    struct tm tm;

    (void)c;
    (void)user;
    if (!kind.n)
        return;
    json_get(frame, "frame", &inner);
    clock_gettime(CLOCK_REALTIME, &now);
    localtime_r(&now.tv_sec, &tm);
    strftime(stamp, sizeof(stamp), "%H:%M:%S", &tm);
    printf("%s.%03ld %-8.*s %.*s -> %.*s (%.*s) %.*s\n", stamp, now.tv_nsec / 1000000, (int)kind.n, kind.p,
           (int)from.n, from.p, (int)to.n, to.p, (int)delivered.n, delivered.p, (int)inner.n, inner.p);
    fflush(stdout);
    seen++;
}

static int monitor(ipc_client_t *c)
{
    ipc_on_frame(c, on_monitor, NULL);
    return call(c, IPC_BROKER_NAME, "monitor", NULL, NULL) ? 1 : run(c);
}

static void on_interrupt(int signo)
{
    (void)signo;
    interrupted = 1;
}

static bool parse_long(const char *arg, long min, long *out)
{
    char *end;
    errno = 0;
    *out = strtol(arg, &end, 10);
    return errno == 0 && *arg && !*end && *out >= min;
}

/* Reads options up to the first argument, or with `anywhere` between all of them.
 * Returns the index of the first argument, or -1 minus the exit status. */
static int parse_options(int argc, char **argv, bool anywhere)
{
    static const struct option longopts[] = {
        { "socket", required_argument, NULL, 's' },   { "service", required_argument, NULL, 'S' },
        { "instance", required_argument, NULL, 'i' }, { "timeout", required_argument, NULL, 't' },
        { "count", required_argument, NULL, 'n' },    { "retain", no_argument, NULL, 'r' },
        { "ttl", required_argument, NULL, 'x' },      { "priority", required_argument, NULL, 'p' },
        { "one", no_argument, NULL, '1' },            { "durable", no_argument, NULL, 'd' },
        { "group", required_argument, NULL, 'g' },    { "full", no_argument, NULL, 'f' },
        { "raw", no_argument, NULL, 'R' },            { "version", no_argument, NULL, 'V' },
        { "help", no_argument, NULL, 'h' },           { NULL, 0, NULL, 0 },
    };
    static const char shortopts[] = "+s:S:i:t:n:rx:p:1dg:fRVh";
    bool ok = true;
    int o;

    optind = 0; /* start over */
    while ((o = getopt_long(argc, argv, anywhere ? shortopts + 1 : shortopts, longopts, NULL)) != -1) {
        switch (o) {
        case 's': opt.socket_path = optarg; break;
        case 'S': opt.service = optarg; break;
        case 'i': opt.instance = optarg; break;
        case 't': ok = parse_long(optarg, 1, &opt.timeout_ms); break;
        case 'n': ok = parse_long(optarg, 1, &opt.count); break;
        case 'r': opt.retain = true; break;
        case 'x': ok = parse_long(optarg, 1, &opt.ttl_ms); break;
        case 'p': opt.priority = optarg; break;
        case '1': opt.one = true; break;
        case 'd': opt.durable = true; break;
        case 'g': opt.group = optarg; break;
        case 'f': opt.full = true; break;
        case 'R': opt.raw = true; break;
        case 'V': puts("ipcctl " IPC_VERSION); return -1;
        case 'h': usage(stdout); return -1;
        default: fputs("Try 'ipcctl --help'.\n", stderr); return -3;
        }
        if (!ok) {
            fprintf(stderr, "ipcctl: not a valid number: %s\n", optarg);
            return -3;
        }
    }
    return optind;
}

/* Returns the exit status, or -1 when the command line makes no sense. */
static int run_command(ipc_client_t *c, const char *command, int argc, char **argv)
{
    static const char *const inspections[] = { "clients", "services", "topics", "retained", "stats", "info", "ping" };

    if (strcmp(command, "pub") == 0 && argc >= 1 && argc <= 2)
        return post(c, true, argc, argv);
    if (strcmp(command, "send") == 0 && argc >= 1 && argc <= 2)
        return post(c, false, argc, argv);
    if (strcmp(command, "sub") == 0 && argc >= 1)
        return subscribe(c, argc, argv);
    if (strcmp(command, "monitor") == 0 && argc == 0)
        return monitor(c);
    if (strcmp(command, "serve") == 0 && argc >= 2)
        return serve(c, argc, argv);
    if ((strcmp(command, "kick") == 0 || strcmp(command, "forget") == 0) && argc == 1)
        return administer(c, command, argv[0]);
    if (strcmp(command, "call") == 0 && argc >= 2 && argc <= 3) {
        char *reply;
        int status = call(c, argv[0], argv[1], argc == 3 ? argv[2] : NULL, &reply);
        if (status == 0)
            print_json(reply);
        free(reply);
        return status;
    }
    for (size_t i = 0; i < ARRAY_LEN(inspections) && argc == 0; i++) {
        if (strcmp(command, inspections[i]) == 0)
            return inspect(c, command);
    }
    return -1;
}

int main(int argc, char **argv)
{
    int first = parse_options(argc, argv, false);
    if (first < 0)
        return -1 - first;
    if (first == argc) {
        usage(stderr);
        return 2;
    }

    /* Options may also follow the command. What comes after the method name of
     * "serve" is someone else's command line, though. */
    const char *command = argv[first];
    argc -= first;
    argv += first;
    first = parse_options(argc, argv, strcmp(command, "serve") != 0);
    if (first < 0)
        return -1 - first;
    if (opt.durable && !opt.instance) {
        fputs("ipcctl: --durable needs --instance\n", stderr);
        return 2;
    }

    struct sigaction sa = { .sa_handler = on_interrupt };
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    ipc_client_t *c;
    int rc = ipc_connect(&c, &(ipc_options_t){
        .socket_path = opt.socket_path,
        .service = opt.service,
        .instance = opt.instance,
        .durable = opt.durable,
    });
    if (rc < 0)
        return complain("cannot connect", rc, NULL);

    int status = run_command(c, command, argc - first, argv + first);
    ipc_close(c);
    if (status < 0) {
        fprintf(stderr, "ipcctl: unknown command or wrong arguments: %s\nTry 'ipcctl --help'.\n", command);
        return 2;
    }
    return status;
}
