/**
 ******************************************************************************
 * @file    ipc_bench.c
 * @brief   Measures a running broker: round trips and throughput, with every
 *          client in a process of its own.
 ******************************************************************************
 */

#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ipc_client.h"

static const char *path;
static long received;

static void die(const char *what, int rc)
{
    fprintf(stderr, "ipc_bench: %s: %s\n", what, ipc_strerror(rc));
    exit(1);
}

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static ipc_client_t *join(const char *service, const char *overflow)
{
    ipc_client_t *c;
    int rc = ipc_connect(&c, &(ipc_options_t){ .socket_path = path, .service = service, .overflow = overflow });
    if (rc < 0)
        die("connect", rc);
    return c;
}

/* A JSON string of `size` bytes, quotes included. */
static char *make_payload(size_t size)
{
    char *p = malloc(size + 1);
    memset(p, 'x', size);
    p[0] = p[size - 1] = '"';
    p[size] = '\0';
    return p;
}

static void echo(ipc_client_t *c, const ipc_message_t *msg, void *user)
{
    (void)user;
    ipc_reply(c, msg->id, msg->payload);
}

static void count(ipc_client_t *c, const ipc_message_t *msg, void *user)
{
    (void)c;
    (void)msg;
    (void)user;
    received++;
}

static int compare(const void *a, const void *b)
{
    double d = *(const double *)a - *(const double *)b;
    return (d > 0) - (d < 0);
}

static void ready(int fd)
{
    if (write(fd, "x", 1) != 1)
        exit(1);
}

static void await(int fd, int n)
{
    char byte;
    while (n--) {
        if (read(fd, &byte, 1) != 1)
            exit(1);
    }
}

static void round_trips(size_t size, long n)
{
    int sync[2];
    if (pipe(sync) < 0)
        exit(1);
    pid_t server = fork();
    if (server == 0) {
        ipc_client_t *c = join("bench-echo", NULL);
        ipc_on_request(c, "echo", echo, NULL);
        ready(sync[1]);
        while (ipc_dispatch(c, -1) >= 0)
            ;
        exit(0);
    }
    await(sync[0], 1);

    ipc_client_t *c = join(NULL, NULL);
    char *payload = make_payload(size), *reply;
    double *times = malloc((size_t)n * sizeof(*times));
    double start = now();
    for (long i = 0; i < n; i++) {
        double t = now();
        int rc = ipc_call(c, "bench-echo", "echo", payload, 0, &reply);
        if (rc < 0)
            die("call", rc);
        free(reply);
        times[i] = (now() - t) * 1e6;
    }
    double total = now() - start;
    qsort(times, (size_t)n, sizeof(*times), compare);
    printf("round trip  %7zu B   %9.0f calls/s   p50 %6.1f us   p99 %6.1f us   p99.9 %6.1f us\n", size, (double)n / total,
           times[n / 2], times[n * 99 / 100], times[n * 999 / 1000]);
    free(times);
    free(payload);
    ipc_close(c);
    kill(server, SIGKILL);
    waitpid(server, NULL, 0);
}

/* Nothing is dropped: the subscribers ask the broker to slow down the sender. */
static void throughput(size_t size, long n, int subscribers)
{
    int sync[2], done[2];
    if (pipe(sync) < 0 || pipe(done) < 0)
        exit(1);
    for (int i = 0; i < subscribers; i++) {
        if (fork() == 0) {
            ipc_client_t *c = join(NULL, "block");
            ipc_subscribe(c, "bench.data", count, NULL);
            ready(sync[1]);
            while (received < n) {
                if (ipc_dispatch(c, -1) < 0)
                    exit(1);
            }
            ready(done[1]);
            exit(0);
        }
    }
    await(sync[0], subscribers);

    ipc_client_t *c = join(NULL, NULL);
    char *payload = make_payload(size);
    double start = now();
    for (long i = 0; i < n; i++) {
        int rc = ipc_publish(c, "bench.data", payload, NULL);
        if (rc < 0)
            die("publish", rc);
    }
    await(done[0], subscribers);
    double total = now() - start;
    double messages = (double)n * subscribers / total;
    printf("publish 1:%-3d %5zu B   %9.0f msg/s delivered   %7.1f MB/s\n", subscribers, size, messages,
           messages * (double)size / 1e6);
    free(payload);
    ipc_close(c);
    while (wait(NULL) > 0)
        ;
}

int main(int argc, char **argv)
{
    long scale = 1;
    int o;

    while ((o = getopt(argc, argv, "s:x:h")) != -1) {
        if (o == 's') {
            path = optarg;
        } else if (o == 'x' && atol(optarg) > 0) {
            scale = atol(optarg);
        } else {
            fputs("Usage: ipc_bench [-s SOCKET] [-x TIMES_AS_MANY_MESSAGES]\n", stderr);
            return o == 'h' ? 0 : 2;
        }
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    round_trips(64, 50000 * scale);
    round_trips(4096, 50000 * scale);
    round_trips(65536, 10000 * scale);
    throughput(64, 500000 * scale, 1);
    throughput(4096, 200000 * scale, 1);
    throughput(65536, 20000 * scale, 1);
    throughput(64, 100000 * scale, 10);
    return 0;
}
