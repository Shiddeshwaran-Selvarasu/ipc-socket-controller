/**
 ******************************************************************************
 * @file    main.c
 * @brief   Command line, signals and the main loop.
 ******************************************************************************
 */

#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <unistd.h>

#include "controller.h"
#include "daemon.h"

#define MAX_OVERRIDES 64

typedef struct {
    const char *config_path;
    const char *overrides[MAX_OVERRIDES]; /* "key=value", applied after the file */
    size_t      override_count;
    bool        check_only;
} options_t;

typedef struct {
    controller_t *ctl;
    options_t     options;
    io_watch_t    signals;
    loop_timer_t  watchdog;
    uint64_t      watchdog_ms;
} app_t;

static void usage(FILE *out)
{
    fputs("Usage: ipc_controller [options]\n"
          "\n"
          "A message broker for local processes, on a Unix domain socket.\n"
          "\n"
          "  -c, --config FILE      read settings from FILE, and again on SIGHUP\n"
          "  -s, --socket PATH      listen on PATH (default " IPC_SOCKET_PATH ")\n"
          "  -d, --state-dir DIR    keep retained messages and durable queues in DIR\n"
          "  -l, --log-level LEVEL  none, error, warn, info or debug\n"
          "  -o, --option KEY=VALUE set anything the config file can set\n"
          "  -t, --check            check the settings and exit\n"
          "  -V, --version          print the version and exit\n"
          "  -h, --help             print this help and exit\n",
          out);
}

static bool add_override(options_t *o, const char *key, const char *value)
{
    static char storage[MAX_OVERRIDES][512];

    if (o->override_count == MAX_OVERRIDES)
        return false;
    char *text = storage[o->override_count];
    int n = key ? snprintf(text, sizeof(storage[0]), "%s=%s", key, value)
                : snprintf(text, sizeof(storage[0]), "%s", value);
    if (n < 0 || (size_t)n >= sizeof(storage[0]))
        return false;
    o->overrides[o->override_count++] = text;
    return true;
}

/* Returns -1 to go on, otherwise the exit status. */
static int parse_options(int argc, char **argv, options_t *o)
{
    static const struct option longopts[] = {
        { "config", required_argument, NULL, 'c' },    { "socket", required_argument, NULL, 's' },
        { "state-dir", required_argument, NULL, 'd' }, { "log-level", required_argument, NULL, 'l' },
        { "option", required_argument, NULL, 'o' },    { "check", no_argument, NULL, 't' },
        { "version", no_argument, NULL, 'V' },         { "help", no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 },
    };
    int opt;
    bool ok = true;

    while ((opt = getopt_long(argc, argv, "c:s:d:l:o:tVh", longopts, NULL)) != -1) {
        switch (opt) {
        case 'c': o->config_path = optarg; break;
        case 's': ok = add_override(o, "socket", optarg); break;
        case 'd': ok = add_override(o, "state_dir", optarg); break;
        case 'l': ok = add_override(o, "log_level", optarg); break;
        case 'o': ok = add_override(o, NULL, optarg); break;
        case 't': o->check_only = true; break;
        case 'V': puts("ipc_controller " IPC_VERSION); return 0;
        case 'h': usage(stdout); return 0;
        default: usage(stderr); return 2;
        }
        if (!ok) {
            fputs("ipc_controller: too many options, or one that is too long\n", stderr);
            return 2;
        }
    }
    if (optind < argc) {
        fprintf(stderr, "ipc_controller: unexpected argument: %s\n", argv[optind]);
        return 2;
    }
    return -1;
}

static int load_settings(const options_t *o, config_t *cfg)
{
    if (config_init(cfg) < 0)
        return -1;

    int rc = o->config_path ? config_load(cfg, o->config_path) : 0;
    for (size_t i = 0; i < o->override_count; i++)
        rc |= config_set(cfg, o->overrides[i]);
    if (!cfg->socket_path) {
        LOG_ERROR("socket must not be empty");
        rc = -1;
    }
    if (rc != 0) {
        config_free(cfg);
        return -1;
    }
    return 0;
}

static void reload(app_t *app)
{
    config_t cfg;

    daemon_notify("RELOADING=1");
    if (load_settings(&app->options, &cfg) < 0) {
        LOG_ERROR("keeping the old settings");
    } else {
        logger_level = cfg.log_level;
        controller_reconfigure(app->ctl, &cfg);
        LOG_INFO("settings reloaded");
    }
    daemon_notify("READY=1");
}

static void on_signal(void *arg, uint32_t events)
{
    app_t *app = arg;
    struct signalfd_siginfo info;
    (void)events;

    while (read(app->signals.fd, &info, sizeof(info)) == (ssize_t)sizeof(info)) {
        if (info.ssi_signo == SIGHUP) {
            reload(app);
        } else {
            LOG_INFO("stopping on signal %u", info.ssi_signo);
            daemon_notify("STOPPING=1");
            controller_stop(app->ctl);
        }
    }
}

static void on_watchdog(void *arg)
{
    app_t *app = arg;
    daemon_notify("WATCHDOG=1");
    event_loop_timer_start(app->ctl->loop, &app->watchdog, app->watchdog_ms / 2);
}

/* Blocked signals wait in the descriptor until the main loop gets to them. That
 * includes any that arrive while the broker is still starting. */
static int catch_signals(app_t *app)
{
    sigset_t set;

    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGHUP);
    signal(SIGPIPE, SIG_IGN);
    if (sigprocmask(SIG_BLOCK, &set, NULL) < 0)
        return -1;

    app->signals = (io_watch_t){ .fd = signalfd(-1, &set, SFD_NONBLOCK | SFD_CLOEXEC), .handler = on_signal, .arg = app };
    return app->signals.fd < 0 ? -1 : 0;
}

static void raise_file_limit(void)
{
    struct rlimit limit;
    if (getrlimit(RLIMIT_NOFILE, &limit) == 0 && limit.rlim_cur < limit.rlim_max) {
        limit.rlim_cur = limit.rlim_max;
        setrlimit(RLIMIT_NOFILE, &limit);
    }
}

int main(int argc, char **argv)
{
    app_t app = { .signals = { .fd = -1 } };
    config_t cfg;

    int status = parse_options(argc, argv, &app.options);
    if (status >= 0)
        return status;
    if (load_settings(&app.options, &cfg) < 0)
        return 2;
    if (app.options.check_only) {
        puts("settings are valid");
        config_free(&cfg);
        return 0;
    }

    logger_level = cfg.log_level;
    if (catch_signals(&app) < 0) {
        LOG_ERROR("cannot set up signals: %s", strerror(errno));
        config_free(&cfg);
        return 1;
    }
    LOG_INFO("ipc_controller " IPC_VERSION " starting");
    raise_file_limit();

    int inherited = daemon_inherited_socket();
    if (inherited == -2) {
        LOG_ERROR("expected one listening Unix stream socket from the service manager");
        config_free(&cfg);
        return 1;
    }
    app.ctl = controller_new(&cfg, inherited);
    if (!app.ctl) {
        config_free(&cfg);
        return 1;
    }
    if (event_loop_watch(app.ctl->loop, &app.signals, EPOLLIN) < 0) {
        controller_free(app.ctl);
        return 1;
    }

    app.watchdog_ms = daemon_watchdog_ms();
    app.watchdog = (loop_timer_t){ .handler = on_watchdog, .arg = &app };
    if (app.watchdog_ms)
        on_watchdog(&app);
    daemon_notify("READY=1");

    while (!app.ctl->stopped) {
        if (controller_run_once(app.ctl, -1) < 0) {
            status = 1;
            break;
        }
    }

    close(app.signals.fd);
    controller_free(app.ctl);
    LOG_INFO("stopped");
    return status < 0 ? 0 : status;
}
