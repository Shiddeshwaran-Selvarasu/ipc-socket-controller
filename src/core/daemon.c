/**
 ******************************************************************************
 * @file    daemon.c
 * @brief   Socket activation, readiness and watchdog messages.
 ******************************************************************************
 */

#include "daemon.h"

#include <fcntl.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "util.h"

#define FIRST_PASSED_FD 3

static uint64_t env_number(const char *name)
{
    uint64_t value = 0;
    slice_to_u64(slice_str(getenv(name)), &value);
    return value;
}

int daemon_inherited_socket(void)
{
    uint64_t pid = env_number("LISTEN_PID");
    uint64_t count = env_number("LISTEN_FDS");

    unsetenv("LISTEN_PID");
    unsetenv("LISTEN_FDS");
    unsetenv("LISTEN_FDNAMES");
    if (count == 0 || pid != (uint64_t)getpid())
        return -1;

    int fd = FIRST_PASSED_FD, domain = 0, type = 0, listening = 0;
    socklen_t len = sizeof(int);
    getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len);
    getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len);
    getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &len);
    if (count != 1 || domain != AF_UNIX || type != SOCK_STREAM || !listening)
        return -2;

    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    return fd;
}

void daemon_notify(const char *state)
{
    const char *path = getenv("NOTIFY_SOCKET");
    struct sockaddr_un addr = { .sun_family = AF_UNIX };

    if (!path || (path[0] != '/' && path[0] != '@') || strlen(path) >= sizeof(addr.sun_path))
        return;

    size_t n = strlen(path);
    memcpy(addr.sun_path, path, n);
    if (addr.sun_path[0] == '@')
        addr.sun_path[0] = '\0'; /* abstract socket */

    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return;
    ssize_t ignored = sendto(fd, state, strlen(state), MSG_NOSIGNAL, (struct sockaddr *)&addr,
                             (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n));
    (void)ignored;
    close(fd);
}

uint64_t daemon_watchdog_ms(void)
{
    uint64_t pid = env_number("WATCHDOG_PID");
    if (pid != 0 && pid != (uint64_t)getpid())
        return 0;
    return env_number("WATCHDOG_USEC") / 1000;
}
