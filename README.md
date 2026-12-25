# IPC Socket Controller

A message broker for programs that run on the same Linux machine. They connect to
one Unix domain socket, find each other by name, and exchange JSON messages.

It is a single program of about 120 KB, written in C, that needs nothing but libc. An
idle broker uses 150 KB of memory of its own, and each client adds about 5 KB. That
makes it a good fit for embedded systems, where D-Bus is awkward and an MQTT broker is
more than you want.

```
$ ipcctl sub 'sensor.#' &
$ ipcctl pub sensor.hall.temp 21.5
sensor.hall.temp 21.5
```

## Features

**Messaging**

- Publish/subscribe with wildcards: `sensor.+.temp`, `sensor.#`, `sensor.*`
- Direct messages to one program, to every instance of a service, or to any one of them
- Request/reply. Every request gets exactly one answer, even if the other side hangs or crashes
- Retained messages, so that a program that starts late sees the current state
- Shared subscriptions, to spread work over several workers
- Priorities and expiry times
- File descriptors can travel with a message, for bulk data or handing over a device

**Reliability**

- Durable clients: messages wait while a program restarts, and are sent again until it confirms them
- An optional journal on disk, so that they also survive a crash or restart of the broker
- Four policies for clients that read too slowly, including one that loses nothing
- Limits on everything: clients, queues, subscriptions, message size, total memory
- A client that misbehaves cannot take the broker down, lock others out or fill the log

**Operation**

- The kernel says who is on the other end, and access rules decide what they may do
- `ipcctl` publishes, calls, watches all traffic and shows who is connected
- systemd support: socket activation, readiness, watchdog, reload
- A C library that reconnects by itself, and a Python client
- Clients written for version 1 keep working

## Quick start

You need Linux, CMake 3.13 and a C compiler. Programs that run on any Linux for x86-64,
ARM64 and ARMv7 are in the [releases](../../releases).

```bash
make                                         # builds into ./build
./build/bin/ipc_controller -s /tmp/ipc.sock  # start the broker
```

In a second terminal:

```bash
export IPC_CONTROLLER_SOCKET=/tmp/ipc.sock
alias ipcctl=./build/bin/ipcctl

ipcctl -S clock serve now date &   # a service that answers with the output of `date`
ipcctl call clock now
ipcctl clients                     # who is connected
ipcctl monitor &                   # watch everything
ipcctl pub --retain door.front '{"open": true}'
ipcctl sub -n 1 'door.#'           # a retained message waits for late subscribers
```

Without `-s` the broker listens on `/run/ipc_controller.sock`, which needs root.

`sudo make install` installs the broker, `ipcctl`, the client library with its
header and `pkg-config` file, and two systemd units.

## Writing a client

### C

```c
#include <ipc_client.h>
#include <stdio.h>

static void on_reading(ipc_client_t *c, const ipc_message_t *msg, void *user)
{
    printf("%s from %s: %s\n", msg->topic, msg->from, msg->payload);
}

static void on_set(ipc_client_t *c, const ipc_message_t *msg, void *user)
{
    ipc_reply(c, msg->id, "{\"accepted\": true}");
}

int main(void)
{
    ipc_client_t *c;
    if (ipc_connect(&c, &(ipc_options_t){ .service = "thermostat", .reconnect = true }) != IPC_OK)
        return 1;

    ipc_subscribe(c, "sensor.+.temp", on_reading, NULL);
    ipc_on_request(c, "set", on_set, NULL);
    ipc_publish(c, "thermostat.started", "{\"version\": 3}", NULL);

    while (ipc_dispatch(c, -1) >= 0)
        ;
    ipc_close(c);
    return 0;
}
```

```bash
cc thermostat.c $(pkg-config --cflags --libs ipc_client)
```

To use it with your own event loop, watch `ipc_fd()` and call `ipc_dispatch(c, 0)`.
[ipc_client.h](include/ipc_client.h) documents every function.

### Python

[ipc_client.py](clients/python/ipc_client.py) is one file without dependencies.

```python
from ipc_client import Client

with Client(service="dashboard") as c:
    c.subscribe("sensor.#", lambda msg: print(msg.topic, msg.payload))
    print(c.call("thermostat", "set", {"to": 19}))
    c.run()
```

### Anything else

The protocol is a length followed by JSON, so any language with Unix sockets will
do. [docs/PROTOCOL.md](docs/PROTOCOL.md) describes all of it.

## Configuration

Every setting has a default, so a config file is optional.
[config/ipc_controller.conf](config/ipc_controller.conf) lists and explains all of
them.

```bash
ipc_controller --config /etc/ipc_controller.conf          # SIGHUP reads it again
ipc_controller --config /etc/ipc_controller.conf --check  # only check it
ipc_controller --state-dir /var/lib/ipc_controller        # keep messages on disk
ipc_controller -o max_clients=50 -o overflow=drop_old     # settings on the command line
```

### Who can do what

File permissions decide who can connect. By default that is the user who runs the
broker and its group (mode 0660). For anything finer there are access rules:

```
socket_mode = 0666
acl_default = deny

# Only the user motord may be the motor, and only the user ctrld may command it.
allow  user:motord  connect    motor
allow  user:motord  publish    status.motor.#
allow  user:ctrld   connect    controller
allow  user:ctrld   send,call  motor

# Everybody else can watch.
allow  *            connect    viewer*
allow  *            subscribe  status.#
```

The kernel tells the broker which user and group a client runs as, so a client
cannot lie about that. Receivers can trust the sender's name in `from`, because a
client only gets a name that the `connect` rules allow.

### Running it as a service

```bash
sudo systemctl enable --now ipc_controller.socket
```

systemd then owns the socket, so `SocketMode=` and `SocketGroup=` in the socket unit
say who can connect. While the broker restarts, clients that connect wait instead of
failing. The service runs as a user of its own without access to the rest of the
system, and keeps its journal in `/var/lib/ipc_controller`. To use a config file, add
`--config` to `ExecStart` with `systemctl edit ipc_controller`.

## Comparison

| | this | ubus | dbus-daemon | Mosquitto |
|---|---|---|---|---|
| Publish/subscribe | yes | yes | yes | yes |
| Request/reply | yes | yes | yes | left to the clients |
| The caller learns at once when the receiver dies | yes | no | yes | no |
| Retained messages | yes | no | no | yes |
| Messages wait for a client that is away | yes | no | no | yes |
| Survives a restart of the broker | yes | no | no | yes |
| Shared subscriptions | yes | no | no | yes |
| Priorities | yes | no | no | no |
| Choice of what to do with slow clients | yes | no | no | no |
| Passing file descriptors | yes | yes | yes | no |
| Access rules by Unix user | yes | yes | yes | no |
| Starts services on demand | no | no | yes | no |
| Works over a network | no | no | not safely | yes |
| Message format | JSON | blobmsg | D-Bus | any |
| Clients in many languages | C, Python | several | most | most |

If you need a network, take MQTT. If you talk to desktop or system services, take
D-Bus.

### Performance

| | round trip, 64 B | publish, 64 B | round trip, 4000 B | publish, 4000 B |
|---|---|---|---|---|
| this | 68 µs | 495,000/s | 77 µs | 185,000/s |
| version 1 | 76 µs | 286,000/s | 113 µs | 33,000/s |
| ubus | 65 µs | 32,000/s | 68 µs | 28,000/s |
| dbus-daemon | 87 µs | 89,000/s | 128 µs | 40,000/s |
| Mosquitto, QoS 0 | 66 µs | 341,000/s | 65 µs | 94,000/s |

Round trips are as fast as those of ubus and Mosquitto, and throughput is the highest
of the five. A round trip is a request and its reply, or two messages where there are
no requests, and the table shows the median. Publishing is one sender and one receiver
with a window of 900 messages. Every client is a process of its own, connected
through a Unix socket, and uses the C library that belongs to the broker (sd-bus for
D-Bus, plain frames for version 1).

These are medians of three runs on a small virtual machine with two cores (Xeon,
2.1 GHz, Linux 6.18), in December 2026: ubus faa929a, Mosquitto bc58528, dbus-daemon
1.14.10. Runs differed by up to 30 %, so only large differences mean something.
`make bench` measures this broker on your machine.

## Tests

```bash
make test       # unit and integration tests
make sanitize   # the same with AddressSanitizer and UBSan
make bench      # latency and throughput on your machine
```

The integration tests start the real broker and need Python 3.9. There are also
fuzzers for the parsers and for the whole broker, see
[tests/fuzz](tests/fuzz/CMakeLists.txt).

To build for another machine:

```bash
make CC=aarch64-linux-gnu-gcc BUILD_DIR=build-arm64
```

It is tested with glibc and musl, on 32-bit and 64-bit systems.

## Where things are

| | |
|---|---|
| [src/](src) | the broker, see [Architecture.md](Architecture.md) |
| [src/client/](src/client), [include/](include) | the C library |
| [clients/python/](clients/python) | the Python client |
| [tools/](tools) | `ipcctl` |
| [config/](config), [packaging/](packaging) | example config, systemd units |
| [tests/](tests) | unit, integration and fuzz tests, benchmark |
| [docs/PROTOCOL.md](docs/PROTOCOL.md) | the protocol |
| [FLOW.md](FLOW.md), [FLOW.html](FLOW.html) | the way of a message through the broker, the second one animated |
| [CHANGELOG.md](CHANGELOG.md) | what changed since version 1 |

## License

MIT, see [LICENSE](LICENSE).
