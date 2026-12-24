# Architecture

The broker is one process with one thread. Every socket is non-blocking, and one
`epoll_wait()` per turn drives everything. There are no locks, and nothing beyond
libc is needed at run time.

[FLOW.md](FLOW.md) follows single messages through the code. This document
describes the parts and the rules they rely on.

## Parts

```
                       main.c   command line, signals, main loop
                          |
  +-----------------------+--------------------------------------------+
  |  src/ipc                                                           |
  |    ipc_controller.c   listening socket, handshake, frame dispatch, |
  |                       journal, shutdown                            |
  |    session.c          one client: input, output queue, flow control|
  |    rpc.c              request/reply                                |
  |    control.c          the methods of $broker                       |
  |  src/router/router.c  names, subscriptions, groups, retained       |
  +-----------------------+--------------------------------------------+
       |              |              |              |
  core/event_loop  storage/       security/      config/
  epoll, timers    journal        access rules   settings
       |
  +----+---------------------------------------------------------------+
  |  message/  json, envelope and frames, topic patterns               |
  |  common/   logger, buffers, hash map, lists                        |
  +--------------------------------------------------------------------+
```

CMake builds these targets:

| Target | |
|---|---|
| `ipc_common` | static: `common/` and `message/`, shared by the broker and the client library |
| `ipc_core` | static: the rest of the broker except `main.c`, so that tests can link it |
| `ipc_controller` | the broker |
| `libipc_client.so` | the client library, which exports only what `ipc_client.h` declares |
| `ipcctl` | the command line tool, linked statically with the client library |

`src/include/controller.h` holds the types that `src/ipc` and `src/router` share.
Nothing outside of them includes it.

## A turn

`controller_run_once()` does the same steps every time:

1. **Wait** in `epoll_wait()` until a socket is ready or the next timer is due.
2. **Handle** what is ready. Handlers read frames, change state and put frames into
   queues. They do not write to sockets and do not close clients.
3. **Go on** with clients that still had complete frames in their buffer from the
   last turn.
4. **Settle**: write the journal, flush every client that has something in its
   queue, then close the clients that were marked for it, and free them.

Two rules follow from this, and the code depends on them:

- **Only step 4 closes a client.** Everywhere else `session_doom()` marks it. So a
  loop over subscribers never has one disappear underneath it, even if delivering
  a message is what makes the client fail.
- **The journal is written before anything is sent.** When a publisher gets its
  confirmation, the message is already in the file.

There are three exceptions. The answer to a hello is flushed right away, because it
has to come first on the wire. A client whose old connection has just died is
replaced within the handshake of the new one. And when a burst fills a queue within
one turn, the broker writes the journal and flushes that client early, before it
considers dropping anything.

A client gets at most 256 frames or 5 ms per turn. What is left waits in its
buffer for step 3 of the next one, so a client that sends without pause cannot
starve the others.

## Sessions

```
              accept()
                 |
                 v
          +-------------+   no hello within 5 s, or a bad one
          |  HANDSHAKE  | ------------------------------------> closed
          +-------------+
                 | hello
                 v
          +-------------+   disconnect        not durable
          |   ACTIVE    | --------------------------------------> closed
          +-------------+                 \
                 ^                         \  durable
                 | hello                    v
                 |                    +-------------+  7 days, or "forget"
                 +------------------- |   OFFLINE   | ----------------> gone
                                      +-------------+
```

An offline session is a queue with subscriptions but without a socket. When its
client comes back, the new session takes over the queue.

If too many clients sit in HANDSHAKE, the one that has been silent for longest
makes room. Connections that never say anything can therefore not lock out others.

### Output

Each session has three queues, one per priority, and a list called `inflight`.
Frames move from the queues to `inflight` right before they are written, up to 64
of them or 64 KiB. Until then a frame can still expire, be dropped, or be
overtaken by one with a higher priority. After that its place on the wire is fixed.

A frame is one allocation with a reference count (`msg_t`). A message for a
thousand subscribers is stored once. Durable clients are the exception: each of
their frames carries a number of its own, so they get a copy at the last moment.

Every queue is bounded in messages, bytes and file descriptors, and all together in
bytes. What happens at the limit is up to the client (`make_room()`). With `block`
the message is still accepted, but `session_wait_for()` stops reading from the
sender until the receiver has worked off half of its queue. Then the socket of the
sender fills up and it has to wait, just as with a pipe.

### Input

Data is read into one buffer per client that grows as needed and is given back
when idle. `session_process()` cuts it into frames. Descriptors arrive together
with the first byte of a frame and wait in `rx_fds` until the frame that announces
them has been read.

## Messages

`envelope_parse()` checks that a frame is valid JSON and notes where the values of
the fields known to the broker start and end. Nothing is copied or decoded. The
payload in particular is only checked, never interpreted.

`envelope_rewrite()` produces what the receiver gets, by cutting some fields out of
the text and appending others. This is how `from` becomes trustworthy: whatever the
sender claimed is removed, and the name from its handshake is added.

## Routing

The router has four hash maps:

| Map | From | To |
|---|---|---|
| `instances` | instance name | session |
| `services` | service name | list of sessions |
| `topics` | pattern | subscribers and groups |
| `retained` | topic | last retained message |

A publish looks up its topic in `topics`, which finds all exact subscriptions in one
step, and then compares it with every pattern that has a wildcard. The matcher takes
time in proportion to the length of the text, whatever the pattern looks like.

`mark` makes sure that a client with several matching patterns gets one copy: each
publish has a number, and a session remembers the last one that reached it.

Services and groups are lists. Whoever gets a message moves to the end, which makes
them take turns.

## Request/reply

The broker gives every request a number of its own and remembers who asked, who was
asked and what id the caller had chosen. Because of that two callers can use the
same id, only the client that was asked can answer, and the caller hears from the
broker if that client disconnects or takes too long.

## Journal

With a `state_dir`, everything that has to survive is appended to one file:

```
file    "IPCJ" 1 0 0 0, then records
record  length, CRC-32, type, key length, flags, id, expiry, key, body
```

| Record | |
|---|---|
| `RETAIN`, `UNRETAIN` | a retained message is set or cleared |
| `SESSION`, `FORGET` | a durable client with its owner, groups and subscriptions, or its end |
| `PUSH`, `POP` | a message enters the queue of a durable client, or leaves it for good |

At startup the journal is read from the beginning. If the last record is incomplete
or its checksum is wrong, the file is cut off there. Once the file is larger than
1 MiB and twice its size after the last cleanup, the current state is written to a
new file that replaces it.

If the disk is full, the broker says so in the log and carries on. New messages are
then delivered but not kept.

A lock on the directory prevents two brokers from using it. A second lock next to
the socket does the same for the socket.

## Client library

`src/client/ipc_client.c` works without threads. Callbacks run inside
`ipc_dispatch()`. A call that waits for an answer keeps reading in the meantime and
puts other frames aside for the next `ipc_dispatch()`. Sending does the same when
the socket is full, otherwise two clients that both send a lot could wait for each
other.

With `reconnect` the library connects again after a loss, with pauses that grow from
50 ms to 2 s, and subscribes to everything again. Requests that were open fail with
`IPC_ERR_DISCONNECTED`, since nobody can know whether they were carried out.

## Security

- The kernel provides the user, group and process of a client (`SO_PEERCRED`). A
  client can only choose its names, and the `connect` rules say who may use which.
- Rules are checked per message, for wildcard subscriptions too. `#` does not reveal
  a topic that the client may not see.
- The first rule that matches decides. Administration is for root and the user of
  the broker unless a rule says otherwise.
- Messages of a durable client that is away are checked against the user and groups
  it had when it was last connected.

## Tests

| | |
|---|---|
| `tests/unit` | the building blocks: JSON, topics, map, timers, journal, rules |
| `tests/integration` | start the real broker and talk to it frame by frame |
| `tests/client` | the C library |
| `tests/fuzz` | JSON parser, envelopes, topic matcher against a simple reference, and the whole broker with several clients |
| `tests/bench` | latency and throughput |
