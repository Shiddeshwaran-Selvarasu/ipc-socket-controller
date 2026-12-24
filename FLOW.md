# Flow of a message

`Architecture.md` describes the parts. This document follows single messages
through them and names the functions they pass. [FLOW.html](FLOW.html) shows some of
it as an animation.

Keep the turn in mind: wait, handle, settle. Handlers only change state and fill
queues, and the sockets are written at the end.

| Function | File | Job |
|---|---|---|
| `controller_run_once()` | `src/ipc/ipc_controller.c` | one turn |
| `event_loop_run_once()` | `src/core/event_loop.c` | `epoll_wait()`, handlers, timers |
| `on_connection()` | `src/ipc/ipc_controller.c` | accepts clients |
| `session_read()` | `src/ipc/session.c` | reads from a socket |
| `session_process()` | `src/ipc/session.c` | cuts the input into frames |
| `controller_on_frame()` | `src/ipc/ipc_controller.c` | decides what a frame is |
| `on_hello()` | `src/ipc/ipc_controller.c` | handshake |
| `router_publish()`, `router_send()` | `src/router/router.c` | find the receivers |
| `session_send()` | `src/ipc/session.c` | puts a frame into a queue, or not |
| `settle()` | `src/ipc/ipc_controller.c` | journal, flush, close |
| `session_flush()` | `src/ipc/session.c` | writes a queue to its socket |

## A. Start

```
main()
  parse_options(), load_settings()
  catch_signals()              SIGTERM, SIGINT and SIGHUP arrive through a signalfd
  daemon_inherited_socket()    the socket, if systemd has opened it already
  controller_new()
    storage_open()             replays the journal: retained messages, durable clients
    open_listener()            lock, bind, listen
  daemon_notify("READY=1")
  while (!stopped)
    controller_run_once()
```

Signals are caught before the socket exists. One that arrives during the start waits
in the signalfd, and the broker cleans up after itself as usual.

The lock file next to the socket decides which broker owns it. That way a socket
left over from a crash can be removed safely, and the socket of a running broker
never is.

## B. A client connects

```
epoll: the listening socket is readable
  on_connection()
    accept4()
    more than max_clients?   turn_away(): hello error, close
    more than max_pending?   the one that has been silent for longest has to go
    session_new()            asks the kernel for uid, gid, pid and groups
                             starts the handshake timer
```

If the broker has no file descriptor left, it gives up a spare one for a moment to
accept the client and refuse it. Otherwise the client would stay in the backlog and
`epoll_wait()` would return at once, forever.

## C. The handshake

```
client                                   broker
  |  {"type":"hello","protocol":2,...}     |
  | -------------------------------------> | session_read()
  |                                        | session_process()
  |                                        | controller_on_frame()
  |                                        |   envelope_parse()
  |                                        |   on_hello()
  |                                        |     admit()            names, options, rules
  |                                        |       claim_instance() is the name free?
  |                                        |     router_register()
  |                                        |     router_subscribe() for each pattern
  |  {"type":"hello","status":"ok",...}    |     welcome()
  | <------------------------------------- |     session_adopt()    messages from last time
  |                                        |     controller_announce()  $sys.clients.joined
  |  retained messages                     |     router_send_retained()
  | <------------------------------------- |
```

If anything is wrong, `refuse()` sends the reason and marks the client to be closed.
A client that says nothing is refused when its timer runs out.

The client may send its first messages together with the hello. They stay in the
buffer and are handled right after it.

## D. A publish

Client A publishes `sensor.hall.temp`. B has subscribed to `sensor.#`.

```
1  epoll: A is readable
     session_read()            recvmsg() into the buffer of A
     session_process()         a complete frame?
     controller_on_frame()     valid JSON? "publish"
     on_publish()              topic, priority, expiry
     publish()
       session_may()           may A publish here?
       router_publish()
         topics["sensor.hall.temp"]     nobody
         "sensor.#" matches             B
         can_get()             may B see this topic?
         deliver()
           frame_for()         the frame with "from":"A", built once for all receivers
           session_send()      into the queue of B
       report()                queues the ack for A, if it asked for one

2  settle()
     write_journal()           if a durable client is among the receivers
     session_flush(B)          fill_inflight(), sendmsg()
     session_flush(A)
```

A frame that arrives in pieces stays in the buffer until the rest is there. If B
takes only part of a frame, `tx_off` remembers how much, and the rest follows when
epoll reports that the socket of B has room again.

## E. A direct message

The same as D, except that `router_send()` looks the target up in `instances` and
`services` and there are no patterns to compare. If nobody is found, a sender that
asked for a confirmation gets `no_route`.

## F. Request and reply

```
A                          broker                              B
|  request id 7             |                                   |
| ------------------------> | rpc_request()                     |
|                           |   router_pick()     one of them   |
|                           |   call_new()        number 1042, timer
|                           |   forward()         id "1042"     |
|                           | --------------------------------> |
|                           |                     reply "1042"  |
|                           | <-------------------------------- |
|                           | rpc_reply()                       |
|                           |   was B asked?                    |
|  reply id 7               |   forward()         id 7          |
| <------------------------ |                                   |
```

Three things can end the call before B answers: its timer (`on_timeout()`), B going
away (`rpc_session_gone()`), and A going away. In the first two cases A gets an error
in place of the reply. A late reply finds no call and is dropped.

## G. A receiver that is too slow

B stops reading. Its socket fills up, `sendmsg()` returns `EAGAIN`, and its queue
grows. At the limit `make_room()` looks for a way out:

1. Drop messages that have expired in the meantime.
2. If the queue filled up within this turn, flush it now.
3. Otherwise apply the policy that B has chosen.

| | |
|---|---|
| `drop_new` | the message is dropped, and the sender's ack counts it as `dropped` |
| `drop_old` | the oldest message of the lowest priority is dropped instead |
| `disconnect` | B is marked to be closed |
| `block` | the message is queued, and `session_wait_for()` stops reading from A |

With `block`, A continues when half of B's queue is gone (`made_progress()`). If B
reads nothing at all for `stall_timeout`, it is disconnected and A continues.

Other receivers are not affected, since each has a queue of its own.

## H. A durable client goes and comes back

```
D is connected     session_send()   queue, and PUSH into the journal
                   fill_inflight()  adds "seq":1
                   sent()           moves the message to `unacked`
D confirms seq 1   session_ack()    done, POP into the journal

D disconnects      session_close()  go_offline(): what is unconfirmed goes back to
                                    the front of the queue, marked as redelivered
a message for D    session_send()   queue and journal, as before
D says hello       on_hello()       welcome(), then session_adopt() takes the queue over
```

After a restart of the broker `on_replay()` rebuilds the same state from the journal.

## I. Broken input

Broken framing ends the connection, because nobody knows where the next frame
starts. A broken message does not, because the stream is still intact.

| | |
|---|---|
| Length is 0 or above the limit | `error`, then disconnected |
| Not valid JSON, or not an object | `error` |
| A known field twice, or written with escapes | `error` |
| Unknown `type`, field missing or of the wrong type | `error` |
| `fds` does not match the descriptors received | `error`, then disconnected |
| More than 64 descriptors that no frame announces | disconnected |

Version 1 clients get no `error` frames, their messages are dropped.

## J. Stop

```
SIGTERM
  controller_stop()     no new clients, no more reading, "bye" to everyone
  settle()              until every queue is flushed, or shutdown_timeout is over
  controller_free()     sync the journal, remove the socket and its lock
```

A second SIGTERM stops at once.
