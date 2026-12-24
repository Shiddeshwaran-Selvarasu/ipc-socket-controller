# Protocol

Version 2, as spoken by `ipc_controller` 2.x. Clients written for version 1 keep
working, see [Version 1 clients](#version-1-clients).

The transport is a Unix stream socket, by default `/run/ipc_controller.sock`.
You need this document to write a client in another language. For C and Python
there are [`ipc_client.h`](../include/ipc_client.h) and
[`ipc_client.py`](../clients/python/ipc_client.py).

- [Frames](#frames)
- [Hello](#hello)
- [Publish](#publish)
- [Send](#send)
- [Request and reply](#request-and-reply)
- [Subscriptions](#subscriptions)
- [What a receiver gets](#what-a-receiver-gets)
- [Confirmations and errors](#confirmations-and-errors)
- [Slow receivers](#slow-receivers)
- [Durable clients](#durable-clients)
- [File descriptors](#file-descriptors)
- [Broker methods](#broker-methods)
- [Broker topics](#broker-topics)
- [Version 1 clients](#version-1-clients)

## Frames

Every frame, in both directions, is a length followed by one JSON object:

```
+----------------------+---------------------------+
| uint32 little-endian | JSON object, UTF-8        |
| length of the object |                           |
+----------------------+---------------------------+
```

The first frame of a connection may be up to 64 KiB, all others up to
`max_message_size` (1 MiB unless configured otherwise). A length of zero or one
above the limit ends the connection.

The JSON has to be strict: valid UTF-8, no trailing commas, at most 64 levels
deep. The broker reads the fields named in this document and forwards everything
else untouched. Two things are refused because they would allow a client to
smuggle a forged field past the broker: a known field that appears twice, and a
known field whose name is written with escapes.

Names (`service`, `instance`, `target`, `topic`, `method`) are plain strings
without escape sequences. Service and instance names have at most 127 bytes,
topics at most 255. Names and topics that start with `$` belong to the broker.

## Hello

The client speaks first, within `handshake_timeout` (5 s):

```json
{
  "type": "hello",
  "protocol": 2,
  "service": "thermostat",
  "instance": "thermostat-hall",
  "subscriptions": ["sensor.+.temp"]
}
```

| Field | | |
|---|---|---|
| `type` | required | `"hello"` |
| `protocol` | | `2`. Without it the client is treated as version 1 |
| `service` | | what the program is. Many clients can share it |
| `instance` | | unique name. Without it the broker makes one up |
| `subscriptions` | | topic patterns, see [Subscriptions](#subscriptions) |
| `max_msg_len` | | the largest frame the client accepts, at least 1024 |
| `overflow` | | what to do when it reads too slowly, see [Slow receivers](#slow-receivers) |
| `durable` | | `true` to keep messages while it is away, see [Durable clients](#durable-clients) |

The answer is always the first frame the client receives:

```json
{
  "type": "hello",
  "status": "ok",
  "service": "thermostat",
  "instance": "thermostat-hall",
  "subscriptions": ["sensor.+.temp"],
  "max_msg_len": 1048576,
  "protocol": 2,
  "broker": "ipc_controller 2.0.0"
}
```

`max_msg_len` is the largest frame the broker accepts. Forwarded frames can be up
to 1024 bytes longer than that, because the broker adds fields to them.

If the broker says no, it closes the connection after this frame:

```json
{ "type": "hello", "status": "error", "reason": "instance name is already in use" }
```

The client does not have to wait for the answer before it sends more frames.

## Publish

Goes to every client with a matching subscription, except the sender.

```json
{ "type": "publish", "topic": "sensor.hall.temp", "payload": 21.5 }
```

| Field | |
|---|---|
| `topic` | required, without wildcards |
| `payload` | any JSON value |
| `retain` | `true` to keep the message for clients that subscribe later |
| `ttl_ms` | drop it if it has not been delivered after this many milliseconds |
| `priority` | `"high"`, `"normal"` (default) or `"low"` |
| `ack` | `true` to be told what became of it |
| `id` | string or number that comes back in the confirmation or error |
| `fds` | number of [file descriptors](#file-descriptors) that come along |

The broker keeps one retained message per topic, the newest. To delete it,
publish with `"retain": true` and no payload, or `null`. That message is still
delivered to whoever is subscribed at the moment.

Messages of the same priority from one sender arrive in the order they were
sent. Those with a higher priority overtake whatever is still queued.

## Send

Goes to a client by name.

```json
{ "type": "send", "target": "thermostat", "payload": { "set": 19 } }
```

`target` is a service, in which case all of its clients get the message, or an
instance. Add `"deliver": "one"` to reach only one client of the service. They
take turns. The fields `payload`, `ttl_ms`, `priority`, `ack`, `id` and `fds` work
as they do for `publish`.

`type` can be left out of both. A frame with a `target` is a `send`, any other a
`publish`.

## Request and reply

```json
{ "type": "request", "id": 7, "target": "clock", "method": "now", "payload": {}, "timeout_ms": 500 }
```

`id` is a string or a number of the caller's choice, up to 128 bytes. `target` is
an instance or a service, and for a service one of its clients is chosen, in turn.
Without `timeout_ms` the broker's `call_timeout` applies (5 s). The most is 24 hours.

The client that was chosen receives the request with an `id` from the broker and
the name of the caller:

```json
{ "type": "request", "target": "clock", "method": "now", "payload": {}, "timeout_ms": 500,
  "id": "1042", "from": "thermostat-hall" }
```

It answers with the same `id`:

```json
{ "type": "reply", "id": "1042", "status": "ok", "payload": 1767225600 }
{ "type": "reply", "id": "1042", "status": "error", "error": { "code": "no_method", "message": "..." } }
```

The caller gets this with its own `id` put back and `from` filled in. `status` may
be left out when it is `"ok"`.

Every request gets exactly one reply. If the client that was asked does not answer
in time, disconnects, or cannot be reached, the reply comes from the broker, with
`"from": "$broker"` and one of the [error codes](#confirmations-and-errors) below.
Only the client that was asked can answer a request.

## Subscriptions

```json
{ "type": "subscribe", "id": 1, "subscriptions": ["sensor.#"] }
{ "type": "unsubscribe", "id": 2, "subscriptions": ["sensor.#"] }
```

Both are always confirmed with an `ack` or an `error` frame. Retained messages
that match follow right after the confirmation of a `subscribe`.

Topics are made of levels separated by dots:

| Pattern | Matches |
|---|---|
| `sensor.hall.temp` | only this topic |
| `sensor.+.temp` | `+` stands for exactly one level |
| `sensor.#` | `#` stands for any number of levels at the end, so also `sensor` |
| `sensor.*` | `*` stands for any run of characters, dots included |

A pattern can use `*`, or `+` and `#`, but not both kinds.

A client gets one copy of a message, however many of its patterns match.

A pattern of the form `$share/<group>/<pattern>` shares the work: each message
goes to one member of the group, in turn. Members that have no room are skipped, and
durable members that are away only get their turn when nobody else is there. Groups do
not get retained messages.

Topics that start with `$` only match patterns that do too, so `#` does not
include them.

## What a receiver gets

The frame of the sender, with these changes:

| Field | |
|---|---|
| `type` | filled in if the sender left it out |
| `from` | instance name of the sender, `"$broker"` for messages from the broker |
| `retained` | `true` if the message is older than the subscription |
| `seq` | for [durable clients](#durable-clients): number to confirm |
| `redelivered` | `true` if the client may have seen the message before |

The broker removes `from`, `retained`, `seq`, `redelivered`, `id`, `ack` and
`deliver` from what the sender wrote. If a receiver sees one of the first four, it
comes from the broker.

## Confirmations and errors

With `"ack": true` the broker answers a `publish` or a `send`:

```json
{ "type": "ack", "id": 3, "status": "ok", "delivered": 2, "dropped": 0 }
{ "type": "ack", "id": 4, "status": "error", "error": { "code": "no_route", "message": "..." },
  "delivered": 0, "dropped": 0 }
```

`delivered` counts the clients whose queue took the message, and `dropped` those
that had no room. For a durable client the message is in the journal by then. For
any other client it is on its way, and lost if the broker crashes at that moment.

A frame without `ack` is only answered when something is wrong and it has an `id`.
Frames the broker cannot make sense of are always answered:

```json
{ "type": "error", "id": 5, "error": { "code": "bad_request", "message": "..." } }
```

| Code | |
|---|---|
| `bad_request` | a field is missing or invalid |
| `denied` | an access rule forbids it |
| `no_route` | no such service or instance is connected |
| `no_method` | the receiver does not know the method |
| `timeout` | no reply in time |
| `disconnected` | the receiver went away before it answered |
| `overloaded` | the receiver is too far behind, or the caller has too many open requests |
| `undeliverable` | the receiver cannot take the frame, for example because it is too large |
| `not_retained` | there is no room for another retained message. It was not published either |
| `too_large` | the frame length is out of range. The connection ends |
| `failed` | the receiver tried and failed |

Clients can use codes of their own in replies.

`{"type": "ping", "id": 6}` is answered with `{"type": "pong", "id": 6}`.

Before the broker stops it sends `{"type": "bye", "reason": "..."}`. Clients should
ignore frame types they do not know.

## Slow receivers

Each client has a queue, limited by `queue_max_messages`, `queue_max_bytes` and 256
descriptors, and all queues together are limited by `queue_total_bytes`. A client
says in its hello what should happen when its queue is full:

| `overflow` | |
|---|---|
| `drop_new` | the new message is dropped (default) |
| `drop_old` | the oldest message with the lowest priority makes room |
| `disconnect` | the client is disconnected |
| `block` | nothing is dropped. The broker stops reading from the senders until the client has caught up |

`block` lets one client hold up others, so it needs administrator rights. A client
that blocks its senders and reads nothing for `stall_timeout` (10 s) is
disconnected.

Replies are never dropped. A client that does not read them is disconnected.

## Durable clients

With `"durable": true` in the hello, which requires an `instance`, the broker
keeps messages for the client while it is away. The answer then has two more
fields: `resumed` tells whether the broker knew the client already, and `queued`
how many messages are waiting.

- **Subscriptions** stay in place while the client is away. A hello without
  `subscriptions` keeps them, one with the field replaces them.
- **Messages** carry a `seq`, which counts up from 1 on every connection. The
  client confirms what it has handled with `{"type": "ack", "seq": 12}`. That
  includes all lower numbers, so one confirmation can cover many messages.
- **Unconfirmed messages** are sent again on the next connection, with
  `"redelivered": true`. Delivery is at least once, so handling a message twice
  has to be harmless.
- **Limits** apply as for any client. Unconfirmed messages count, so a client that
  never confirms stops receiving. While a client is away, `block` and `disconnect`
  work like `drop_new`.

The name of a durable client belongs to the user who created it. The broker
forgets the client when it has been away for `durable_expiry` (7 days), when it
connects without `durable`, or with the method `forget`.

If the broker has a `state_dir`, durable clients and their messages survive a
restart of the broker. After a restart every waiting message has
`"redelivered": true`, because the broker cannot know whether it was sent before.

## File descriptors

A `publish`, `send`, `request` or `reply` can carry up to 16 descriptors. Attach
them to the first byte of the frame as `SCM_RIGHTS` and put their number in
`"fds"`. Receivers get them the same way: the first byte of the frame carries as
many descriptors as `fds` says.

Clients can write several frames at once, and a client that reads several frames at
once hands out the descriptors in order. If the number in `fds` is higher than the
number of descriptors that arrived, the broker ends the connection.

Messages with descriptors are not retained, are not kept across a restart of the
broker, and do not reach version 1 clients.

## Broker methods

Requests to the target `$broker`:

| Method | Payload | Returns |
|---|---|---|
| `ping` | | `"pong"` |
| `info` | | version, uptime and limits |
| `stats` | | counters since the start of the broker, and current totals |
| `clients` | | connected and durable clients with their queues and subscriptions |
| `services` | | services and their instances |
| `topics` | | patterns and the number of subscribers |
| `retained` | | topics with a retained message, and its size |
| `monitor` | `{"enable": true}` | then sends a copy of all traffic, see below |
| `kick` | `{"instance": "..."}` | disconnects a client |
| `forget` | `{"instance": "..."}` | drops a durable client that is away, with its messages |

The last three are for administrators: root and the user the broker runs as,
unless access rules say otherwise. The others need permission to call `$broker`,
which everybody has unless access rules say otherwise.

A monitor receives one frame per message, at low priority, and loses some if it
cannot keep up:

```json
{ "type": "monitor", "kind": "publish", "from": "a", "to": "sensor.hall.temp", "delivered": 2, "frame": { } }
```

`kind` is `publish`, `send`, `request` or `reply`, `to` is the topic, the target or
the instance, and `frame` is what the sender wrote.

## Broker topics

`$sys.clients.joined` and `$sys.clients.left` tell who comes and goes:

```json
{ "type": "publish", "topic": "$sys.clients.left",
  "payload": { "instance": "a", "service": "sensor", "pid": 812, "uid": 1000, "reason": "disconnected" },
  "from": "$broker" }
```

A client does not hear about itself.

## Version 1 clients

A client that does not send `protocol` gets what version 1 gave it: the same
answer to its hello, routing by `target` and `topic`, and frames byte for byte as the
sender wrote them. It only receives frames of up to 4096 bytes, longer ones are
dropped. Nothing is confirmed, and mistakes are not answered.

`target` wins if both fields are present. Everything after the first `*` in a
subscription is ignored. Frames from version 1 clients reach version 2 clients with
`type` set to `publish` or `send`. If the sender had a `type` of its own, it is in
`v1_type`.

A few things are stricter now:

- An instance name can only be used by one client at a time.
- Frames have to be valid JSON.
- `+` and `#` are wildcards, and names that start with `$` are reserved.
