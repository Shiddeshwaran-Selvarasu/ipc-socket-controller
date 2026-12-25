# Changelog

## 2.0.0-beta.1 (25 December 2026)

A rewrite of the broker with a new protocol version. Clients written for version 1
keep working, apart from the changes listed below.

### Added

- Request/reply, with exactly one answer to every request
- `subscribe` and `unsubscribe` at any time, not only in the hello
- Wildcards `+` and `#`
- Retained messages, expiry times, priorities
- Shared subscriptions, and `"deliver": "one"` for services
- Confirmations that tell how many clients got a message, and error messages
- Durable clients, with a journal that survives a restart of the broker
- A choice of what happens when a client reads too slowly
- File descriptors in messages
- Verified sender in every message, access rules by user, group and service
- Methods of `$broker` for inspection and administration
- `$sys.clients.joined` and `$sys.clients.left`
- Config file, command line options, reload with SIGHUP
- `ipcctl`, a C client library and a Python client
- systemd units with socket activation, readiness and watchdog
- `make install`, unit tests, integration tests, fuzzers and a benchmark

### Fixed

These are the bugs of version 1 that had an effect in practice:

- A field called `target` or `topic` inside the payload could redirect a message
- Messages with more than 256 JSON tokens were dropped
- Messages sent together with the hello were lost
- The answer to a hello without `subscriptions` was not valid JSON
- Two clients could have the same instance name, and only one got its messages
- 16 connections that never said anything kept everyone else out. The handshake
  timeout only ran when something else happened
- A second broker took the socket away from the first one
- The socket was left behind when the broker stopped

### Changed

These can matter when you upgrade:

- An instance name can only be used by one client at a time. The second one is
  refused, unless the first has disconnected.
- `+` and `#` are wildcards now, and topics and names that start with `$` are
  reserved.
- The permissions of the socket no longer depend on the umask of whoever starts the
  broker. They are 0660, unless `socket_mode` says otherwise.
- `type` in a message now means something. If a version 1 client uses that field for
  itself, version 2 clients find it in `v1_type`.
- Limits are higher and can be configured: 1024 clients instead of 32, messages of
  1 MiB instead of 4 KiB. Version 1 clients still get at most 4 KiB.
- The program is in `build/bin` instead of `build/exports`.

### Removed

- The shared libraries for the parts of the broker (`libipc_router.so` and others).
  They depended on each other and could not be used on their own. Programs use
  `libipc_client.so`.
- The page allocator in `src/storage`, which nothing used
- The bundled JSMN parser

## Version 1

Hello, routing by `target` and `topic`, `*` as a wildcard.
