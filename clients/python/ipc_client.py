"""Python client for the IPC socket controller. Needs nothing but Python 3.9.

    from ipc_client import Client

    with Client(service="thermostat") as c:
        c.subscribe("sensor.#", lambda msg: print(msg.topic, msg.payload))
        c.publish("thermostat.started", {"version": 3})
        print(c.call("clock", "now"))
        c.run()

Payloads are plain Python values that can be written as JSON. Callbacks only run
inside dispatch() and run(). A client must not be shared between threads.
"""

import collections
import json
import os
import select
import socket
import struct
import time

DEFAULT_PATH = "/run/ipc_controller.sock"
MAX_FDS = 16


class IpcError(Exception):
    """An error from the broker or from the client that was called."""

    def __init__(self, code, message=""):
        super().__init__(f"{code}: {message}" if message else code)
        self.code = code
        self.message = message


class Message:
    """What a callback gets. Descriptors in `fds` belong to the callback."""

    def __init__(self, frame, fds):
        self.frame = frame
        self.sender = frame.get("from")
        self.topic = frame.get("topic")
        self.method = frame.get("method")
        self.payload = frame.get("payload")
        self.retained = frame.get("retained", False)
        self.redelivered = frame.get("redelivered", False)
        self.fds = fds

    def __repr__(self):
        return f"<Message {self.topic or self.method or 'direct'} from {self.sender}: {self.payload!r}>"


def topic_matches(pattern, topic):
    """The broker's rules: "+" is one level, "#" the rest, "*" any text."""
    if topic.startswith("$") and not pattern.startswith("$"):
        return False

    def match(p, t):
        while p < len(pattern):
            c = pattern[p]
            if c == "#" or (c == "*" and p + 1 == len(pattern)):
                return True
            if c == "*":
                return any(match(p + 1, i) for i in range(t, len(topic) + 1))
            if c == "+":
                end = topic.find(".", t)
                end = len(topic) if end < 0 else end
                if end == t:
                    return False
                p, t = p + 1, end
            elif t < len(topic) and topic[t] == c:
                p, t = p + 1, t + 1
            else:
                return t == len(topic) and pattern[p:] == ".#"
        return t == len(topic)

    return match(0, 0)


class Client:
    def __init__(self, service=None, instance=None, *, path=None, durable=False, overflow=None, timeout=5.0):
        self._timeout = timeout
        self._buffer = bytearray()
        self._fds = collections.deque()
        self._inbox = collections.deque()
        self._replies = {}
        self._subs = {}
        self._methods = {}
        self._on_message = None
        self._next_id = 0

        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
        self._sock.connect(path or os.environ.get("IPC_CONTROLLER_SOCKET") or DEFAULT_PATH)
        self._sock.setblocking(False)

        hello = {"type": "hello", "protocol": 2}
        hello.update({k: v for k, v in (("service", service), ("instance", instance), ("overflow", overflow)) if v})
        if durable:
            hello["durable"] = True
        self._transmit(hello)
        self._wait(lambda: self._inbox)
        answer, _ = self._inbox.popleft()
        if answer.get("status") != "ok":
            self.close()
            raise IpcError("refused", answer.get("reason", ""))
        self.instance = answer["instance"]
        self.resumed = answer.get("resumed", False)
        self.max_message_size = answer["max_msg_len"]

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self._sock.close()
        while self._fds:
            os.close(self._fds.popleft())

    def fileno(self):
        return self._sock.fileno()

    # ------------------------------------------------------------- transport

    def _transmit(self, frame, fds=()):
        data = json.dumps(frame, separators=(",", ":"), ensure_ascii=False).encode()
        view = memoryview(struct.pack("<I", len(data)) + data)
        deadline = time.monotonic() + self._timeout
        while view:
            try:
                sent = socket.send_fds(self._sock, [view], list(fds)) if fds else self._sock.send(view)
                view, fds = view[sent:], ()
            except BlockingIOError:
                # Keep reading, or two busy clients could wait for each other.
                self._poll(deadline, writing=True)

    def _poll(self, deadline, writing=False):
        left = None if deadline is None else max(0, deadline - time.monotonic())
        ready, writable, _ = select.select([self._sock], [self._sock] if writing else [], [], left)
        if ready:
            self._receive()
        elif not writable and deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("the broker does not respond")

    def _receive(self):
        try:
            data, fds, _, _ = socket.recv_fds(self._sock, 1 << 18, MAX_FDS * 4)
        except BlockingIOError:
            return
        self._fds.extend(fds)
        if not data:
            raise ConnectionError("the broker closed the connection")
        self._buffer += data

        start = 0
        while len(self._buffer) - start >= 4:
            (length,) = struct.unpack_from("<I", self._buffer, start)
            if len(self._buffer) - start - 4 < length:
                break
            frame = json.loads(self._buffer[start + 4 : start + 4 + length])
            start += 4 + length
            count = min(frame.get("fds", 0), len(self._fds))
            taken = [self._fds.popleft() for _ in range(count)]
            if frame.get("type") in ("reply", "ack", "error") and frame.get("id") in self._replies:
                self._replies[frame["id"]] = frame
            elif frame.get("type") not in ("reply", "ack"):
                self._inbox.append((frame, taken))
        del self._buffer[:start]

    def _wait(self, condition, timeout=None):
        deadline = time.monotonic() + (self._timeout if timeout is None else timeout)
        while not condition():
            self._poll(deadline)

    def _ask(self, frame, fds=(), timeout=None):
        self._next_id += 1
        key = self._next_id
        self._replies[key] = None
        try:
            self._transmit({**frame, "id": key}, fds)
            self._wait(lambda: self._replies[key] is not None, timeout)
            answer = self._replies[key]
        finally:
            del self._replies[key]
        if answer.get("status") != "ok":
            error = answer.get("error", {})
            raise IpcError(error.get("code", "failed"), error.get("message", ""))
        return answer

    # --------------------------------------------------------------- sending

    def _post(self, frame, payload, ttl_ms, priority, fds, confirm):
        if payload is not None:
            frame["payload"] = payload
        if ttl_ms:
            frame["ttl_ms"] = ttl_ms
        if priority:
            frame["priority"] = priority
        if fds:
            frame["fds"] = len(fds)
        if confirm:
            return self._ask({**frame, "ack": True}, fds)["delivered"]
        self._transmit(frame, fds)
        return None

    def publish(self, topic, payload=None, *, retain=False, ttl_ms=None, priority=None, fds=(), confirm=False):
        """Publishes on a topic. With `confirm` it returns how many clients got it."""
        frame = {"type": "publish", "topic": topic}
        if retain:
            frame["retain"] = True
        return self._post(frame, payload, ttl_ms, priority, fds, confirm)

    def send(self, target, payload=None, *, one=False, ttl_ms=None, priority=None, fds=(), confirm=False):
        """Sends to a service or an instance, or with `one` to one instance only."""
        frame = {"type": "send", "target": target}
        if one:
            frame["deliver"] = "one"
        return self._post(frame, payload, ttl_ms, priority, fds, confirm)

    def call(self, target, method, payload=None, *, timeout=5.0):
        """Sends a request and returns the payload of the reply."""
        frame = {"type": "request", "target": target, "method": method, "timeout_ms": max(1, int(timeout * 1000))}
        if payload is not None:
            frame["payload"] = payload
        return self._ask(frame, timeout=timeout + 1).get("payload")

    # ------------------------------------------------------------- receiving

    def subscribe(self, pattern, callback):
        self._subs[pattern] = callback
        self._ask({"type": "subscribe", "subscriptions": [pattern]})

    def unsubscribe(self, pattern):
        self._ask({"type": "unsubscribe", "subscriptions": [pattern]})
        self._subs.pop(pattern, None)

    def on_message(self, callback):
        """Handles messages sent directly to this client or its service."""
        self._on_message = callback

    def on_request(self, method, handler):
        """`handler(msg)` returns the reply, or raises IpcError to refuse."""
        self._methods[method] = handler

    def _answer(self, message):
        handler = self._methods.get(message.method)
        reply = {"type": "reply", "id": message.frame["id"], "status": "ok"}
        try:
            if not handler:
                raise IpcError("no_method", "this client does not handle that method")
            reply["payload"] = handler(message)
        except IpcError as e:
            reply.update(status="error", error={"code": e.code, "message": e.message})
        except Exception as e:  # the caller should not have to wait for a timeout
            reply.update(status="error", error={"code": "failed", "message": str(e)})
        self._transmit(reply)

    def _handle(self, frame, fds):
        message = Message(frame, fds)
        kind = frame.get("type")
        if kind == "publish":
            for pattern, callback in list(self._subs.items()):
                plain = pattern.split("/", 2)[2] if pattern.startswith("$share/") else pattern
                if topic_matches(plain, message.topic):
                    callback(message)
        elif kind == "request":
            self._answer(message)
        elif kind == "send" and self._on_message:
            self._on_message(message)

    def dispatch(self, timeout=None):
        """Waits for messages and runs their callbacks. Returns how many there were."""
        if not self._inbox:
            try:
                deadline = None if timeout is None else time.monotonic() + timeout
                while not self._inbox:
                    self._poll(deadline)
            except TimeoutError:
                return 0
        count = len(self._inbox)
        for _ in range(count):
            frame, fds = self._inbox.popleft()
            self._handle(frame, fds)
            if "seq" in frame:
                self._transmit({"type": "ack", "seq": frame["seq"]})
        return count

    def run(self):
        """Handles messages until the connection is lost."""
        while True:
            self.dispatch()
