"""Requests and replies."""

import time

from harness import BrokerTest


class Requests(BrokerTest):
    def request(self, c, id, target, **fields):
        c.send({"type": "request", "id": id, "target": target, "method": "m", **fields})

    def test_round_trip(self):
        a, b = self.client("a"), self.client("b", service="s")
        self.request(a, "my id", "s", payload={"q": 1})
        r = b.recv()
        self.assertEqual((r["type"], r["from"], r["method"], r["payload"]), ("request", "a", "m", {"q": 1}))
        self.assertNotEqual(r["id"], "my id")
        b.send({"type": "reply", "id": r["id"], "payload": {"a": 2}})
        self.assertEqual(a.recv(), {"type": "reply", "payload": {"a": 2}, "id": "my id", "from": "b", "status": "ok"})
        self.assertEqual(a.broker("stats")["payload"]["calls_open"], 0)

    def test_error_reply(self):
        a, b = self.client("a"), self.client("b")
        self.request(a, 7, "b")
        error = {"code": "busy", "message": "later"}
        b.send({"type": "reply", "id": b.recv()["id"], "status": "error", "error": error})
        answer = a.recv()
        self.assertEqual((answer["id"], answer["status"], answer["error"]), (7, "error", error))

    def test_two_callers_with_the_same_id(self):
        a, b, s = self.client("a"), self.client("b"), self.client("s")
        self.request(a, 1, "s")
        self.request(b, 1, "s")
        first, second = s.recv(), s.recv()
        self.assertNotEqual(first["id"], second["id"])
        for r in (second, first):
            s.send({"type": "reply", "id": r["id"], "payload": r["from"]})
        self.assertEqual((a.recv()["payload"], b.recv()["payload"]), ("a", "b"))

    def test_requests_rotate_through_a_service(self):
        a = self.client("a")
        servers = [self.client(f"s{i}", service="s") for i in range(3)]
        for i in range(6):
            self.request(a, i, "s")
        self.assertEqual([len(s.drain(0.1)) for s in servers], [2, 2, 2])

    def test_no_route(self):
        a = self.client("a", service="only-me")
        for target in ("nobody", "a", "only-me"):
            self.request(a, 1, target)
            self.assertEqual(a.recv()["error"]["code"], "no_route")

    def test_replies_that_nobody_reads(self):
        a, b, witness = self.client("a"), self.client("b"), self.client("w")
        most = 0
        for i in range(60):
            self.request(a, i, "b")
        for i in range(60):
            b.send({"type": "reply", "id": b.recv()["id"], "payload": "x" * 1_000_000})
            most = max(most, witness.broker("stats")["payload"]["queued_bytes"])
        self.assertLess(most, 20_000_000)
        self.assertEqual([c["instance"] for c in witness.broker("clients")["payload"]], ["b", "w"])

    def test_timeout_and_late_reply(self):
        a, b = self.client("a"), self.client("b")
        started = time.monotonic()
        self.request(a, 1, "b", timeout_ms=150)
        self.assertEqual(a.recv()["error"]["code"], "timeout")
        self.assertGreater(time.monotonic() - started, 0.14)
        b.send({"type": "reply", "id": b.recv()["id"], "payload": "too late"})
        self.assertEqual(a.drain(0.1), [])

    def test_callee_goes_away(self):
        a, b = self.client("a"), self.client("b")
        self.request(a, 1, "b")
        b.recv()
        b.close()
        self.assertEqual(a.recv()["error"]["code"], "disconnected")

    def test_caller_goes_away(self):
        a, b = self.client("a"), self.client("b")
        self.request(a, 1, "b")
        r = b.recv()
        a.close()
        self.eventually(lambda: b.broker("stats")["payload"]["calls_open"] == 0)
        b.send({"type": "reply", "id": r["id"]})
        b.sync()

    def test_only_the_callee_can_reply(self):
        a, b, thief = self.client("a"), self.client("b"), self.client("thief")
        self.request(a, 1, "b", timeout_ms=300)
        id = b.recv()["id"]
        thief.send({"type": "reply", "id": id, "payload": "forged"})
        thief.sync()
        b.send({"type": "reply", "id": id, "payload": "genuine"}, {"type": "reply", "id": id, "payload": "twice"})
        self.assertEqual(a.recv()["payload"], "genuine")
        self.assertEqual(a.drain(0.1), [])

    def test_a_message_cannot_pass_for_a_reply(self):
        a, old = self.client("a"), self.v1("x", "old")
        self.request(a, 1, "old", timeout_ms=100)
        old.send({"target": "a", "type": "reply", "id": 1, "status": "ok", "payload": "forged"})
        got = a.recv()
        self.assertEqual((got["type"], got["v1_type"], got["from"]), ("send", "reply", "old"))

    def test_invalid_requests(self):
        a = self.client("a")
        for id in (None, True, {}, [], "x" * 200):
            a.send({"type": "request", "id": id, "target": "b", "method": "m"})
            self.assertEqual(a.recv()["type"], "error", id)
        self.request(a, 1, 5)
        self.assertEqual(a.recv()["error"]["code"], "bad_request")
        self.request(a, 1, "b", timeout_ms="soon")
        self.assertEqual(a.recv()["error"]["code"], "bad_request")

    def test_many_in_flight(self):
        a, b = self.client("a"), self.client("b")
        for i in range(1000):
            self.request(a, i, "b", timeout_ms=60000)
        requests = [b.recv() for _ in range(1000)]
        for r in reversed(requests):
            b.send({"type": "reply", "id": r["id"], "payload": r["payload"] if "payload" in r else None})
        self.assertEqual({a.recv()["id"] for _ in range(1000)}, set(range(1000)))


class RequestLimits(BrokerTest):
    OPTIONS = ("max_calls=5", "queue_max_messages=10")

    def test_too_many_open_requests(self):
        a = self.client("a")
        self.client("b")
        for i in range(6):
            a.send({"type": "request", "id": i, "target": "b", "method": "m"})
        answer = a.recv()
        self.assertEqual((answer["id"], answer["error"]["code"]), (5, "overloaded"))

    def test_client_that_does_not_read_its_replies(self):
        a, watcher = self.client("a"), self.client("w", subs=["$sys.clients.left"])
        a.sock.settimeout(1)
        try:
            for _ in range(200000):
                a.send({"type": "request", "id": 1, "target": "$broker", "method": "info"})
        except OSError:
            pass
        self.assertEqual(watcher.recv()["payload"]["reason"], "does not read its replies")
