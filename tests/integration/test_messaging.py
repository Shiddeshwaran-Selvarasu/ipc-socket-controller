"""Publish, send, subscriptions, groups, retained messages, options and receipts."""

import threading
import time

from harness import BrokerTest


class Messaging(BrokerTest):
    def test_publish_carries_the_verified_sender(self):
        a, b = self.client("a"), self.client("b", subs=["t"])
        a.send({"type": "publish", "topic": "t", "from": "forged", "payload": {"x": [1, 2]}, "extra": "kept"})
        self.assertEqual(b.recv(), {"type": "publish", "topic": "t", "payload": {"x": [1, 2]}, "extra": "kept", "from": "a"})

    def test_type_can_be_left_out(self):
        a, b = self.client("a"), self.client("b", subs=["t"])
        a.send({"topic": "t"}, {"target": "b"})
        self.assertEqual([f["type"] for f in (b.recv(), b.recv())], ["publish", "send"])

    def test_wildcards(self):
        a = self.client("a")
        cases = {
            "x.+.z": ["x.y.z"],
            "x.#": ["x", "x.y", "x.y.z", "x.w"],
            "+": ["x"],
            "x.*": ["x.y", "x.y.z", "x.w"],
            "*z": ["x.y.z"],
            "x.*z": ["x.y.z"],
        }
        clients = {p: self.client(subs=[p]) for p in cases}
        for topic in ("x", "x.y", "x.y.z", "x.w"):
            a.send({"type": "publish", "topic": topic})
        for pattern, expected in cases.items():
            self.assertEqual([f["topic"] for f in clients[pattern].drain(0.1)], expected, pattern)

    def test_one_copy_however_many_patterns_match(self):
        a, b = self.client("a"), self.client("b", subs=["#", "t", "t.#", "+"])
        self.assertEqual(a.ask({"type": "publish", "id": 1, "ack": True, "topic": "t"})["delivered"], 1)
        self.assertEqual(len(b.drain(0.1)), 1)

    def test_subscribe_and_unsubscribe(self):
        a, b = self.client("a"), self.client("b")
        self.assertEqual(b.ask({"type": "subscribe", "id": 1, "subscriptions": ["t", "u.+"]}), {"type": "ack", "id": 1, "status": "ok"})
        a.send({"type": "publish", "topic": "t"}, {"type": "publish", "topic": "u.x"})
        self.assertEqual([b.recv()["topic"], b.recv()["topic"]], ["t", "u.x"])
        b.ask({"type": "unsubscribe", "id": 2, "subscriptions": ["t"]})
        a.send({"type": "publish", "topic": "t"}, {"type": "publish", "topic": "u.y"})
        self.assertEqual(b.recv()["topic"], "u.y")

    def test_bad_patterns(self):
        c = self.client("c")
        for pattern in ("", "a+", "+a", "a.#.b", "#a", "$share/g", "$share//t", "x" * 256):
            answer = c.ask({"type": "subscribe", "id": 1, "subscriptions": ["fine", pattern]})
            self.assertEqual(answer["error"]["code"], "bad_request", pattern)
        self.assertEqual(self.client(subs=["a+"], ok=False).hello["status"], "error")
        self.assertEqual(c.broker("topics")["payload"], {})  # all or nothing

    def test_receipts(self):
        a = self.client("a")
        self.client("b", service="s", subs=["t"])
        self.client("c", service="s")
        ask = lambda **f: a.ask({"id": "x", "ack": True, **f})
        self.assertEqual(ask(type="publish", topic="t"), {"type": "ack", "id": "x", "status": "ok", "delivered": 1, "dropped": 0})
        self.assertEqual(ask(type="publish", topic="nobody")["delivered"], 0)
        self.assertEqual(ask(type="send", target="s")["delivered"], 2)
        self.assertEqual(ask(type="send", target="nobody")["error"]["code"], "no_route")

    def test_errors_name_the_frame(self):
        a = self.client("a")
        bad = [
            {"type": "nonsense"}, {"type": "publish"}, {"type": "publish", "topic": "a.*"},
            {"type": "publish", "topic": "$sys.x"}, {"type": "publish", "topic": "t", "priority": "urgent"},
            {"type": "publish", "topic": "t", "ttl_ms": 0}, {"type": "send"}, {"type": "send", "target": "b", "deliver": "some"},
            {"type": "subscribe"}, {"type": "subscribe", "subscriptions": "t"}, {"type": "send", "target": "nobody"},
        ]
        for i, frame in enumerate(bad):
            answer = a.ask({**frame, "id": i})
            self.assertEqual((answer["type"], answer["id"]), ("error", i), frame)
        a.send(b'{"type":"publish",')
        self.assertEqual(a.recv()["error"]["code"], "bad_request")
        a.sync()

    def test_deliver_one(self):
        a = self.client("a")
        workers = [self.client(f"w{i}", service="work") for i in range(3)]
        for i in range(9):
            a.send({"type": "send", "target": "work", "deliver": "one", "payload": i})
        got = [[f["payload"] for f in w.drain(0.1)] for w in workers]
        self.assertEqual(sorted(sum(got, [])), list(range(9)))
        self.assertEqual([len(g) for g in got], [3, 3, 3])

    def test_group_shares_messages(self):
        a = self.client("a")
        group = [self.client(f"g{i}", subs=["$share/pool/job.#"]) for i in range(3)]
        everyone = self.client("e", subs=["job.#"])
        for i in range(9):
            a.send({"type": "publish", "topic": "job.new", "payload": i})
        got = [[f["payload"] for f in g.drain(0.1)] for g in group]
        self.assertEqual([len(g) for g in got], [3, 3, 3])
        self.assertEqual(sorted(sum(got, [])), list(range(9)))
        self.assertEqual(len(everyone.drain(0.1)), 9)
        group[0].close()
        group[1].close()
        self.eventually(lambda: len(everyone.broker("clients")["payload"]) == 3)
        for i in range(4):
            a.send({"type": "publish", "topic": "job.new", "payload": i})
        self.assertEqual([f["payload"] for f in group[2].drain(0.1)], [0, 1, 2, 3])

    def test_retained(self):
        a = self.client("a")
        a.send({"type": "publish", "topic": "cfg.x", "retain": True, "payload": 1},
               {"type": "publish", "topic": "cfg.x", "retain": True, "payload": 2},
               {"type": "publish", "topic": "cfg.y", "retain": True, "payload": 3})
        a.sync()
        late = self.client("late", subs=["cfg.x"])
        self.assertEqual(late.recv(), {"type": "publish", "topic": "cfg.x", "retain": True, "payload": 2, "from": "a", "retained": True})
        self.assertEqual(sorted(f["payload"] for f in self.client(subs=["cfg.#"]).drain(0.1)), [2, 3])
        a.send({"type": "publish", "topic": "cfg.x", "retain": True})  # without payload: clear
        self.assertNotIn("retained", late.recv())
        self.assertEqual([f["payload"] for f in self.client(subs=["cfg.#"]).drain(0.1)], [3])
        self.assertEqual(list(a.broker("retained")["payload"]), ["cfg.y"])

    def test_retained_expires(self):
        a = self.client("a")
        a.send({"type": "publish", "topic": "t", "retain": True, "payload": 1, "ttl_ms": 100})
        a.sync()
        self.assertEqual(len(self.client(subs=["t"]).drain(0.05)), 1)
        self.eventually(lambda: a.broker("retained")["payload"] == {})
        self.assertEqual(self.client(subs=["t"]).drain(0.05), [])

    def test_expired_retained_messages_make_room(self):
        a = self.client("a")
        for i in range(8):
            a.send({"type": "publish", "topic": f"t.{i}", "retain": True, "payload": 1, "ttl_ms": 50})
        a.sync()
        self.eventually(lambda: a.broker("stats")["payload"]["retained"] == 0)
        self.assertEqual(a.ask({"type": "publish", "topic": "u", "retain": True, "payload": 1, "id": 1, "ack": True})["status"], "ok")

    def test_unicode_and_sizes(self):
        a, b = self.client("a"), self.client("b", subs=["t"])
        for payload in ("héllo 🎉", "\x00\x1f\"\\", "x" * 1_000_000):
            a.send({"type": "publish", "topic": "t", "payload": payload})
            self.assertEqual(b.recv()["payload"], payload)

    def test_largest_message(self):
        a, b = self.client("a"), self.client("b", subs=["t"])
        room = a.hello["max_msg_len"] - len('{"type": "publish", "topic": "t", "payload": ""}')
        a.send({"type": "publish", "topic": "t", "payload": "x" * room})
        self.assertEqual(len(b.recv()["payload"]), room)

    def test_receiver_with_a_smaller_limit(self):
        a, b = self.client("a"), self.client("b", subs=["t"], max_msg_len=1024)
        self.assertEqual(a.ask({"type": "publish", "id": 1, "ack": True, "topic": "t", "payload": "x" * 2000})["dropped"], 1)
        a.send({"type": "publish", "topic": "t", "payload": "small"})
        self.assertEqual(b.recv()["payload"], "small")

    def test_presence(self):
        watcher = self.client("w", subs=["$sys.clients.#"])
        everything = self.client("e", subs=["#", "*"])
        self.assertEqual(watcher.recv()["payload"]["instance"], "e")
        c = self.client("c", service="s")
        joined = watcher.recv()
        self.assertEqual((joined["topic"], joined["from"]), ("$sys.clients.joined", "$broker"))
        self.assertEqual((joined["payload"]["instance"], joined["payload"]["service"]), ("c", "s"))
        c.close()
        left = watcher.recv()
        self.assertEqual((left["topic"], left["payload"]["reason"]), ("$sys.clients.left", "disconnected"))
        self.assertEqual(everything.drain(0.1), [])  # "#" does not include "$" topics

    def test_inspection(self):
        a = self.client("a", service="s", subs=["t", "$share/g/u"])
        clients = a.broker("clients")["payload"]
        self.assertEqual((clients[0]["instance"], clients[0]["subscriptions"]), ("a", ["t", "$share/g/u"]))
        self.assertEqual(a.broker("services")["payload"], {"s": ["a"]})
        self.assertEqual(a.broker("topics")["payload"], {"t": 1, "u": 1})
        self.assertEqual(a.broker("info")["payload"]["protocol"], 2)
        self.assertGreater(a.broker("stats")["payload"]["frames_in"], 4)
        self.assertEqual(a.broker("ping")["payload"], "pong")
        self.assertEqual(a.broker("nonsense")["error"]["code"], "no_method")

    def test_monitor(self):
        m, a, b = self.client("m"), self.client("a"), self.client("b", subs=["t"])
        m.broker("monitor")
        a.send({"type": "publish", "topic": "t", "payload": 1}, {"type": "send", "target": "b", "payload": 2})
        a.send({"type": "request", "id": 1, "target": "b", "method": "x"})
        b.recv(), b.recv()
        b.send({"type": "reply", "id": b.recv()["id"], "payload": 3})
        seen = [m.recv() for _ in range(4)]
        self.assertEqual([(f["kind"], f["from"], f["to"], f["delivered"]) for f in seen],
                         [("publish", "a", "t", 1), ("send", "a", "b", 1), ("request", "a", "b", 1), ("reply", "b", "a", 1)])
        self.assertEqual(seen[0]["frame"]["payload"], 1)
        m.broker("monitor", enable=False)
        a.send({"type": "publish", "topic": "t"})
        self.assertEqual(m.drain(0.1), [])


class Queueing(BrokerTest):
    OPTIONS = ("queue_max_messages=50",)

    def stuff(self, a, count, size=20000, **fields):
        """Sends more than fits into the socket of a client that does not read."""
        for i in range(count):
            a.send({"type": "publish", "topic": "t", "payload": [i, "x" * size], **fields})
        a.sync()

    def test_priority_overtakes(self):
        a, b = self.client("a"), self.client("b", subs=["t"])
        self.stuff(a, 45)
        a.send({"type": "publish", "topic": "t", "payload": ["low"], "priority": "low"},
               {"type": "publish", "topic": "t", "payload": ["high"], "priority": "high"})
        a.sync()
        order = [f["payload"][0] for f in b.drain()]
        self.assertEqual(order[-1], "low")
        self.assertLess(order.index("high"), len(order) - 2)

    def test_expired_messages_are_not_delivered(self):
        a, b = self.client("a"), self.client("b", subs=["t"])
        self.stuff(a, 40)
        a.send({"type": "publish", "topic": "t", "payload": ["stale"], "ttl_ms": 1})
        a.sync()
        time.sleep(0.05)
        self.assertNotIn("stale", [f["payload"][0] for f in b.drain()])
        self.assertEqual(a.broker("stats")["payload"]["dropped_expired"], 1)

    def test_drop_new_keeps_the_oldest(self):
        a, b = self.client("a"), self.client("b", subs=["t"])
        self.stuff(a, 300)
        got = [f["payload"][0] for f in b.drain()]
        self.assertEqual(got, list(range(len(got))))
        self.assertLess(len(got), 300)
        dropped = [c for c in a.broker("clients")["payload"] if c["instance"] == "b"][0]["dropped"]
        self.assertEqual(len(got) + dropped, 300)

    def test_drop_old_keeps_the_newest(self):
        a, b = self.client("a"), self.client("b", subs=["t"], overflow="drop_old")
        self.stuff(a, 300)
        got = [f["payload"][0] for f in b.drain()]
        self.assertEqual(got, sorted(got))
        self.assertEqual(got[-40:], list(range(260, 300)))

    def test_disconnect_policy(self):
        a, b = self.client("a", subs=["$sys.clients.left"]), self.client("b", subs=["t"], overflow="disconnect")
        for i in range(300):
            a.send({"type": "publish", "topic": "t", "payload": "x" * 20000})
        self.assertEqual(a.recv()["payload"]["reason"], "reads too slowly")
        self.assertLess(len(b.drain()), 300)

    def test_block_loses_nothing(self):
        a, b = self.client("a"), self.client("b", subs=["t"], overflow="block")
        a.sock.settimeout(30)
        sender = threading.Thread(target=lambda: [a.send({"type": "publish", "topic": "t", "payload": [i, "x" * 5000]}) for i in range(2000)])
        sender.start()
        got = [b.recv()["payload"][0] for _ in range(2000)]
        sender.join()
        self.assertEqual(got, list(range(2000)))


class Stalled(BrokerTest):
    OPTIONS = ("queue_max_messages=20", "stall_timeout=300ms")

    def test_blocking_client_that_never_reads_is_dropped(self):
        a = self.client("a", subs=["$sys.clients.left"])
        self.client("b", subs=["t"], overflow="block")
        a.sock.settimeout(30)
        for i in range(200):
            a.send({"type": "publish", "topic": "t", "payload": "x" * 20000})
        left = a.recv()["payload"]
        self.assertEqual((left["instance"], left["reason"]), ("b", "stalled"))
        a.sync()
