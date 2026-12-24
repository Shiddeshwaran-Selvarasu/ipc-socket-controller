"""Durable clients and what survives a restart."""

import os
import signal
import subprocess
import time

from harness import EOF, BrokerTest


def read(path):
    with open(path, "rb") as f:
        return f.read()


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


class Durable(BrokerTest):
    STATE = True
    OPTIONS = ("queue_max_messages=100",)

    def durable(self, name="d", subs=("t.#",), **fields):
        return self.client(name, subs=None if subs is None else list(subs), durable=True, **fields)

    def leave(self, c):
        name = c.hello["instance"]
        c.close()
        helper = self.client()
        def online():
            return [x["online"] for x in helper.broker("clients")["payload"] if x["instance"] == name] == [True]
        self.eventually(lambda: not online())
        helper.close()

    def publish(self, *payloads, **fields):
        a = self.client()
        for p in payloads:
            a.send({"type": "publish", "topic": "t.x", "payload": p, **fields})
        a.sync()
        a.close()

    def payloads(self, c, quiet=0.1):
        return [f["payload"] for f in c.drain(quiet)]

    def test_full_queue_while_away(self):
        """There is nobody to stop or to disconnect, so the oldest messages stay."""
        for policy in ("drop_new", "block", "disconnect"):
            self.leave(self.durable(policy, overflow=policy))
            self.publish(*range(150))
            c = self.durable(policy)
            self.assertEqual((c.hello["resumed"], self.payloads(c)), (True, list(range(100))), policy)

    def test_disconnect_and_message_at_the_same_moment(self):
        a = self.client("a")
        for frame in ({"topic": "t"}, {"target": "d"}, {"target": "svc"}):
            d = self.client("d", service="svc", durable=True, subs=["t"])
            os.kill(self.process.pid, signal.SIGSTOP)  # both wait for the broker when it wakes up
            d.close()
            a.send({**frame, "payload": 1})
            os.kill(self.process.pid, signal.SIGCONT)
            a.sync()
            d = self.client("d", service="svc", durable=True)
            self.assertEqual(d.hello["queued"], 1, frame)
            d.send({"type": "ack", "seq": d.recv()["seq"]})
            d.sync()
            d.close()

    def test_messages_wait_for_the_client(self):
        c = self.durable()
        self.assertEqual((c.hello["resumed"], c.hello["queued"]), (False, 0))
        self.leave(c)
        self.publish(1, 2, 3)
        c = self.durable()
        self.assertEqual((c.hello["resumed"], c.hello["queued"]), (True, 3))
        frames = c.drain(0.1)
        self.assertEqual([(f["payload"], f["seq"]) for f in frames], [(1, 1), (2, 2), (3, 3)])
        self.assertNotIn("redelivered", frames[0])

    def test_unacknowledged_messages_come_again(self):
        c = self.durable()
        self.publish(1, 2, 3, 4)
        self.assertEqual(self.payloads(c), [1, 2, 3, 4])
        c.send({"type": "ack", "seq": 2})
        c.sync()
        self.leave(c)
        self.publish(5)
        c = self.durable()
        frames = c.drain(0.1)
        self.assertEqual([(f["payload"], f.get("redelivered", False)) for f in frames], [(3, True), (4, True), (5, False)])
        c.send({"type": "ack", "seq": 3})
        c.sync()
        self.leave(c)
        self.assertEqual(self.payloads(self.durable()), [])

    def test_survives_a_crash_of_the_broker(self):
        c = self.durable()
        self.leave(c)
        self.publish(1, "zwei", {"three": [3]})
        self.publish("kept", retain=True)
        self.crash()
        self.start()
        fresh = self.client("f", subs=["t.#"])
        self.assertEqual(fresh.recv()["payload"], "kept")
        self.publish("new")
        c = self.durable()
        self.assertTrue(c.hello["resumed"])
        frames = c.drain(0.1)
        self.assertEqual([f["payload"] for f in frames], [1, "zwei", {"three": [3]}, "kept", "new", "kept"])
        # After a crash the broker cannot know what it had sent already.
        self.assertEqual([f.get("redelivered", False) for f in frames], [True, True, True, True, False, False])

    def test_survives_restarts_while_connected(self):
        c = self.durable()
        self.publish(1, 2)
        self.assertEqual(self.payloads(c), [1, 2])
        c.send({"type": "ack", "seq": 1})
        c.sync()
        self.assertEqual(self.stop(), 0)
        self.assertEqual(c.recv(), {"type": "bye", "reason": "the broker is stopping"})
        self.start()
        self.assertEqual(self.payloads(self.durable()), [2])

    def test_subscriptions_are_kept_or_replaced(self):
        self.leave(self.durable(subs=["t.#"]))
        self.crash()
        self.start()
        c = self.durable(subs=None)
        self.assertEqual(c.hello["subscriptions"], ["t.#"])
        c.ask({"type": "subscribe", "id": 1, "subscriptions": ["u"]})
        c.ask({"type": "unsubscribe", "id": 2, "subscriptions": ["t.#"]})
        self.leave(c)
        self.crash()
        self.start()
        c = self.durable(subs=None)
        self.assertEqual(c.hello["subscriptions"], ["u"])
        self.leave(c)
        self.assertEqual(self.durable(subs=["v"]).hello["subscriptions"], ["v"])

    def test_expired_while_away(self):
        self.leave(self.durable())
        self.publish("short", ttl_ms=50)
        self.publish("long", ttl_ms=60000)
        self.crash()
        self.start()

        time.sleep(0.1)
        self.assertEqual(self.payloads(self.durable()), ["long"])

    def test_expired_messages_make_room(self):
        self.leave(self.durable())
        self.publish(*range(100), ttl_ms=50)
        time.sleep(0.1)
        self.publish("a", "b")
        self.assertEqual(self.payloads(self.durable()), ["a", "b"])

    def test_clock_that_went_back(self):
        """Without a battery the clock starts in the past. How long the broker was away
        is then unknown, and an old command is worse than none."""
        self.leave(self.durable())
        self.publish("old command", ttl_ms=60000)
        self.publish("status")
        self.publish("old state", topic="t.y", retain=True, ttl_ms=60000)
        self.stop()
        later = time.time() + 3600
        os.utime(os.path.join(self.state, "journal"), (later, later))
        self.start()
        self.assertEqual(self.payloads(self.durable()), ["status"])
        self.assertEqual(self.client().broker("retained")["payload"], {})

    def test_expired_retained_message_stays_gone(self):
        self.publish("first", retain=True)
        self.publish("second", retain=True, ttl_ms=50)
        time.sleep(0.1)
        self.stop()
        self.start()
        self.assertEqual(self.client(subs=["t.x"]).drain(0.05), [])

    def test_queue_limit_applies_while_away(self):
        self.leave(self.durable())
        self.publish(*range(150))
        self.assertEqual(self.payloads(self.durable()), list(range(100)))

    def test_direct_messages_wait_too(self):
        self.leave(self.durable(service="s"))
        a = self.client("a")
        self.assertEqual(a.ask({"type": "send", "id": 1, "ack": True, "target": "d", "payload": 1})["delivered"], 1)
        self.assertEqual(a.ask({"type": "send", "id": 2, "ack": True, "target": "s", "payload": 2})["delivered"], 1)
        a.send({"type": "request", "id": 3, "target": "d", "method": "m"})
        self.assertEqual(a.recv()["error"]["code"], "no_route")  # nobody there to answer
        self.assertEqual(self.payloads(self.durable()), [1, 2])

    def test_coming_back_without_durable_ends_it(self):
        self.leave(self.durable())
        self.publish(1)
        self.leave(self.client("d", subs=["t.#"]))
        self.publish(2)
        self.crash()
        self.start()
        c = self.durable()
        self.assertFalse(c.hello["resumed"])
        self.assertEqual(self.payloads(c), [])

    def test_forget(self):
        self.leave(self.durable())
        self.publish(1)
        admin = self.client()
        self.assertEqual(admin.broker("forget", instance="nobody")["error"]["code"], "failed")
        self.assertEqual(admin.broker("forget", instance="d")["status"], "ok")
        self.assertNotIn("d", [c["instance"] for c in admin.broker("clients")["payload"]])
        self.crash()
        self.start()
        self.assertFalse(self.durable().hello["resumed"])

    def test_needs_a_name(self):
        c = self.client(durable=True, ok=False)
        self.assertEqual(c.hello["reason"], "a durable client needs an instance name")

    def test_online_group_members_go_first(self):
        away = self.client("away", subs=["$share/g/t.x"], durable=True)
        here = self.client("here", subs=["$share/g/t.x"])
        self.leave(away)
        self.publish(1, 2)
        self.assertEqual(self.payloads(here), [1, 2])
        here.close()
        self.eventually(lambda: "here" not in str(self.client().broker("clients")))
        self.publish(3)
        self.assertEqual(self.payloads(self.client("away", durable=True)), [3])

    def test_journal_with_a_torn_or_damaged_tail(self):
        self.leave(self.durable())
        self.publish(1, 2, 3)
        self.crash()
        journal = os.path.join(self.state, "journal")
        whole = read(journal)
        for damage, expected in ((lambda d: d[:-5], [1, 2]), (lambda d: d + b"\x07" * 50, [1, 2, 3]),
                                 (lambda d: d[:-3] + b"xyz", [1, 2]), (lambda d: d + d[8:20], [1, 2, 3])):
            write(journal, damage(whole))
            self.start()
            c = self.durable()
            self.assertEqual(self.payloads(c), expected)
            self.leave(c)
            self.publish("after")
            self.crash()
            self.start()  # what was written after the damage can be read
            self.assertEqual(self.payloads(self.durable())[-1], "after")
            self.crash()

    def test_foreign_file_is_left_alone(self):
        self.stop()
        journal = os.path.join(self.state, "journal")
        write(journal, b"something else entirely")

        self.assertEqual(subprocess.run(self.command(), stderr=self.log).returncode, 1)
        self.assertEqual(read(journal), b"something else entirely")

    def test_compaction_keeps_the_state(self):
        c = self.durable()
        self.publish("kept", retain=True)
        journal = os.path.join(self.state, "journal")
        a = self.client("a")
        for round in range(60):
            for i in range(40):
                a.send({"type": "publish", "topic": "t.y", "payload": [round, i, "x" * 1000]})
            a.sync()
            last = c.drain(0.02)[-1]["seq"]
            c.send({"type": "ack", "seq": last})
        c.sync()
        self.assertLess(os.path.getsize(journal), 1_500_000)  # written: about 2.5 MB
        self.publish("last")
        self.crash()
        self.start()
        self.assertEqual(self.payloads(self.durable()), ["last", "kept"])

    def test_state_directory_is_locked(self):

        command = self.command()
        command[command.index("--socket") + 1] = self.path + "2"
        self.assertEqual(subprocess.run(command, stderr=self.log).returncode, 1)


class DurableExpiry(BrokerTest):
    OPTIONS = ("durable_expiry=1s",)

    def test_clients_that_stay_away_are_forgotten(self):
        self.client("d", durable=True).close()
        w = self.client("w")
        self.eventually(lambda: "d" not in [c["instance"] for c in w.broker("clients")["payload"]])
        self.assertFalse(self.client("d", durable=True).hello["resumed"])


class QuickRestart(BrokerTest):
    def test_name_is_free_as_soon_as_the_old_process_is_gone(self):
        b = self.client("b", subs=["t"])
        for i in range(200):
            c = self.client("same")
            c.send({"type": "publish", "topic": "t", "payload": i})
            c.sock.close()  # the next hello races with the broker noticing this
        self.assertEqual([f["payload"] for f in b.drain(0.1)], list(range(200)))
        self.assertEqual(b.recv(0.05), None)
        self.assertNotEqual(b.recv(0.01), EOF)
