"""Clients written for version 1 keep working, without its bugs."""

import json
import time

from harness import EOF, BrokerTest, Raw


class Version1(BrokerTest):
    OPTIONS = ("handshake_timeout=300ms", "max_pending=4")

    def test_hello_answer_has_the_same_fields(self):
        c = self.v1("sensor_service", "sensor_001", ["alerts.*", "config.update"])
        self.assertEqual(c.hello, {
            "type": "hello", "status": "ok", "service": "sensor_service", "instance": "sensor_001",
            "subscriptions": ["alerts.*", "config.update"], "max_msg_len": 4096,
        })

    def test_frames_arrive_byte_for_byte(self):
        a, b = self.v1("app", "a"), self.v1("svc", "b", ["t.*"])
        for text in (b'{"target":"b", "payload":  {"x":1.50}}', b'{"payload":"\\u00e9","topic":"t.x","uid":7}'):
            a.send(text)
            self.assertEqual(b.recv_bytes(), text)

    def test_target_reaches_every_instance_of_a_service_or_one_instance(self):
        a = self.v1("svc", "a")
        others = [self.v1("svc", name) for name in "bcd"]
        a.send({"target": "svc", "payload": 1})
        for c in others:
            self.assertEqual(c.recv()["payload"], 1)
        a.send({"target": "c", "payload": 2})
        self.assertEqual(others[1].recv()["payload"], 2)
        self.assertEqual(a.drain() + others[0].drain() + others[2].drain(), [])

    def test_target_wins_over_topic(self):
        a, b, c = self.v1("x", "a"), self.v1("x", "b"), self.v1("y", "c", ["t"])
        a.send({"target": "b", "topic": "t", "payload": 1})
        self.assertIsNotNone(b.recv())
        self.assertIsNone(c.recv(0.1))

    def test_star_matches_any_suffix(self):
        a, b, c = self.v1("x", "a"), self.v1("x", "b", ["sensor.*"]), self.v1("x", "c", ["*"])
        for topic in ("sensor.temp", "sensor.temp.cpu", "actuator.fan"):
            a.send({"topic": topic})
        self.assertEqual([f["topic"] for f in b.drain()], ["sensor.temp", "sensor.temp.cpu"])
        self.assertEqual(len(c.drain()), 3)

    def test_nothing_after_the_star_counts(self):
        a, b = self.v1("x", "a"), self.v1("x", "b", ["sensor.*.max"])
        self.assertEqual(b.hello["subscriptions"], ["sensor.*.max"])
        a.send({"topic": "sensor.temp"})
        self.assertEqual(b.recv()["topic"], "sensor.temp")

    def test_nested_keys_do_not_route(self):
        a, b, c = self.v1("x", "a"), self.v1("x", "b"), self.v1("x", "c", ["t"])
        a.send(b'{"payload":{"target":"b"},"topic":"t"}')
        self.assertIsNotNone(c.recv())
        a.send(b'{"note":"target","x":"b","topic":"t"}')
        self.assertIsNotNone(c.recv())
        self.assertIsNone(b.recv(0.1))

    def test_message_in_the_same_write_as_hello(self):
        b = self.v1("x", "b")
        a = self.connect()
        a.send({"type": "hello", "service": "x", "instance": "a", "subscriptions": []}, {"target": "b", "payload": 1})
        self.assertEqual(b.recv()["payload"], 1)

    def test_fire_and_forget(self):
        """Connect, send and close without ever reading."""
        b = self.v1("x", "b", ["t"])
        for i in range(20):
            a = Raw(self.path)
            a.send({"type": "hello", "service": "x", "instance": f"a{i}", "subscriptions": []},
                   *({"topic": "t", "payload": n} for n in range(1000)))
            a.close()
            self.assertEqual([f["payload"] for f in b.drain(0.1)][:1000], list(range(1000)))

    def test_large_payload_with_many_values(self):
        a, b = self.v1("x", "a"), self.v1("x", "b")
        a.send({"target": "b", "payload": list(range(800))})
        self.assertEqual(b.recv()["payload"], list(range(800)))

    def test_missing_fields_in_hello(self):
        c = self.connect()
        c.send({"type": "hello"})
        answer = c.recv()
        self.assertEqual((answer["status"], answer["service"], answer["subscriptions"]), ("ok", "", []))
        self.assertTrue(answer["instance"])

    def test_first_frame_must_be_hello(self):
        c = self.connect()
        c.send({"target": "x"})
        self.assertEqual(c.recv(), {"type": "hello", "status": "error", "reason": "expected hello"})
        self.assertEqual(c.recv(), EOF)

    def test_silent_client_times_out_on_an_idle_broker(self):
        c = self.connect()
        started = time.monotonic()
        self.assertEqual(c.recv(), {"type": "hello", "status": "error", "reason": "timeout"})
        self.assertEqual(c.recv(), EOF)
        self.assertGreater(time.monotonic() - started, 0.25)

    def test_silent_clients_cannot_lock_others_out(self):
        silent = [self.connect() for _ in range(20)]
        self.assertEqual(self.v1("x", "a").hello["status"], "ok")
        self.assertEqual(silent[0].recv()["status"], "error")

    def test_duplicate_instance_is_refused(self):
        self.v1("x", "a")
        self.assertEqual(self.v1("x", "a").hello["reason"], "instance name is already in use")

    def test_unusable_messages_are_dropped_quietly(self):
        a, b = self.v1("x", "a"), self.v1("x", "b")
        for bad in (b"not json", b"[]", b'{"payload":1}', b'{"target":5}', b'{"target":"b"', b'{"target":"b","target":"c"}'):
            a.send(bad)
        a.send({"target": "b", "payload": "still here"})
        self.assertEqual(b.recv()["payload"], "still here")
        self.assertEqual(a.drain(0.1), [])

    def test_application_fields_mean_nothing_to_the_broker(self):
        a, b = self.v1("x", "a"), self.v1("x", "b")
        frame = {"target": "b", "type": "request", "id": 1, "ack": True, "priority": 5, "ttl_ms": "x", "fds": 3, "retain": True}
        a.send(frame)
        self.assertEqual(b.recv(), frame)
        self.assertEqual(a.drain(0.1), [])

    def test_oversized_and_empty_frames_end_the_connection(self):
        for header in (b"\x00\x00\x00\x00", b"\xff\xff\xff\xff"):
            c = self.v1("x", f"c{header[0]}")
            c.sock.sendall(header)
            self.assertEqual(c.recv(), EOF)

    def test_message_a_v1_client_has_no_room_for(self):
        a, b = self.client("a"), self.v1("x", "b")
        answer = a.ask({"type": "send", "id": 1, "ack": True, "target": "b", "payload": "x" * 5000})
        self.assertEqual((answer["delivered"], answer["dropped"]), (0, 1))
        self.assertIsNone(b.recv(0.1))

    def test_together_with_version_2(self):
        old, new = self.v1("x", "old", ["t"]), self.client("new", subs=["t"])
        old.send({"topic": "t", "type": "alarm", "payload": 1})
        self.assertEqual(new.recv(), {"topic": "t", "payload": 1, "from": "old", "type": "publish", "v1_type": "alarm"})
        new.send({"type": "publish", "topic": "t", "payload": 2})
        self.assertEqual(json.loads(old.recv_bytes())["payload"], 2)
