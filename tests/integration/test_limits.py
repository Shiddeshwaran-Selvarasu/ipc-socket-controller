"""Hostile and broken clients, and running out of things."""

import os
import random
import signal
import socket
import struct
import subprocess
import threading
import time

from harness import EOF, PATIENCE, BrokerTest, Raw


class Hostile(BrokerTest):
    def test_random_bytes(self):
        rng = random.Random(1)
        witness = self.client("witness", subs=["t"])
        for i in range(300):
            c = Raw(self.path)
            try:
                if i % 2:
                    c.send({"type": "hello", "protocol": 2})
                c.sock.sendall(rng.randbytes(rng.randrange(1, 3000)))
            except OSError:
                pass
            c.close()
        witness.sync()

    def test_mutated_frames(self):
        rng = random.Random(2)
        c = self.client("c", subs=["#"], service="s")
        seeds = [
            b'{"type":"publish","topic":"a.b","payload":{"x":[1,2.5e3,null,true,"\\u00e9\\n"]},"ttl_ms":1000,"priority":"high"}',
            b'{"type":"request","id":"q","target":"$broker","method":"clients","timeout_ms":100,"payload":{}}',
            b'{"type":"subscribe","id":1,"subscriptions":["a.+","$share/g/b.#"]}',
            b'{"type":"send","target":"s","deliver":"one","ack":true,"id":3,"retain":false}',
            b'{"type":"reply","id":"1","status":"ok","payload":[]}',
        ]
        for i in range(20000):
            data = bytearray(rng.choice(seeds))
            for _ in range(rng.randrange(1, 4)):
                kind = rng.randrange(3)
                at = rng.randrange(len(data))
                if kind == 0:
                    data[at] = rng.randrange(256)
                elif kind == 1:
                    del data[at : at + rng.randrange(1, 9)]
                else:
                    data[at:at] = rng.choice([b'"', b"{", b"}", b"[", b",", b"\\", b":", b"\x00", b"\xff", b"9" * 30])
                if not data:
                    data = bytearray(b"{}")
            c.send(bytes(data))
            if i % 100 == 0:
                c.drain(0.002)
        c.drain(0.1)
        c.sync()

    def test_burst_for_a_client_that_keeps_up(self):
        senders, receiver = [self.client(f"s{i}") for i in range(4)], self.client("r", subs=["t"])
        os.kill(self.process.pid, signal.SIGSTOP)  # everything arrives in the same turn
        for s in senders:
            s.send(*[{"topic": "t"}] * 400)
        os.kill(self.process.pid, signal.SIGCONT)
        self.assertEqual(len([f for f in receiver.drain(0.5) if f["topic"] == "t"]), 1600)
        self.assertEqual(senders[0].broker("stats")["payload"]["dropped_full"], 0)

    def test_expensive_patterns(self):
        bad, good = self.client("bad"), self.client("good")
        bad.send({"type": "subscribe", "id": 1, "subscriptions": [f"*{'a' * (120 + i % 60)}b{'c' * (i // 60)}" for i in range(250)]})
        self.assertEqual(bad.recv()["status"], "ok")
        flood = threading.Thread(target=bad.send, args=[{"topic": "a" * 255}] * 20000)
        flood.start()
        slowest = 0
        while flood.is_alive():
            start = time.monotonic()
            good.sync()
            slowest = max(slowest, time.monotonic() - start)
        flood.join()
        self.assertLess(slowest, 0.2 * PATIENCE)

    def test_log_stays_small(self):
        quiet = self.command()
        quiet[quiet.index("--log-level") + 1] = "info"
        self.stop()
        self.process = subprocess.Popen(quiet, stderr=self.log)
        self.eventually(lambda: os.path.exists(self.path))
        before = os.path.getsize(self.log.name)
        c = self.client("c")
        c.sock.settimeout(30)
        for _ in range(100):
            c.send(*[b"{bad}"] * 100)
            c.drain(0.001)
        c.sync()
        self.assertLess(os.path.getsize(self.log.name) - before, 100_000)

    def test_deep_nesting(self):
        c = self.client("c")
        c.send(b"[" * 100000)
        self.assertEqual(c.recv()["error"]["code"], "bad_request")
        c.send(b'{"topic":"t","payload":' + b"[" * 60 + b"]" * 60 + b"}")
        c.sync()

    def test_invalid_utf8_is_refused(self):
        c = self.client("c")
        for bad in (b"\xff", b"\xc0\xaf", b"\xed\xa0\x80", b"\xf5\x80\x80\x80", b"\xe2\x82"):
            c.send(b'{"topic":"t","payload":"' + bad + b'"}')
            self.assertEqual(c.recv()["error"]["code"], "bad_request")

    def test_one_byte_at_a_time(self):
        c = self.connect()
        for byte in Raw.encode({"type": "hello", "protocol": 2}) + Raw.encode({"type": "ping", "id": 1}):
            c.sock.sendall(bytes([byte]))
        self.assertEqual((c.recv()["status"], c.recv()["type"]), ("ok", "pong"))

    def test_announced_length_does_not_reserve_memory(self):
        for _ in range(50):
            self.client().sock.sendall(struct.pack("<I", 1048576) + b"{")
        with open(f"/proc/{self.process.pid}/status") as f:
            rss = next(int(line.split()[1]) for line in f if line.startswith("VmRSS"))
        self.assertLess(rss, 60_000 if "asan" not in os.environ.get("IPC_BIN_DIR", "") else 10**9)

    def test_flood_does_not_starve_others(self):
        flooder, a, b = self.client("flooder"), self.client("a"), self.client("b")
        self.client("sink", subs=["flood"])
        stop = threading.Event()
        data = Raw.encode({"type": "publish", "topic": "flood", "payload": 1}) * 1000
        flooder.sock.settimeout(30)
        def flood():
            while not stop.is_set():
                flooder.sock.sendall(data)
        thread = threading.Thread(target=flood)
        thread.start()
        try:
            worst = 0
            for i in range(200):
                started = time.monotonic()
                a.send({"type": "send", "target": "b", "payload": i})
                self.assertEqual(b.recv()["payload"], i)
                worst = max(worst, time.monotonic() - started)
        finally:
            stop.set()
            thread.join()
        self.assertLess(worst, 0.5)


class Limits(BrokerTest):
    OPTIONS = ("max_clients=10", "max_subscriptions=5", "max_retained=3", "max_message_size=4K")

    def test_max_clients(self):
        clients = [self.client() for _ in range(10)]
        late = self.connect()
        self.assertEqual(late.recv(), {"type": "hello", "status": "error", "reason": "too many clients"})
        self.assertEqual(late.recv(), EOF)
        clients[0].close()
        self.eventually(lambda: self.client(ok=False).hello.get("status") == "ok")

    def test_max_subscriptions(self):
        c = self.client("c", subs=["1", "2", "3"])
        self.assertEqual(c.ask({"type": "subscribe", "id": 1, "subscriptions": ["4", "5", "6"]})["type"], "error")
        self.assertEqual(c.ask({"type": "subscribe", "id": 2, "subscriptions": ["4", "5"]})["status"], "ok")
        self.assertEqual(self.client(subs=list("123456"), ok=False).hello["reason"], "too many subscriptions")

    def test_max_retained(self):
        c = self.client("c")
        publish = lambda t: c.ask({"type": "publish", "id": 1, "ack": True, "retain": True, "topic": t, "payload": 1})
        self.assertEqual([publish(t)["status"] for t in "abcd"], ["ok", "ok", "ok", "error"])
        self.assertEqual(publish("a")["status"], "ok")

    def test_max_message_size(self):
        c = self.client("c")
        c.send({"topic": "t", "payload": "x" * 5000})
        self.assertEqual(c.recv()["error"]["code"], "too_large")
        self.assertEqual(c.recv(), EOF)


class TotalMemory(BrokerTest):
    OPTIONS = ("queue_total_bytes=1M", "queue_max_messages=100000")

    def test_all_queues_together_are_bounded(self):
        a = self.client("a")
        for i in range(20):
            self.client(f"c{i}", subs=["t"])
        for _ in range(200):
            a.send({"type": "publish", "topic": "t", "payload": "x" * 10000})
        a.sync()
        self.assertLessEqual(a.broker("stats")["payload"]["queued_bytes"], 1024 * 1024)


class ManyClients(BrokerTest):
    OPTIONS = ("max_clients=2000",)

    def test_a_thousand_clients(self):
        clients = [self.client(f"c{i}", service="s", subs=["all"]) for i in range(1000)]
        clients[0].send({"type": "publish", "topic": "all", "payload": 1})
        self.assertTrue(all(c.recv()["payload"] == 1 for c in clients[1:]))
        for c in clients[1:]:
            c.close()
        self.eventually(lambda: len(clients[0].broker("clients")["payload"]) == 1)


class OutOfDescriptors(BrokerTest):
    def start(self, *options, **popen):
        import resource
        limit = lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (40, 40))
        super().start(*options, preexec_fn=limit)

    def test_refuses_and_recovers(self):
        held = [self.connect() for _ in range(60)]
        self.eventually(lambda: any(c.recv(0.01) == {"type": "hello", "status": "error", "reason": "too many open files"} for c in held[25:]))
        used = self.cpu()
        time.sleep(0.3)
        self.assertLess(self.cpu() - used, 0.15)  # waiting, not spinning
        for c in held:
            c.close()
        self.eventually(lambda: self.client(ok=False).hello not in (None, EOF))

    def cpu(self):
        with open(f"/proc/{self.process.pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


class Idle(BrokerTest):
    def test_uses_no_cpu(self):
        a = self.client("a", subs=["t"])
        half_closed = self.client("h")
        half_closed.sock.shutdown(socket.SHUT_RD)
        a.send({"type": "send", "target": "h"})
        a.sync()
        cpu = OutOfDescriptors.cpu
        used = cpu(self)
        time.sleep(0.5)
        self.assertLess(cpu(self) - used, 0.05)
        half_closed.send({"type": "send", "target": "a", "payload": "still talking"})
        self.assertEqual(a.recv()["payload"], "still talking")
