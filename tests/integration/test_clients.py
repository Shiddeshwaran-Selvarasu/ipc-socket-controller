"""The C library, the Python client and the command line tool."""

import json
import os
import subprocess
import threading
import time

from harness import BIN, IPCCTL, BrokerTest

from ipc_client import Client, IpcError, topic_matches


class CLibrary(BrokerTest):
    STATE = True

    def test_everything(self):
        """tests/client/test_client.c, which asks for restarts on its stdout."""
        p = subprocess.Popen([os.path.join(BIN, "test_client"), self.path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        for line in p.stdout:
            if line == "restart\n":
                self.crash()
                self.start()
                p.stdin.write("done\n")
                p.stdin.flush()
        p.stdin.close()
        p.stdout.close()
        self.assertEqual(p.wait(30), 0)


class PythonClient(BrokerTest):
    def open(self, *args, **kwargs):
        c = Client(*args, path=self.path, **kwargs)
        self.addCleanup(c.close)
        return c

    def serve(self, c):
        """Runs a client in the background until the test ends."""
        done = threading.Event()
        def loop():
            while not done.is_set():
                c.dispatch(0.02)
        thread = threading.Thread(target=loop)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(done.set)

    def test_publish_and_subscribe(self):
        a, b, got = self.open(), self.open("svc"), []
        b.subscribe("t.#", lambda m: got.append((m.topic, m.payload, m.sender)))
        b.on_message(lambda m: got.append(m.payload))
        self.assertEqual(a.publish("t.x", {"n": 1}, confirm=True), 1)
        self.assertEqual(a.send("svc", "hi", confirm=True), 1)
        b.dispatch(1)
        self.assertEqual(got, [("t.x", {"n": 1}, a.instance), "hi"])
        b.unsubscribe("t.#")
        self.assertEqual(a.publish("t.x", confirm=True), 0)
        self.assertEqual(b.dispatch(0.02), 0)

    def test_call(self):
        server = self.open("calc")
        def divide(m):
            if m.payload[1] == 0:
                raise IpcError("division", "by zero")
            return m.payload[0] / m.payload[1]
        server.on_request("divide", divide)
        server.on_request("crash", lambda m: 1 / 0)
        self.serve(server)
        c = self.open()
        self.assertEqual(c.call("calc", "divide", [6, 3]), 2)
        for method, args, code in (("divide", [1, 0], "division"), ("crash", None, "failed"), ("nothing", None, "no_method")):
            with self.assertRaises(IpcError) as caught:
                c.call("calc", method, args)
            self.assertEqual(caught.exception.code, code)
        with self.assertRaises(IpcError) as caught:
            c.call("nobody", "x")
        self.assertEqual(caught.exception.code, "no_route")

    def test_durable(self):
        got = []
        c = Client(instance="d", path=self.path, durable=True)
        c.subscribe("t", lambda m: got.append(m.payload))
        c.close()
        time.sleep(0.05)
        self.open().publish("t", 1, confirm=True)
        c = self.open(instance="d", durable=True)
        self.assertTrue(c.resumed)
        c.subscribe("t", lambda m: got.append(m.payload))
        c.dispatch(1)
        self.assertEqual(got, [1])

    def test_descriptors(self):
        a, b, got = self.open(), self.open(instance="b"), []
        b.on_message(lambda m: got.extend(m.fds))
        r, w = os.pipe()
        a.send("b", fds=[w])
        os.close(w)
        b.dispatch(1)
        os.write(got[0], b"x")
        os.close(got[0])
        with os.fdopen(r, "rb") as f:
            self.assertEqual(f.read(), b"x")

    def test_both_sides_send_a_lot(self):
        a, b = self.open(instance="a", overflow="block"), self.open(instance="b", overflow="block")
        counts = {"a": 0, "b": 0}
        def run(me, other):
            me.on_message(lambda m: counts.__setitem__(me.instance, counts[me.instance] + 1))
            for i in range(3000):
                me.send(other, "x" * 2000)
            while counts[me.instance] < 3000 and me.dispatch(5):
                pass
        threads = [threading.Thread(target=run, args=pair) for pair in ((a, "b"), (b, "a"))]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(counts, {"a": 3000, "b": 3000})

    def test_refused(self):
        self.open(instance="x")
        with self.assertRaises(IpcError):
            Client(instance="x", path=self.path)

    def test_topic_rules_agree_with_the_broker(self):
        c = self.open()
        patterns = ["#", "+", "*", "a", "a.#", "a.+", "a.*", "+.b", "*b", "a.*.c", "+.+", "$sys.#", "a.+.#", "*.*", "a.b*"]
        topics = ["a", "a.b", "b", "a.b.c", "a..b", "ab.c", "a.bc", "x.b", "a.b.c.d", "abc"]
        for p in patterns:
            watcher = self.open()
            seen = []
            watcher.subscribe(p, lambda m: seen.append(m.topic))
            delivered = {t: c.publish(t, confirm=True) for t in topics}
            watcher.close()
            self.assertEqual({t for t in topics if delivered[t]}, {t for t in topics if topic_matches(p, t)}, p)
            self.eventually(lambda: c.call("$broker", "stats")["clients"] == 1)


class Tool(BrokerTest):
    def ctl(self, *args, ok=True, **kwargs):
        p = subprocess.run([IPCCTL, "-s", self.path, *args], capture_output=True, text=True, timeout=30, **kwargs)
        if ok:
            self.assertEqual((p.returncode, p.stderr), (0, ""), args)
        return p

    def background(self, *args, wait_for=None):
        p = subprocess.Popen([IPCCTL, "-s", self.path, *args], stdout=subprocess.PIPE, text=True)
        self.addCleanup(p.stdout.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        if wait_for:
            self.eventually(lambda: wait_for in self.ctl("clients").stdout + self.ctl("topics").stdout)
        return p

    def test_pub_and_sub(self):
        sub = self.background("sub", "-n", "3", "t.#", wait_for="t.#")
        self.ctl("pub", "t.a", "1")
        self.ctl("pub", "t.b", "-", input='{"from": "stdin"}\n')
        self.ctl("pub", "t.c", "--priority", "high", "--ttl", "1000")
        self.assertEqual(sub.stdout.read(), 't.a 1\nt.b {"from": "stdin"}\nt.c null\n')
        self.assertEqual(sub.wait(5), 0)

    def test_retain_and_full(self):
        self.ctl("pub", "-r", "cfg", "5")
        frame = json.loads(self.ctl("sub", "-n", "1", "-f", "cfg").stdout)
        self.assertEqual((frame["payload"], frame["retained"]), (5, True))
        self.assertIn("cfg", self.ctl("retained").stdout)

    def test_serve_and_call(self):
        self.background("-S", "shell", "serve", "rev", "rev", wait_for="shell")
        self.assertEqual(json.loads(self.ctl("call", "shell", "rev", '"abc"').stdout), "cba")
        failed = self.ctl("call", "shell", "other", ok=False)
        self.assertEqual((failed.returncode, failed.stdout), (1, ""))
        self.assertIn("no_method", failed.stderr)

    def test_serve_with_a_failing_command(self):
        self.background("-S", "bad", "serve", "x", "false", wait_for="bad")
        self.assertIn("the command failed", self.ctl("call", "bad", "x", ok=False).stderr)

    def test_monitor(self):
        m = self.background("monitor", "-n", "1")
        time.sleep(0.2)
        self.ctl("pub", "t", "7", "-i", "me")
        self.assertRegex(m.stdout.read(), r'publish +me -> t \(0\) \{"type":"publish","topic":"t","payload":7')

    def test_kick_and_inspect(self):
        victim = self.background("-i", "victim", "sub", "x", wait_for="victim")
        self.assertIn("victim", self.ctl("clients").stdout)
        self.ctl("kick", "victim")
        self.assertEqual(victim.wait(5), 1)
        for command in ("services", "topics", "stats", "info", "ping"):
            json.loads(self.ctl(command).stdout)

    def test_mistakes(self):
        for args in ([], ["fly"], ["pub"], ["sub"], ["call", "x"], ["--timeout", "x", "ping"], ["-d", "sub", "t"], ["-Z"]):
            self.assertEqual(self.ctl(*args, ok=False).returncode, 2, args)
        for args in (["pub", "a.*"], ["pub", "t", "{bad"], ["send", "nobody", "1"], ["kick", "nobody"], ["sub", "a+"]):
            p = self.ctl(*args, ok=False)
            self.assertEqual((p.returncode, bool(p.stderr)), (1, True), args)
        p = subprocess.run([IPCCTL, "-s", "/nonexistent", "ping"], capture_output=True, text=True)
        self.assertIn("No such file", p.stderr)
