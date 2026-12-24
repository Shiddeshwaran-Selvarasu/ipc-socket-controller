"""Starting, stopping, signals and the service manager."""

import os
import signal
import socket
import subprocess
import time

from harness import BROKER, EOF, BrokerTest, Raw


class Lifecycle(BrokerTest):
    def run_broker(self, *args, **kwargs):
        return subprocess.run([BROKER, *args], capture_output=True, text=True, timeout=30, **kwargs)

    def test_stop_says_goodbye_and_cleans_up(self):
        for signo in (signal.SIGTERM, signal.SIGINT):
            new, old = self.client("n"), self.v1("x", "o")
            self.assertEqual(self.stop(signo), 0)
            self.assertEqual((new.recv(), new.recv()), ({"type": "bye", "reason": "the broker is stopping"}, EOF))
            self.assertEqual(old.recv(), EOF)
            self.assertEqual([f for f in os.listdir(self.dir) if f != "log"], [])
            self.start()

    def test_stop_delivers_what_is_queued(self):
        a, b = self.client("a"), self.client("b", subs=["t"])
        for i in range(100):
            a.send({"topic": "t", "payload": [i, "x" * 10000]})
        a.sync()
        self.process.send_signal(signal.SIGTERM)
        self.assertEqual([f["payload"][0] for f in b.drain() if "payload" in f], list(range(100)))
        self.assertEqual(self.process.wait(10), 0)

    def test_stop_does_not_wait_forever(self):
        a = self.client("a")
        self.client("b", subs=["t"])
        for i in range(100):
            a.send({"topic": "t", "payload": "x" * 10000})
        a.sync()
        started = time.monotonic()
        self.assertEqual(self.stop(), 0)
        self.assertLess(time.monotonic() - started, 3)

    def test_signal_during_startup(self):
        for delay in range(0, 20, 2):
            p = subprocess.Popen([BROKER, "-s", self.path + "early"], stderr=self.log)
            time.sleep(delay / 1000)
            p.terminate()
            # Before main() runs there is nothing to clean up, after that it is.
            self.assertIn(p.wait(10), (0, -signal.SIGTERM))
            self.assertEqual([f for f in os.listdir(self.dir) if "early" in f], [])

    def test_lock_is_not_a_link_to_somewhere_else(self):
        target = os.path.join(self.dir, "target")
        os.symlink(target, self.path + "2.lock")
        p = subprocess.run([BROKER, "-s", self.path + "2"], capture_output=True, text=True, timeout=30)
        self.assertEqual((p.returncode, os.path.exists(target)), (1, False), p.stderr)

    def test_second_broker_gives_up(self):
        a = self.client("a")
        self.assertEqual(self.run_broker("-s", self.path).returncode, 1)
        a.sync()
        self.assertTrue(os.path.exists(self.path))

    def test_stale_socket_is_replaced(self):
        self.crash()
        self.assertTrue(os.path.exists(self.path))
        self.start()
        self.client("a").sync()

    def test_will_not_replace_other_files(self):
        path = os.path.join(self.dir, "precious")
        with open(path, "w") as f:
            f.write("data")
        self.assertEqual(self.run_broker("-s", path).returncode, 1)
        with open(path) as f:
            self.assertEqual(f.read(), "data")

    def test_command_line(self):
        self.assertIn("2.", self.run_broker("--version").stdout)
        self.assertIn("Usage", self.run_broker("--help").stdout)
        for bad in (["--nonsense"], ["extra"], ["-o", "nonsense=1"], ["-o", "max_clients=0"], ["-o", "max_message_size=1x"],
                    ["-o", "allow"], ["-o", "allow user:no-such-user * *"], ["-o", "allow * fly *"], ["-o", "socket="],
                    ["-l", "loud"], ["-c", "/nonexistent"], ["-o", "socket_mode=999"]):
            result = self.run_broker("--check", *bad)
            self.assertEqual(result.returncode, 2, bad)
            self.assertTrue(result.stderr, bad)
        sample = os.path.join(os.path.dirname(__file__), "..", "..", "config", "ipc_controller.conf")
        self.assertEqual(self.run_broker("--check", "-c", sample).returncode, 0)
        self.assertEqual(self.run_broker("-s", "/" + "x" * 200).returncode, 1)
        self.assertEqual(self.run_broker("-s", "/nonexistent/s").returncode, 1)

    def test_socket_activation(self):
        path = os.path.join(self.dir, "activated")
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(path)
            listener.listen()
            early = Raw(path)  # connects before the broker even runs
            early.send({"type": "hello", "protocol": 2, "instance": "early"})
            script = f'exec 3<&{listener.fileno()}; LISTEN_FDS=1 LISTEN_PID=$$ exec "{BROKER}" -l debug'
            p = subprocess.Popen(["bash", "-c", script], pass_fds=[listener.fileno()], stderr=self.log)
            self.assertEqual(early.recv()["instance"], "early")
            p.terminate()
            self.assertEqual(p.wait(10), 0)
            self.assertTrue(os.path.exists(path))  # belongs to the service manager
            early.close()
        self.assertEqual(subprocess.run(["bash", "-c", f'LISTEN_FDS=1 LISTEN_PID=$$ exec "{BROKER}" 3</dev/null'],
                                        stderr=self.log).returncode, 1)

    def test_readiness_and_watchdog(self):
        for name in (os.path.join(self.dir, "notify"), "\0ipc-test-notify-%d" % os.getpid()):
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as manager:
                manager.bind(name)
                manager.settimeout(5)
                env = {**os.environ, "NOTIFY_SOCKET": name.replace("\0", "@"), "WATCHDOG_USEC": "100000"}
                p = subprocess.Popen([BROKER, "-s", self.path + "n"], env=env, stderr=self.log)
                states = [manager.recv(100) for _ in range(5)]
                self.assertIn(b"READY=1", states)
                self.assertGreaterEqual(states.count(b"WATCHDOG=1"), 3)
                p.terminate()
                while manager.recv(100) != b"STOPPING=1":
                    pass
                self.assertEqual(p.wait(10), 0)
