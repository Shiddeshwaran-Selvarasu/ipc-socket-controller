"""Starts a real broker for each test and talks to it, frame by frame."""

import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN = os.environ.get("IPC_BIN_DIR", os.path.join(ROOT, "build", "bin"))
BROKER = os.path.join(BIN, "ipc_controller")
IPCCTL = os.path.join(BIN, "ipcctl")
sys.path.insert(0, os.path.join(ROOT, "clients", "python"))

EOF = "<EOF>"
# Sanitizer builds are several times slower.
PATIENCE = float(os.environ.get("IPC_TEST_PATIENCE", "1"))


class Raw:
    """A connection that sends exactly what it is told to."""

    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5 * PATIENCE)
        try:
            self.sock.connect(path)
        except OSError:
            self.sock.close()
            raise
        self.buffer = b""
        self.fds = []

    def close(self):
        self.sock.close()

    @staticmethod
    def encode(frame):
        data = frame if isinstance(frame, bytes) else json.dumps(frame).encode()
        return struct.pack("<I", len(data)) + data

    def send(self, *frames, fds=()):
        data = b"".join(self.encode(f) for f in frames)
        if fds:
            sent = socket.send_fds(self.sock, [data], fds)
            data = data[sent:]
        self.sock.sendall(data)

    def recv_bytes(self, timeout=5.0):
        """The next frame as bytes, None on timeout, EOF when closed."""
        deadline = time.monotonic() + timeout * PATIENCE
        while True:
            if len(self.buffer) >= 4:
                (length,) = struct.unpack("<I", self.buffer[:4])
                if len(self.buffer) >= 4 + length:
                    frame = self.buffer[4 : 4 + length]
                    self.buffer = self.buffer[4 + length :]
                    return frame
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            self.sock.settimeout(left)
            try:
                data, fds, _, _ = socket.recv_fds(self.sock, 1 << 20, 64)
            except socket.timeout:
                return None
            except ConnectionResetError:
                return EOF
            self.fds += fds
            if not data:
                return EOF
            self.buffer += data

    def recv(self, timeout=5.0):
        frame = self.recv_bytes(timeout)
        return json.loads(frame) if isinstance(frame, bytes) else frame

    def drain(self, quiet=0.2):
        """Everything that arrives until it has been quiet for a while."""
        frames = []
        while True:
            frame = self.recv(quiet)
            if frame is None or frame is EOF:
                return frames
            frames.append(frame)

    def ask(self, frame):
        """Sends a frame and returns the answer that carries the same id."""
        self.send(frame)
        while True:
            answer = self.recv()
            if answer is None or answer is EOF or answer.get("id") == frame["id"]:
                return answer

    def sync(self):
        """Returns once the broker has handled everything sent so far."""
        answer = self.ask({"type": "ping", "id": "sync"})
        assert answer == {"type": "pong", "id": "sync"}, answer

    def broker(self, method, **args):
        frame = {"type": "request", "id": method, "target": "$broker", "method": method, "timeout_ms": 5000}
        if args:
            frame["payload"] = args
        return self.ask(frame)


class BrokerTest(unittest.TestCase):
    OPTIONS = ()
    STATE = False

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="ipc-test-")
        os.chmod(self.dir, 0o755)
        self.path = os.path.join(self.dir, "s")
        self.state = os.path.join(self.dir, "state")
        self.log = open(os.path.join(self.dir, "log"), "ab+")
        self.process = None
        self.connections = []
        self.start()

    def tearDown(self):
        for c in self.connections:
            c.close()
        status = self.stop()
        self.log.seek(0)
        log = self.log.read().decode(errors="replace")
        self.log.close()
        shutil.rmtree(self.dir)
        self.assertNotIn("Sanitizer", log, log)
        self.assertNotIn("runtime error", log, log)
        self.assertNotIn("(null)", log, log)
        self.assertIn(status, (0, None), log)

    def command(self, *options):
        state = ["--state-dir", self.state] if self.STATE else []
        extra = [arg for option in (*self.OPTIONS, *options) for arg in ("-o", option)]
        return [BROKER, "--socket", self.path, "--log-level", "debug", *state, *extra]

    def start(self, *options, **popen):
        self.process = subprocess.Popen(self.command(*options), stderr=self.log, **popen)
        deadline = time.monotonic() + 10 * PATIENCE
        while time.monotonic() < deadline:
            try:
                Raw(self.path).close()
                return
            except OSError:
                if self.process.poll() is not None:
                    break
                time.sleep(0.005)
        self.fail("the broker did not start")

    def stop(self, signo=signal.SIGTERM):
        """Returns the exit status, or None when it was not running."""
        if not self.process or self.process.poll() is not None:
            return None
        self.process.send_signal(signo)
        return self.process.wait(10 * PATIENCE)

    def crash(self):
        self.process.kill()
        self.process.wait()

    def connect(self):
        c = Raw(self.path)
        self.connections.append(c)
        return c

    def client(self, instance=None, service=None, subs=None, ok=True, **fields):
        """A version 2 client that has said hello. Its answer is in .hello"""
        c = self.connect()
        hello = {"type": "hello", "protocol": 2, **fields}
        if instance is not None:
            hello["instance"] = instance
        if service is not None:
            hello["service"] = service
        if subs is not None:
            hello["subscriptions"] = subs
        c.send(hello)
        c.hello = c.recv()
        if ok:
            self.assertEqual(c.hello.get("status"), "ok", c.hello)
        return c

    def v1(self, service="", instance="", subs=()):
        c = self.connect()
        c.send({"type": "hello", "service": service, "instance": instance, "subscriptions": list(subs)})
        c.hello = c.recv()
        return c

    def eventually(self, check, timeout=5.0):
        deadline = time.monotonic() + timeout * PATIENCE
        while not check():
            self.assertLess(time.monotonic(), deadline, "condition did not become true")
            time.sleep(0.01)
