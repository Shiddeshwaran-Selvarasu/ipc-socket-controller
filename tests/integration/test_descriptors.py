"""Passing file descriptors along with a message."""

import os
import socket

from harness import EOF, BrokerTest


class Descriptors(BrokerTest):
    def pipe(self):
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        return r, w

    def read_all(self, fd):
        with os.fdopen(fd, "rb") as f:
            return f.read()

    def open_in_broker(self):
        return len(os.listdir(f"/proc/{self.process.pid}/fd"))

    def test_passed_to_every_receiver(self):
        a, b, c = self.client("a"), self.client("b", subs=["t"]), self.client("c", subs=["t"])
        before = self.open_in_broker()
        r, w = self.pipe()
        a.send({"type": "publish", "topic": "t", "fds": 1, "payload": "here"}, fds=[w])
        os.close(w)
        for receiver in (b, c):
            frame = receiver.recv()
            self.assertEqual((frame["fds"], frame["payload"], len(receiver.fds)), (1, "here", 1))
            os.write(receiver.fds[0], b"hello")
            os.close(receiver.fds.pop())
        self.assertEqual(os.read(r, 100), b"hellohello")
        self.eventually(lambda: self.open_in_broker() == before)
        self.assertEqual(os.read(r, 100), b"")  # the broker does not hold on to it

    def test_order_among_other_frames(self):
        a, b = self.client("a"), self.client("b", subs=["t"])
        pipes = [os.pipe() for _ in range(20)]
        for i, (r, w) in enumerate(pipes):
            a.send({"topic": "t", "payload": "plain"}, {"topic": "t", "payload": "plain"})
            a.send({"topic": "t", "payload": i, "fds": 1}, fds=[w])
            os.close(w)
        for _ in range(60):
            frame = b.recv()
            if frame["payload"] != "plain":
                os.write(b.fds[0], str(frame["payload"]).encode())
                os.close(b.fds.pop(0))
        self.assertEqual([self.read_all(r) for r, _ in pipes], [str(i).encode() for i in range(20)])

    def test_through_request_and_reply(self):
        a, b = self.client("a"), self.client("b")
        r, w = self.pipe()
        a.send({"type": "request", "id": 1, "target": "b", "method": "m", "fds": 1}, fds=[w])
        request = b.recv()
        b.send({"type": "reply", "id": request["id"], "fds": 1}, fds=[b.fds.pop()])
        self.assertEqual(a.recv()["fds"], 1)
        self.assertEqual(os.fstat(a.fds[0]).st_ino, os.fstat(w).st_ino)
        os.close(w), os.close(a.fds.pop())

    def test_wrong_count_ends_the_connection(self):
        for count in (1, 17, -1, "x"):
            c = self.client()
            c.send({"topic": "t", "fds": count, "id": 1})
            self.assertEqual((c.recv()["type"], c.recv()), ("error", EOF))

    def test_hoarded_descriptors_end_the_connection(self):
        c = self.client()
        before = self.open_in_broker()
        r, w = self.pipe()
        try:
            for _ in range(40):
                c.send({"type": "ping", "id": 1}, fds=[w] * 10)
        except OSError:
            pass
        while c.recv() is not EOF:
            pass
        os.close(w)
        self.eventually(lambda: self.open_in_broker() < before)
        self.assertEqual(os.read(r, 1), b"")

    def test_a_client_that_does_not_fetch_them(self):
        a, b = self.client("a"), self.client("b")
        before = self.open_in_broker()
        with open(os.devnull) as f:
            for _ in range(500):
                a.send({"target": "b", "payload": "x" * 5000, "fds": 16}, fds=[f.fileno()] * 16)
            a.sync()
            self.assertLess(self.open_in_broker() - before, 400)
            self.assertEqual(a.ask({"type": "send", "target": "b", "id": 1, "ack": True, "payload": "x"})["delivered"], 1)
            a.send({"type": "send", "target": "b", "id": 1, "ack": True, "fds": 16}, fds=[f.fileno()] * 16)
            self.assertEqual(a.recv()["dropped"], 1)
        b.drain(0.1)
        while b.fds:
            os.close(b.fds.pop())
        self.eventually(lambda: self.open_in_broker() == before)

    def test_not_for_version_1_or_retained(self):
        a, old = self.client("a"), self.v1("x", "old", ["t"])
        r, w = self.pipe()
        self.assertEqual(self.ask_with_fd(a, w)["dropped"], 1)
        self.assertEqual(self.ask_with_fd(a, w, retain=True)["error"]["code"], "not_retained")
        os.close(w)
        self.assertIsNone(old.recv(0.1))
        self.assertEqual(os.read(r, 1), b"")

    def ask_with_fd(self, c, fd, **fields):
        c.send({"type": "publish", "topic": "t", "id": 1, "ack": True, "fds": 1, "payload": 1, **fields}, fds=[fd])
        return c.recv()

    def test_sockets_too(self):
        a, b = self.client("a"), self.client("b")
        ours, theirs = socket.socketpair()
        a.send({"target": "b", "fds": 1}, fds=[theirs.fileno()])
        theirs.close()
        b.recv()
        with socket.socket(fileno=b.fds.pop()) as peer, ours:
            peer.sendall(b"direct line")
            self.assertEqual(ours.recv(100), b"direct line")
