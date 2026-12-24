"""Access rules, identities and what a client must not be able to fake."""

import json
import os
import signal
import subprocess
import sys
import unittest

from harness import ROOT, BrokerTest

NOBODY = 65534
root_only = unittest.skipUnless(os.getuid() == 0, "needs root to become another user")

# Runs as another user: says hello, sends frames, prints what comes back.
OTHER_USER = """
import json, os, sys
sys.path.insert(0, sys.argv[1])
os.setgroups(json.loads(sys.argv[4])); os.setgid(%d); os.setuid(%d)
from harness import Raw
c = Raw(sys.argv[2])
for frame in json.loads(sys.argv[3]):
    c.send(frame)
    print(json.dumps(c.recv(1)), flush=True)
""" % (NOBODY, NOBODY)


class Security(BrokerTest):
    OPTIONS = ("socket_mode=0666",)

    def as_nobody(self, *frames, groups=(), hello=None):
        frames = [{"type": "hello", "protocol": 2, **(hello or {})}, *frames]
        out = subprocess.run([sys.executable, "-c", OTHER_USER, os.path.join(ROOT, "tests", "integration"), self.path,
                              json.dumps(frames), json.dumps(list(groups))], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        return [json.loads(line) for line in out.stdout.splitlines()]


class Defaults(Security):
    def test_sender_cannot_be_forged(self):
        a, b = self.client("a"), self.client("b", subs=["t"])
        a.send(b'{"topic":"t","from":"admin"}')
        self.assertEqual(b.recv()["from"], "a")
        a.send(b'{"topic":"t","\\u0066rom":"admin"}')  # the same key to a JSON parser
        self.assertEqual(a.recv()["error"]["code"], "bad_request")
        a.send(b'{"topic":"t","from":"a","from":"admin"}')
        self.assertEqual(a.recv()["error"]["code"], "bad_request")
        a.send(b'{"topic":"t","retained":true,"redelivered":true,"seq":9}')
        self.assertEqual(b.recv(), {"topic": "t", "from": "a", "type": "publish"})

    def test_reserved_names(self):
        for hello in ({"instance": "$broker"}, {"service": "$broker"}, {"instance": 5}, {"instance": "a\"b"}, {"service": "x" * 128}):
            self.assertEqual(self.client(ok=False, **hello).hello["status"], "error", hello)

    @root_only
    def test_kernel_provides_the_identity(self):
        w = self.client("w", subs=["$sys.clients.joined"])
        self.as_nobody(hello={"instance": "n", "uid": 0})
        self.assertEqual(w.recv()["payload"]["uid"], NOBODY)

    @root_only
    def test_administration_is_for_root(self):
        ask = lambda m, **p: {"type": "request", "id": 1, "target": "$broker", "method": m, "payload": p}
        self.client("victim")
        answers = self.as_nobody(ask("kick", instance="victim"), ask("monitor"), ask("forget", instance="victim"), ask("ping"))
        self.assertEqual([a.get("error", {}).get("code") for a in answers[1:]], ["denied", "denied", "denied", None])
        admin = self.client("admin")
        self.assertEqual(admin.broker("kick", instance="victim")["status"], "ok")
        self.assertEqual(self.as_nobody(hello={"overflow": "block"})[0]["reason"], "not allowed to block senders")

    @root_only
    def test_durable_name_belongs_to_its_user(self):
        c = self.client("d", durable=True)
        c.close()
        self.eventually(lambda: self.as_nobody(hello={"instance": "d", "durable": True})[0]["reason"] == "instance name belongs to another user")
        self.assertEqual(self.as_nobody(hello={"instance": "d"})[0]["status"], "error")


class Rules(Security):
    def start(self, *options, **popen):
        rules = os.path.join(self.dir, "conf")
        with open(rules, "w") as f:
            f.write("""
allow  user:0             admin              stats
deny   *                  admin              monitor
allow  user:0             connect            motor
deny   *                  connect            motor
allow  service:control    send,call          motor
deny   *                  send,call          motor
allow  group:4242         subscribe          secret.#
deny   *                  subscribe          secret.#
deny   service:reader     publish            *
deny   service:reader     call               $broker
""")
        self.OPTIONS = (*type(self).OPTIONS,)
        self.config = rules
        super().start(*options, **popen)

    def command(self, *options):
        return [*super().command(*options), "--config", self.config]

    def test_send_and_call(self):
        motor, control, other = self.client("m1", service="motor"), self.client("c", service="control"), self.client("o", service="other")
        for target in ("motor", "m1"):  # the instance name is no way around
            self.assertEqual(control.ask({"type": "send", "id": 1, "ack": True, "target": target})["status"], "ok")
            self.assertEqual(other.ask({"type": "send", "id": 1, "ack": True, "target": target})["error"]["code"], "denied")
            self.assertEqual(other.ask({"type": "request", "id": 1, "target": target, "method": "stop"})["error"]["code"], "denied")
        self.assertEqual(len(motor.drain(0.1)), 2)

    def test_wildcards_do_not_reveal_secret_topics(self):
        a, b = self.client("a"), self.client("b", subs=["#", "secret.+"])
        a.send({"topic": "secret.key", "retain": True, "payload": 1}, {"topic": "open", "payload": 2})
        self.assertEqual([f["topic"] for f in b.drain(0.1)], ["open"])
        self.assertEqual(self.client("c", subs=["#"]).drain(0.1), [])
        self.assertEqual(b.ask({"type": "subscribe", "id": 1, "subscriptions": ["secret.key"]})["error"]["code"], "denied")

    def test_publish(self):
        r = self.client("r", service="reader")
        self.assertEqual(r.ask({"type": "publish", "id": 1, "topic": "t"})["error"]["code"], "denied")
        self.assertEqual(r.broker("topics")["error"]["code"], "denied")
        self.assertEqual(self.client("w").broker("topics")["status"], "ok")

    def test_rules_beat_the_admin_default(self):
        self.assertEqual(self.client().broker("monitor")["error"]["code"], "denied")

    @root_only
    def test_user_and_group(self):
        self.assertEqual(self.as_nobody(hello={"service": "motor"})[0]["reason"], "not allowed to connect under this name")
        subscribe = {"type": "subscribe", "id": 1, "subscriptions": ["secret.key"]}
        self.assertEqual(self.as_nobody(subscribe)[1]["error"]["code"], "denied")
        self.assertEqual(self.as_nobody(subscribe, groups=[4242])[1]["status"], "ok")

    def test_reload(self):

        a, b = self.client("a"), self.client("b", subs=["#"])
        a.send({"topic": "secret.x"})
        self.assertIsNone(b.recv(0.1))
        with open(self.config, "w") as f:
            f.write("allow * * *\n")
        self.process.send_signal(signal.SIGHUP)
        self.eventually(lambda: a.ask({"type": "publish", "id": 1, "ack": True, "topic": "secret.x"})["delivered"] == 1)
        with open(self.config, "w") as f:
            f.write("nonsense\n")
        self.process.send_signal(signal.SIGHUP)
        a.sync()
        self.assertEqual(a.ask({"type": "publish", "id": 1, "ack": True, "topic": "secret.x"})["delivered"], 1)


class DefaultDeny(Security):
    OPTIONS = ("socket_mode=0666", "acl_default=deny", "allow * connect *", "allow * publish,subscribe pub.#")

    def test_only_what_is_allowed(self):
        a, b = self.client("a"), self.client("b", subs=["pub.x", "+"])
        a.send({"topic": "pub.x"})
        self.assertEqual(b.recv()["topic"], "pub.x")
        self.assertEqual(a.ask({"type": "publish", "id": 1, "topic": "t"})["error"]["code"], "denied")
        self.assertEqual(a.ask({"type": "send", "id": 1, "ack": True, "target": "b"})["error"]["code"], "denied")
        self.assertEqual(a.broker("clients")["error"]["code"], "denied")


class Names(Security):
    OPTIONS = ("socket_mode=0666", "acl_default=deny", "allow user:0 * *", "allow * connect viewer")

    @root_only
    def test_one_name_does_not_cover_for_the_other(self):
        reason = lambda **hello: self.as_nobody(hello=hello)[0].get("reason")
        self.assertIsNone(reason(service="viewer"))
        self.assertIsNone(reason(service="viewer", instance="viewer"))
        # Messages to "motor" would otherwise end up with whoever calls itself that.
        for hello in ({"service": "viewer", "instance": "motor"}, {"service": "motor", "instance": "viewer"}, {"instance": "motor"}, {}):
            self.assertEqual(reason(**hello), "not allowed to connect under this name", hello)


class AfterRestart(Security):
    OPTIONS = ("socket_mode=0666", "allow group:0 subscribe secret.#", "allow group:4242 subscribe club.#",
               "deny * subscribe secret.#", "deny * subscribe club.#")
    STATE = True

    @root_only
    def test_groups_are_remembered(self):
        hello = {"instance": "d", "durable": True, "subscriptions": ["#"]}
        self.assertEqual(self.as_nobody(hello=hello, groups=[4242])[0]["status"], "ok")
        self.stop()
        self.start()
        a = self.client("a")
        for topic in ("secret.x", "club.x", "open.x"):
            a.send({"topic": topic})
        a.sync()
        ping = {"type": "ping", "id": 0}
        answers = self.as_nobody(ping, ping, ping, hello={"instance": "d", "durable": True}, groups=[4242])
        self.assertEqual([f.get("topic") for f in answers[1:]], ["club.x", "open.x", None])


class PerUser(Security):
    OPTIONS = ("socket_mode=0666", "max_clients_per_user=1")

    @root_only
    def test_root_is_exempt(self):
        self.client(), self.client()
        self.assertEqual(self.as_nobody()[0]["status"], "ok")


class SocketMode(BrokerTest):
    OPTIONS = ("socket_mode=0640",)

    def test_mode(self):
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o640)
