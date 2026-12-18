"""Synthetic tests. No network, Azure client or GPU."""
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import admission as gate
import local_queue as queue


def write(f, value):
    f.parent.mkdir(parents=True, exist_ok=True)
    with f.open("x", encoding="utf-8") as handle:
        json.dump(value, handle)


def read(f):
    return json.loads(f.read_bytes())


class Cases(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.owner = self.root / "controller"
        (self.owner / "n1-run").mkdir(parents=True)
        self.slot = "D1-F-violation-01"
        self.now = 1797627633
        self.clock = SimpleNamespace(time=lambda: self.now, time_ns=lambda: self.now * 10**9)
        duration = dict(start=self.now-300, deadline=self.now+1300, expires=self.now+2200)
        write(self.owner / "lease.json", dict(name="gpu", **duration))
        self.peer = {}
        for role, state, config in gate.roots(self.root, self.owner):
            self.peer[role] = state
            cfg = dict(role=role, resource_id="/fixture/" + role, vm_id=role, tags={}, **duration)
            write(config, cfg)
            key = gate.pin(cfg)
            write(state / "ready.json", dict(pin=key, role=role, **duration))
            write(state / "observed.json", dict(pin=key, status="PowerState/running"))
            write(state / "start-request", dict(pin=key))
            if role == "cpu":
                write(state / "witness-ready.json", dict(pin=key, role=role, ready=True))
                write(state / "supervisor/owner.json", dict(cpu=key))
            for k in gate.TIMERS:
                f = state / k
                f.touch()
                os.utime(f, (self.now, self.now))

    def allow(self, phase):
        return gate.check(self.owner, self.slot, phase, net=self.root, clock=self.clock)

    def test_retirement_precedes_reservation(self):
        self.assertTrue(self.allow("preflight"))
        write(self.peer["gpu"] / "retiring.json", {"time": self.now})
        self.now += 14
        with self.assertRaises(gate.Stopped):
            self.allow("reserve")
        self.assertTrue((self.owner / "admissions-closed.json").exists())
        self.assertFalse((self.owner / self.slot).exists())

    def test_second_read_catches_stop(self):
        original = gate.create

        def race(path, value):
            original(path, value)
            if value.get("sample_clear"):
                write(self.peer["cpu"] / "admission.stop", {})

        with patch.object(gate, "create", side_effect=race), self.assertRaises(gate.Stopped):
            self.allow("before-spawn")

    def test_consent_is_not_reusable(self):
        self.assertTrue(self.allow("before-spawn"))
        with self.assertRaises(gate.Stopped):
            self.allow("before-spawn")

    def test_missing_peer(self):
        (self.peer["cpu"] / "ready.json").unlink()
        with self.assertRaises(gate.Stopped):
            self.allow("before-spawn")

    def test_freshness_boundary(self):
        self.now += 90
        with self.assertRaises(gate.Stopped):
            self.allow("before-spawn")

    def test_two_expired_views_and_one_fresh(self):
        dispatched = []
        for i, age in enumerate([92, 80, 1]):
            path = self.root / (str(i) + ".in")
            write(path, {"utc": self.now-age, "op": "view"})
            request = queue.dequeue(path, read, write, self.clock.time)
            reply = path.with_suffix(".out")
            if request is not None:
                dispatched.append(i)
                self.assertFalse(reply.exists())
            else:
                self.assertIs(read(reply)["ok"], False)
                self.assertNotIn("result", read(reply))
        self.assertEqual(dispatched, [2])

    def test_expired_operation_never_runs(self):
        for op in ("arm", "start", "off"):
            f = self.root / (op + ".in")
            write(f, dict(op=op, utc=self.now-100))
            self.assertIsNone(queue.dequeue(f, read, write, self.clock.time))
            self.assertFalse(read(f.with_suffix(".out"))["ok"])

    def test_bad_times(self):
        for value in (None, float("nan"), True, "0", self.now+80):
            self.assertTrue(queue.expired({"utc": value}, self.now))
        self.assertFalse(queue.expired({"utc": self.now-79.9}, self.now))


if __name__ == "__main__":
    unittest.main()
