"""Exercise the actual staged D1 fourth transaction using local doubles."""
import ast
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
import time
from stage_network import stage
from kbs import observer

HERE = Path(__file__).resolve().parent
PROTO = HERE.parent
SOURCE = (PROTO/"E10-live-20261218-D1/app/variants/integration/continuation.py").read_text()
DRAFT = stage(SOURCE)


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


class TestTransaction(unittest.TestCase):
    def setUp(self):
        self.rows = {}
        self.calls = []
        self.failure = ""
        self.decrypted = False
        def release(arm, n, channel):
            self.assertIs(channel, self.ch)
            self.calls.append((arm,n))
            observer._observe(lambda: {"event": "snapshot"})
            if self.failure.startswith("release"):
                raise RuntimeError("release exception")
            observer._observe(lambda: {"event": "assess", "decision_time_s": 123})
            return {}, {}, None
        def deliver(*args):
            self.assertIsNone(observer._scope.get())
            self.assertIn("reply-04", self.rows)
            self.assertNotIn("decision-observations-04", self.rows)
            if self.failure == "deliver":
                raise RuntimeError("ack exception")
            return dict(decrypted=self.decrypted)
        self.ch = SimpleNamespace(variant="violation", plan=dict(deadline=time.time()+50,
            witness=dict(ipv4="10.77.42.8", port=32181, marker="a")),
            after_fence=lambda r:{}, witness=lambda:{}, deliver=deliver,
            confirm_result=lambda r:None, close=lambda:{}, expected={})
        def acquire(*args):
            self.cycle.live.seq += 1
            return dict(valid=True, authorized_and_compliant=self.cycle.live.seq==1)
        self.cycle = SimpleNamespace(tip=0, channel=self.ch,
            live=SimpleNamespace(acquire=acquire, seq=0, attested=time.time(),
                read_tip=lambda:{}, live=lambda:dict(active=True)),
            a=SimpleNamespace(check_guard=lambda:None),
            broker=SimpleNamespace(release=release, close=lambda:None))
        self.ports = SimpleNamespace(witness_positive=lambda t:dict(marker="b",received=True,
            authenticated=True,address=t["ipv4"],port=t["port"]),witness_finish=lambda *args:{})
        tree = ast.parse(DRAFT)
        tree.body = [f for f in tree.body if isinstance(f,ast.FunctionDef) and f.name=="finish"]
        ctx = dict(need=need, time=time, sys=sys, stage=lambda *args:None,
            negative_channel=SimpleNamespace(classification=lambda *args:"test only"),
            ROWS=[4], corroborate=lambda *args:"fixture")
        exec(compile(tree, "network-finish", "exec"),ctx)
        self.finish = ctx["finish"]

    def invoke(self):
        def save(key, val):
            if key=="decision-observations-04" and self.failure.endswith("disk"):
                raise OSError("disk")
            self.assertNotIn(key,self.rows)
            self.rows[key] = val
        return self.finish(self.cycle,{},dict(Body=dict(Expires=time.time()+60)),0,
                           time.time()+60,self.ports,save)

    def test_denial(self):
        self.assertEqual(self.invoke()["decryptions_after_three"],0)
        self.assertEqual(self.calls,[("guard",4)])
        self.assertEqual(self.rows["decision-observations-04"][-1]["decision_time_s"],123)

    def test_adverse_receipt(self):
        self.decrypted = True
        self.assertEqual(self.invoke()["decryptions_after_three"],1)

    def test_missing_is_unknown(self):
        self.decrypted = None
        self.assertIsNone(self.invoke()["decryptions_after_three"])

    def test_partial(self):
        self.failure = "release"
        with self.assertRaisesRegex(RuntimeError,"release exception"):
            self.invoke()
        self.assertEqual(self.rows["decision-observations-04"],[{"event":"snapshot"}])
        self.assertNotIn("reply-04",self.rows)
        self.assertEqual(len(self.calls),1)
        self.assertIsNone(observer._scope.get())

    def test_delivery(self):
        self.failure = "deliver"
        with self.assertRaisesRegex(RuntimeError,"ack exception"):
            self.invoke()
        self.assertIn("reply-04",self.rows)
        self.assertEqual(len(self.rows["decision-observations-04"]),2)
        self.assertNotIn("batch-04",self.rows)
        self.assertEqual(len(self.calls),1)

    def test_disk(self):
        self.failure = "disk"
        with self.assertRaises(OSError):
            self.invoke()
        self.assertIn("batch-04",self.rows)
        self.assertNotIn("negative-summary",self.rows)
        self.assertEqual(len(self.calls),1)

    def test_both_fail(self):
        self.failure = "release disk"
        with self.assertRaisesRegex(RuntimeError,"release exception") as caught:
            self.invoke()
        self.assertIsInstance(caught.exception.__cause__,OSError)
        self.assertEqual(len(self.calls),1)

    def test_wrong_variant(self):
        self.ch.variant="revoke"
        with self.assertRaisesRegex(ValueError,"network-only"):
            self.invoke()
        self.assertFalse(self.calls)

    def test_source_pin(self):
        with self.assertRaises(ValueError):
            stage(SOURCE+"\n")

if __name__=="__main__":
    unittest.main()
