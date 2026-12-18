"""One local transaction through the staged service, original mock workload and gate."""
from pathlib import Path
import tempfile,sys,json,unittest,hashlib
import stage_network
from kbs import observer
here=Path(__file__).resolve().parent
proto=here.parent
d1="E10-live-20261218-D1"
c2="E10-vtpm-20261218-C2"
def local_only(ev,args):
    if ev.startswith("socket.") or ev in ("subprocess.Popen","os.system"):
        raise ValueError("offline only")
sys.addaudithook(local_only)
with tempfile.TemporaryDirectory() as tmp:
    out=Path(tmp)
    for name in [d1,c2,"E10-local-20261218-C1","H100-R3-20261217",
                 "H100-activation-20261218-A4","H100-launch-20261218-A9"]:
        for f in (proto/name).rglob("*.py"):
            g=out/f.relative_to(proto)
            g.parent.mkdir(parents=True,exist_ok=True)
            data=f.read_bytes()
            if g==out/c2/'broker.py':
                data=observer.instrument(data.decode()).encode()
            if g==out/d1/'app/variants/integration/continuation.py':
                data=stage_network.stage(data.decode()).encode()
            g.write_bytes(data)
    spec=Path("H100-R3-20261217/inputs.json")
    (out/spec).write_bytes((proto/spec).read_bytes())
    sys.path.insert(0,str(out/d1/'app/variants/integration'))
    import test_integration as original
    assert original.sim.native_broker._observe_fourth is observer
    class Trial(original.Joint):
        def setup_cycle(self,variant):
            super().setup_cycle(variant)
            # Original fixture stubs verification. Drive the real decoder with
            # synthetic stdout rather than claiming native cryptography.
            n=original.sim.native_broker
            def decode(*args):
                v=dict(valid=True,authorized_and_compliant=self.h.report["authorized_and_compliant"],
                    checks=[dict(name="signature",passed=True),dict(name="observation-completeness",passed=True)])
                return n.decode(original.SimpleNamespace(stdout=json.dumps(v).encode(),returncode=0))
            n.live_verdict.side_effect=decode
        def test_grant(self):
            self.setup_cycle("violation")
            acquire=self.c.live.acquire
            def conforming(*args):
                self.negative=False
                return acquire(*args)
            self.c.live.acquire=conforming
            result=self.invoke()
            notes=json.loads((self.c.root/'decision-observations-04').read_bytes())
            self.assertEqual([x['event'] for x in notes],['snapshot','native','assess','snapshot'])
            self.assertEqual(result['broker'],'unexpected_grant')
            self.assertTrue(json.loads((self.c.root/'reply-04').read_bytes())['reply']['delivered'])
            receipt=json.loads((self.c.root/'batch-04').read_bytes())['data']
            self.assertTrue(receipt['broker_delivered'])
            self.assertFalse(receipt['payload_received'])
            self.assertFalse(receipt['decrypted'])
            self.assertEqual(len(self.consumed),30)
        def test_staged(self):
            self.test_gate_network_and_review()
            notes=json.loads((self.c.root/'decision-observations-04').read_bytes())
            self.assertEqual([x['event'] for x in notes],['snapshot','native','assess'])
            self.assertTrue(notes[-1]['active'])
            self.assertIsNone(observer._scope.get())
            self.assertEqual(notes[-1]['request_sha256'],observer.digest(json.loads((self.c.root/'reply-04').read_bytes())['request']))
    suite=unittest.TestSuite(Trial(name) for name in ['test_grant','test_staged','test_stale_review_and_receipt','test_no_positive_listener_no_attempt'])
    rc=unittest.TextTestRunner(verbosity=2).run(suite)
    if not rc.wasSuccessful(): raise SystemExit(1)
