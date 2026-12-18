"""Local D1 broker crossed with the generated denial-only guest. No real workloads."""
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parents[1]/"gate")]
import test_negative as app
import negative_channel
import e10_workload as w

class JointTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.TestNegative.setUpClass()
        cls.addClassCleanup(app.TestNegative.doClassCleanups)
        global gate
        import test_gate as gate
        gate.TestGate.setUpClass()

    def run_case(self,variant):
        sim=gate.TestGate()
        self.addCleanup(sim.doCleanups)
        with tempfile.TemporaryDirectory(dir=HERE) as tmp, patch.object(tempfile,"tempdir",tmp):
            sim.setUp()
            state=app.TestNegative()
            state.signer=sim.signer
            state.key=sim.key
            with patch.object(app.secrets,"token_hex",return_value=sim.sid):
                state.open(variant)
            a=sim.a
            a.sh=sim.transport
            a.path="/private/fixture"
            (sim.w/"bin").mkdir()
            (sim.w/"bin/verify-evidence").write_bytes(b"fixture")
            def verdict(*args):
                return dict(valid=True,authorized_and_compliant=sim.report["authorized_and_compliant"],
                            signature_verified=True,failed=[])
            with patch.dict(os.environ,RG_E10_CACHE="fixture"), \
                 patch.object(gate.service,"preflight",return_value=dict(fixture=True)), \
                 patch.object(gate.service,"_load",return_value=sim.docs), \
                 patch.object(gate.c2,"PIN",gate.sha(b"fixture")), \
                 patch.object(gate.native_broker,"live_verdict",side_effect=verdict):
                svc=gate.service.Service(a,sim.gate,sim.w,sim.sid)
                try:
                    svc.refresh()
                    for i in range(1,4):
                        if i>1:
                            sim.tip(i)
                        q,reply,box=svc.release("guard",i,state.h)
                        row=state.h.deliver(q,reply,box)
                        self.assertTrue(row["decrypted"])
                    self.assertEqual(state.calls,30)
                    state.h.seal()
                    state.retire()
                    if variant=="violation":
                        state.witness(PermissionError(1,"EPERM"))
                        sim.tip(4,True)
                    else:
                        sim.tip(4)
                        sim.current=[]
                        sim.gate.confirm_withdrawal()
                        state.h.withdrawal(state.decision,dict(uid=state.decision,absent=True,
                            resourceVersion="fake-17",request_ns=1,confirmed_ns=2))
                    q,reply,box=svc.release("guard",4,state.h)
                    self.assertFalse(reply["delivered"])
                    self.assertNotIn("wrapped",reply)
                    denial=state.h.deliver(q,reply,box)
                    self.assertEqual(negative_channel.classification(variant,denial),
                                     "T.violation" if variant=="violation" else "D.revoked")
                    self.assertFalse(denial["decrypted"])
                    self.assertEqual(state.calls,30)
                    state.h.close()
                    state.h.confirm_result(state.sentinel)
                finally:
                    svc.close()
                    sim.doCleanups()

    def test_signed_report_violation(self):
        self.run_case("violation")

    def test_confirmed_revocation(self):
        self.run_case("revoke")

if __name__=="__main__":
    unittest.main(verbosity=2)
