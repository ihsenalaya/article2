"""Offline simulation and descriptive regression on A7. No cloud API."""
import hashlib
import json
from pathlib import Path
import tempfile
import sys
import time
import unittest
from unittest.mock import patch
from copy import deepcopy
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import assemble8,fence,retirement
from guard6 import close_reports

class Boundary(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.w=Path(tmp.name)
        self.uid="1"*36
        self.area=self.w/"archive"/self.uid
        self.area.mkdir(parents=True)
        self.save(self.w/"pod-record",dict(uid=self.uid))
        self.save(self.w/"observation",dict(Boot="boot"))
        self.save(self.w/"result",dict(engine="vllm",test=True))
        self.rows=[]
        self.tips=[]
        for i in range(1,6):
            auth="authorized" if i<=3 else "revoked"
            status=dict(podUID=self.uid,cgroupID="7",policyGeneration=2,trustBinding="binding",
                authorizationState=auth,conformance="conform",monitorEpoch="epoch",evidenceSequence=i,
                decisionHash="D",policyHash="P",agentIntegrity=dict(digestVerified=True,imageDigest="hash"),
                evidenceMode="real",signature=dict(issuedAt=100+i,payloadDigest=str(i)),lastHeartbeat=100+i)
            obj=dict(status=status,metadata=dict(uid="report"))
            self.tips.append(obj)
            f=self.area/("%020d.published.json"%i)
            self.save(f,obj)
            sha=retirement.sha(f.read_bytes())
            self.rows.append(dict(sequence=i,valid=True,compliant=i<=3,verified_live=i<=3,
                          authorization=auth,conformance="conform",sha256=sha))
            if i<=3:self.save(self.area/("%020d.verified"%i),dict(raw=sha,valid=True,authorized_and_compliant=True))
    @staticmethod
    def save(p,obj):
        p.write_text(json.dumps(obj))
    def mark(self,seq=(1,3),high=2,ttl=12,boot="boot",when=102500000000,valid=True):
        stream=iter(seq)
        def ssh(script,timeout):
            self.assertIn(self.uid,script)
            return json.dumps(dict(boot=boot,high=high,utc=when))
        def api(cmd):
            self.assertIn("get runtimeplacementevidences",cmd)
            return json.dumps(dict(items=[self.tips[next(stream)-1]]))
        def drain(w,ssh,exe,tip,epoch):
            n=tip['status']['evidenceSequence']
            return dict(uid=self.uid,count=n,leaf=7,generation=2,binding_hash="binding",decision_hash="D",
                        policy_hash="P",agent="hash",digest=str(n),valid=valid,authorized_and_compliant=True)
        # Clock readings for deterministic simulated I/O, including sub-tick Windows test runs.
        samples=iter(range(1_000_000_000,20_000_000_000,100_000_000))
        with patch.object(fence.time,"monotonic_ns",side_effect=lambda:next(samples)):
            fence.mark(self.w,"epoch",1,time.time()+ttl,ssh,api,drain,None,self.save)
        return json.loads((self.w/"result-boundary.json").read_bytes())
    def test_two_revocations_after_cut(self):
        cut=self.mark()
        self.assertEqual(cut["sequence"],3)
        self.assertEqual(retirement.verify_files(self.w,self.rows),dict(through=3,after=2,revoked=2))
        for end in (3,4,5):retirement.validate(self.rows[:end],cut)
    def test_prepared_report_skipped(self):
        self.assertEqual(self.mark(seq=(1,2,3))["sequence"],3)
    def test_equal_second_skipped(self):
        self.assertEqual(self.mark(seq=(1,2,3),high=1,when=102000000000)["sequence"],3)
    def test_reject_early_revocation(self):
        for kwargs in (dict(seq=(1,4)),dict(seq=(4,5)),dict(boot="next"),dict(ttl=1),dict(valid=False)):
            with self.assertRaises(ValueError):self.mark(**kwargs)
        self.assertFalse((self.w/'result-boundary.json').exists())
    def test_reject_bad_history(self):
        cut=self.mark()
        for idx,key,val in [(0,'authorization','revoked'),(2,'compliant',False),(4,'authorization','authorized'),
                           (4,'valid',False),(4,'conformance','violation'),(2,'verified_live',False),(2,'sequence',2)]:
            bad=deepcopy(self.rows)
            bad[idx][key]=val
            with self.assertRaises(ValueError):retirement.validate(bad,cut)
        with self.assertRaises(ValueError):retirement.validate(self.rows[:2],cut)
    def test_no_reauthorization(self):
        cut=self.mark()
        bad=deepcopy(self.rows)
        bad[-1].update(authorization='authorized',compliant=True)
        with self.assertRaises(ValueError):retirement.validate(bad,cut)
    def test_reject_stale_or_substituted_result(self):
        with self.assertRaises(FileNotFoundError):retirement.verify_files(self.w,self.rows)
        cut=self.mark()
        for bad in (dict(cut,high_water=3),dict(cut,verified_ns=cut['limit_ns']),dict(cut,report_sha256='wrong')):
            with self.assertRaises(ValueError):retirement.validate(self.rows,bad)
        self.save(self.w/'result',dict(other=True))
        with self.assertRaises(ValueError):retirement.verify_files(self.w,self.rows)
    def test_reject_loss_and_identity_drift(self):
        cut=self.mark()
        for v in (dict(eventsDroppedSinceLastEvidence=1),dict(lossUnknown=True),dict(policyHash="Q"),
                  dict(podUID="other"),dict(cgroupID="2"),dict(monitorEpoch="other"),dict(policyGeneration=4)):
            bad=deepcopy(self.tips)
            bad[0]["status"].update(v)
            with self.assertRaises(ValueError):retirement.identity(bad,cut)
    def test_a7_hold_stays_closed(self):
        rows=json.loads((HERE.parents[1]/"experiments"/"HCPU"/assemble8.A7.name/"events.json").read_bytes())['rows']
        ref,=[r for r in rows if r['engine']=='transformers']
        self.assertEqual(ref['command_status'],1)
        with self.assertRaisesRegex(ValueError,'loss of authorization'):close_reports(ref['reports'])
        self.assertNotIn('result-boundary.json',ref['commitments'])
        self.assertNotIn('vllm',[r['engine'] for r in rows])
    def test_build(self):
        path=self.w/'new'
        self.assertEqual(assemble8.build(path),assemble8.build(self.w/'again'))
        script=(path/'admit6.py').read_text()
        self.assertLess(script.index("g.validate_result("),script.index("fence.mark("))
        self.assertIn("retirement.verify_files(w,rows)",script)
        self.assertIn("retirement.verify_files",(path/'linux_sequence.py').read_text())
        self.assertNotIn('g.close_reports(',script)
        self.assertIn('enable_flashinfer_autotune=False',(path/'verified/H100-R3-20261217/h0.py').read_text())
if __name__=="__main__":unittest.main(verbosity=2)
