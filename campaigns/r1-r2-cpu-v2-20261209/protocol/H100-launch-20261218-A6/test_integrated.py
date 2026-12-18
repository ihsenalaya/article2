"""Local subprocess tests. The simulated owner cannot contact Azure."""
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
sys.path.insert(0,str(Path(__file__).resolve().parent))
import integrated as m

class MockOwner:
    def __init__(self,d,fail=""):
        self.d=d
        self.fail=fail
        self.calls=[]
    def invoke(self,stage):
        self.calls.append(stage)
        if stage==self.fail:raise RuntimeError("simulated failure")
    def preflight(self):self.invoke("verify")
    def start_and_confirm(self):self.invoke("owner")
    def guard(self,stage):self.invoke("time-"+stage)
    def step(self,stage):
        self.invoke(stage)
        m.run_step(self.d,self.d,stage)
    def results(self):self.invoke("result")
    def stop_and_verify(self):self.invoke("off")

class Orchestration(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d=Path(tmp.name)
        for worker in set(m.COMMAND.values()):
            (self.d/(worker+".py")).write_text("import sys,os\nprint(sys.argv[1])\n")
    def test_single_process_tree(self):
        a=MockOwner(self.d)
        m.execute(self.d,a)
        stages=[*m.ORDER,'restore','closed']
        self.assertEqual([x for x in a.calls if x in stages],stages)
        self.assertEqual(a.calls[-1],"off")
        self.assertTrue((self.d/"sequence-complete").exists())
        for s in stages:
            self.assertEqual((self.d/("step-"+s+".log")).read_text().strip(),s)
        with self.assertRaisesRegex(RuntimeError,"existing reservation"):m.execute(self.d,a)
        self.assertEqual(a.calls.count("owner"),1)
    def test_refuse_reentry(self):
        for file in ("lease.json","off","stop","step-vllm.reserved"):
            with tempfile.TemporaryDirectory() as t:
                d=Path(t)
                (d/file).touch()
                a=MockOwner(d)
                with self.assertRaises(RuntimeError):m.execute(d,a)
                self.assertEqual(a.calls,[])
    def test_failures(self):
        for stage in ["verify","owner","opened","time-cache","switch","transformers","vllm","result","restore","closed","off"]:
            with self.subTest(stage=stage),tempfile.TemporaryDirectory() as t:
                a=MockOwner(self.d,stage)
                a.step=a.invoke
                with self.assertRaises(RuntimeError):m.execute(t,a)
                if stage=="verify":self.assertEqual(a.calls,["verify"])
                else:self.assertEqual(a.calls[-1],"off")
                if stage in ("switch","transformers","vllm","result","restore"):
                    self.assertEqual(a.calls[-3:],["restore","closed","off"])
                if stage in ("switch","transformers"):self.assertNotIn("vllm",a.calls)
                self.assertFalse((Path(t)/"sequence-complete").exists())
    def test_real_child_exit_75(self):
        (self.d/"admit6.py").write_text("raise SystemExit(75)\n")
        a=MockOwner(self.d)
        with self.assertRaises(RuntimeError):m.execute(self.d,a)
        self.assertEqual(json.loads((self.d/"step-transformers.rc").read_text()),75)
        self.assertNotIn("vllm",a.calls)
        self.assertEqual(a.calls[-3:],["restore","closed","off"])
    def test_status_only(self):
        obj=dict(kind="Deployment",apiVersion="apps/v1",metadata=dict(namespace="test",name="operator",
                 generation=10,uid="one",resourceVersion="100"),spec=dict(replicas=1))
        live=deepcopy(obj)
        live["status"]={"readyReplicas":1}
        live["metadata"]["resourceVersion"]="110"
        patch=[dict(op="test",path="/metadata/uid",value="one"),dict(op="test",path="/metadata/resourceVersion",value="100")]
        self.assertEqual(m.refreshed_patch(obj,live,patch)[1]["value"],"110")
        self.assertEqual(patch[1]["value"],"100")
        for field in [dict(uid="other"),dict(name="other"),dict(generation=11),dict(deletionTimestamp="now")]:
            with self.assertRaises(RuntimeError):
                m.refreshed_patch(obj,dict(live,metadata=dict(live["metadata"],**field)),patch)
        with self.assertRaises(RuntimeError):m.refreshed_patch(obj,dict(live,spec={}),patch)
        with self.assertRaises(RuntimeError):m.refreshed_patch(obj,live,patch[1:])

if __name__=="__main__":unittest.main(verbosity=2)
