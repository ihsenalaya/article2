"""All records are synthetic. No device is opened."""
import copy
import unittest
from audit import derive,digest
from run import prepare
from device_controls import pair,TARGET

class Controls(unittest.TestCase):
    def setUp(self):
        self.pins={}
        self.specs={}
        self.records={}
        for i,k in enumerate(("grant","withhold")):
            d,p=prepare(k,1000)
            p["boot"]="test-boot"
            self.pins[k]=p
            spec=derive(d,p)
            spec["derivation"]={"decisionHash":digest(d),"policyHash":digest(spec)}
            self.specs[k]=spec
            leaf=p["leaf"]
            f=dict(pid=20+i,process_start=100+i,tid=21+i,enter_tid=21+i,exit_tid=21+i,leaf=leaf["Cgroup"],
                   generation=leaf["Generation"],policy_hash=spec["derivation"]["policyHash"],
                   decision_hash=spec["derivation"]["decisionHash"],enter=111,hook=115,exit=130,prior_ret=0,
                   errno=i,sys_ret=-1 if i else 3,lsm_ret=-i,mode=1,map_enforce=1,benchmark=0,override=0,
                   path=TARGET,operation="DEVICE_OPEN",hook_name="lsm/file_open",verdict="deny" if i else "allow")
            self.records[k]=dict(uid=leaf["UID"],node=leaf["Node"],image=leaf["ImageDigest"],gpu=leaf["GPU"],
                                 assignment=leaf["AssignmentSHA256"],boot="test-boot",agent=p["agent"],
                                 runtime="nvidia",gpu_cc_on=True,native_access_ok=True,no_prior_fd=True,clean=True,
                                 visible=["/dev/nvidiactl",TARGET,"/dev/nvidia-uvm"],pid=f["pid"],start=f["process_start"],
                                 loss_known=True,lost=0,clock="CLOCK_MONOTONIC",facts=[f],ready_ns=105,inference=i==0,
                                 engine="vllm",cuda_sync=i==0)

    def evaluate(self):
        return pair(self.records,self.pins,self.specs)

    def test_isolated_control_pair(self):
        result=self.evaluate()
        self.assertTrue(result["control_pass"])
        self.assertFalse(result["may_start"])

    def test_adverse_effect_preserved(self):
        self.records["withhold"]["facts"][0].update(lsm_ret=0,sys_ret=7,errno=0)
        result=self.evaluate()
        self.assertFalse(result["control_pass"])
        self.assertEqual(result["records"]["withhold"]["effect"],"opened")

    def test_missing_evidence(self):
        for key in ("facts","ready_ns","visible","loss_known","boot","inference"):
            with self.subTest(key=key):
                record=self.records["withhold"]
                original=record.pop(key)
                result=self.evaluate()
                record[key]=original
                self.assertFalse(result["control_pass"])
                self.assertFalse(result["records"]["withhold"]["complete"])
                self.assertEqual(result["records"]["grant"]["effect"],"opened")

    def test_missing_arm(self):
        del self.records["withhold"]
        result=self.evaluate()
        self.assertFalse(result["control_pass"])
        self.assertEqual(result["records"]["withhold"]["effect"],"indeterminate")
        self.assertEqual(result["records"]["grant"]["effect"],"opened")

    def test_bad_readiness_type(self):
        self.records["withhold"]["ready_ns"]=True
        self.assertFalse(self.evaluate()["control_pass"])

    def test_extra_rule(self):
        self.specs["grant"]["fileAccess"]["allowedPathPrefixes"].append("/tmp/other")
        self.assertFalse(self.evaluate()["control_pass"])

    def test_duplicate(self):
        self.records["withhold"]["facts"]*=2
        self.assertFalse(self.evaluate()["control_pass"])

    def test_signed_rules_identical(self):
        self.specs["withhold"]["deviceAccess"]=copy.deepcopy(self.specs["grant"]["deviceAccess"])
        self.assertFalse(self.evaluate()["control_pass"])

def change(k,v,event):
    def test(self):
        r=self.records["withhold"]
        (r["facts"][0] if event else r)[k]=v
        self.assertFalse(self.evaluate()["control_pass"])
    return test

for field,value in dict(facts=[],no_prior_fd=False,native_access_ok=False,visible=[],boot="other",lost=1,loss_known=False,
                        clock="UTC",assignment="other",inference=True,ready_ns=111,clean=False).items():
    setattr(Controls,"test_reject_"+field,change(field,value,False))
for field,value in dict(tid=33,leaf=777,generation=4,policy_hash="other",mode=0,prior_ret=-1,map_enforce=0,
                        errno=13,lsm_ret=0,verdict="allow",benchmark=1,override=1,path="/dev/null").items():
    setattr(Controls,"test_reject_"+field,change(field,value,True))
