"""Synthetic fixtures only. There are no vendor attestations or GPU results here."""
import copy
import os
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import preflight as gate
import h0
import tempfile
import sqlite3
from pathlib import Path

def simulated_stack():
    return dict(image=h0.IMAGE,complete=True,torch_cuda="13.0",
                packages={"vllm":"0.34.0","torch":"test","transformers":"test",
                "tokenizers":"test","flashinfer-python":"test"})


def fixture():
    # Simulate the interface of a trusted verifier with an ephemeral test pin.
    rights = ["/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia0"]
    ctx = dict(node="lab", boot="test-boot", gpu="test-uuid", session="test", uid="test-pod",
               nonce="a"*64,leaf=112,generation=7,image=h0.IMAGE,container_id="test-id",agent_id="agent-test",
               decision_hash="b"*64,policy_hash="c"*64,binding_hash="d"*64,assignment_hash="e"*64,
               attestation_hash="f"*64,pid=200,process_start_ns=101,runtime_class="nvidia",
               vllm="0.34.0",deadline=1000)

    def policy(uid, leaf, paths):
        return dict(metadata=dict(generation=7),
                    spec=dict(enforcementMode="enforce", binding=dict(nodeIdentity="lab", podUID=uid,imageDigest=ctx["image"],runtimeClass="nvidia"),
                              derivation=dict(decisionHash=ctx["decision_hash"],policyHash=ctx["policy_hash"]),
                              deviceAccess=dict(defaultAction="deny"), fileAccess=dict(allowedPathPrefixes=paths)),
                    status=dict(decision="active", verificationStatus="Verified", appliedPolicyGeneration=7,
                                appliedNodeName="lab", appliedCgroupIDs=["2", str(leaf)], evidenceMode="real",
                                conditions=[dict(type="EnforcementReady", status="True", observedGeneration=7)]))

    def control(grant):
        case = "allow" if grant else "deny"
        leaf = 110 if grant else 111
        paths = list(rights) if grant else rights[:2]
        return dict(uid=case, boot=ctx["boot"], gpu=ctx["gpu"], image=ctx["image"], attempt=case,
                    process_start_ns=leaf, pid=11, tid=12, leaf=leaf, paths=paths, visible=list(rights), policy=policy(case, leaf, paths),
                    trusted_derive=True, lost=0, map_enforcement=1, deny_override=0, benchmark_mode=0,
                    hook=dict(operation="DEVICE_OPEN",name="lsm/file_open", path=rights[-1], generation=7, leaf=leaf, attempt=case,
                              pid=11, tid=12, prior_ret=0, verdict=case),
                    errno=0 if grant else 1, opened=grant, inference_ok=grant, inference_engine="vllm")

    ref = dict(engine="transformers", labels=["A","B","C","A"], token_ids=[[32],[33],[34],[32]],
               input_ids=h0.fixed_ids(),cuda_sentinel=True,finite=True,
               gpu="H100 TEST", cuda="13.0", versions=simulated_stack()["packages"])
    candidate = copy.deepcopy(ref)
    candidate["engine"] = "vllm"
    return dict(schema="rg-h100-enforce-v3",action="E10",context=ctx, issued=925, deadline=1000, engine="vllm",
                revision=gate.MODEL, manifest_sha256=gate.manifest(), active_lsms=["bpf"],
                attached=sorted(gate.HOOKS),hook_mandatory=True,agent_live=True,provisional_deny=True,
                independent_assignment=True,secure_boot=True,fresh_attestation=True,key_certified=True,
                private_network=True,cgroup_v2=True,btf=True,map_readback=True, valid=True, authorized_and_compliant=True,
                hardware_binding=True, cc_on=True, trusted_derive=True, shutdown_protection=True,
                no_trace_loss=True, map_enforcement=1, deny_override=0, benchmark_mode=0, h0_reference=ref,
                h0_vllm=candidate, paths=rights, policy=policy(ctx["uid"],ctx["leaf"],rights),
                device_test=dict(allow=control(True),deny=control(False)))


class Checks(unittest.TestCase):
    def setUp(self):
        stack=patch.object(h0,"resolved_stack",side_effect=simulated_stack)
        stack.start()
        self.addCleanup(stack.stop)
        self.body = fixture()
        self.ctx = copy.deepcopy(self.body["context"])
        self.signer = Ed25519PrivateKey.generate()
        self.pub = self.signer.public_key().public_bytes_raw().hex()

    def signed(self):
        return dict(body=self.body,signature=self.signer.sign(gate.canonical(self.body)).hex())

    def test_control(self):
        reply = gate.validate(self.signed(), self.pub, self.ctx, 930)
        self.assertEqual(reply["engine"], "vllm")
        self.assertFalse(reply["allocation_authorized"] or reply["key_release"])

    def test_tampering(self):
        receipt = self.signed()
        self.body["issued"] = 929
        with self.assertRaises(InvalidSignature):
            gate.validate(receipt, self.pub, self.ctx, 930)

    def test_entirely_missing_mode(self):
        del self.body["policy"]["spec"]["enforcementMode"]
        with self.assertRaises(KeyError):
            gate.validate(self.signed(), self.pub, self.ctx, 930)

    def test_no_engine_after_rejection(self):
        self.body["policy"]["spec"]["enforcementMode"] = "audit"
        with patch.dict(os.environ, RG_AUTHORIZED_PHASE="E10"), patch.object(gate.time,"time",return_value=930), \
             patch.object(gate.model_adapter, "Engine") as create:
            with self.assertRaisesRegex(ValueError,"audit"):
                gate.load_engine("unused",self.signed(),self.pub,self.ctx)
            create.assert_not_called()

    def test_vllm_version_drift(self):
        with patch.dict(os.environ, RG_AUTHORIZED_PHASE="E10"), patch.object(gate.time,"time",return_value=930), \
             patch.object(gate.importlib.metadata,"version",return_value="other"), patch.object(gate.model_adapter,"Engine") as create:
            with self.assertRaisesRegex(ValueError,"drift"):
                gate.load_engine("unused",self.signed(),self.pub,self.ctx)
            create.assert_not_called()


    def test_signed_h0_without_circular_readiness(self):
        for engine in ("transformers","vllm"):
            self.body=fixture()
            del self.body["h0_reference"], self.body["h0_vllm"], self.body["device_test"]
            action="H0-"+engine
            self.body.update(engine=engine,action=action)
            self.assertFalse(gate.validate(self.signed(),self.pub,self.ctx,930,action)["key_release"])
            with self.assertRaises(ValueError):
                gate.validate(self.signed(),self.pub,self.ctx,930)

    def test_unchanged_control_rules(self):
        self.body["device_test"]["deny"]["policy"]["spec"]["fileAccess"]["allowedPathPrefixes"].append("/tmp/other")
        with self.assertRaises(ValueError):
            gate.validate(self.signed(),self.pub,self.ctx,930)

    def test_expiry_boundary(self):
        gate.validate(self.signed(),self.pub,self.ctx,940)
        with self.assertRaisesRegex(ValueError,"stale"):
            gate.validate(self.signed(),self.pub,self.ctx,940.00001)

    def test_replay_and_second_check(self):
        live=dict(read_only_model_verified=True,context=copy.deepcopy(self.ctx),agent_live=True,
                  shutdown_protected=True,policy_effective=True,hardware_verified=True)
        changed=copy.deepcopy(live)
        changed["context"]["leaf"]+=1
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,RG_AUTHORIZED_PHASE="E10"), \
             patch.object(gate.time,"time",return_value=930), patch.object(gate.importlib.metadata,"version",return_value="0.34.0"), \
             patch.object(h0,"installed",return_value=simulated_stack()),patch.object(gate.model_adapter,"Engine") as create:
            ledger=Path(tmp)/"ledger"
            ledger.touch()
            fresh=iter([live,changed])
            def attempt(fn):
                return gate.dispatch("E10","test",self.signed(),self.pub,self.ctx,ledger,fn)
            with self.assertRaisesRegex(ValueError,"live evidence"):
                attempt(lambda:next(fresh))
            create.assert_not_called()
            with self.assertRaises(sqlite3.IntegrityError):
                attempt(lambda:live)
            create.assert_not_called()
            self.body["context"]["nonce"]=self.ctx["nonce"]=live["context"]["nonce"]="5"*64
            attempt(lambda:live)
            create.assert_called_once_with("test")
            with self.assertRaises(sqlite3.IntegrityError):
                attempt(lambda:live)
            create.assert_called_once()

    def test_input_substitution(self):
        self.body["h0_vllm"]["input_ids"][3][-1]+=1
        with self.assertRaisesRegex(ValueError,"input drift"):
            gate.validate(self.signed(),self.pub,self.ctx,930)

def reject(path, value):
    def run(self):
        parts=path.split(".")
        target=self.body
        for key in parts[:-1]:
            target=target[key]
        target[parts[-1]]=value
        with self.assertRaises(ValueError):
            gate.validate(self.signed(),self.pub,self.ctx,930)
    return run


for name, path, value in [
    ("no_exec_hook","attached",["lsm/file_open","lsm/socket_connect"]),
    ("no_oci","hook_mandatory",False),("no_provisional","provisional_deny",False),
    ("agent_died","agent_live",False),("untied_assignment","independent_assignment",False),
    ("no_secure_boot","secure_boot",False),("diagnostic_receipt","action","H0-vllm"),
    ("no_cert","key_certified",False),("map_unreadable","map_readback",False),
    ("no_freshness","fresh_attestation",False),("public_service","private_network",False),
    ("no_btf","btf",False),("old_cgroup","cgroup_v2",False),
    ("old_policy_hash","policy.spec.derivation.policyHash","1"*64),
    ("old_decision_hash","policy.spec.derivation.decisionHash","2"*64),
    ("runtime","policy.spec.binding.runtimeClass","runc"),
    ("wrong_image","policy.spec.binding.imageDigest","vllm/vllm-openai:latest"),
    ("stale_fourth","h0_reference.token_ids",[[32],[33],[34]]),
    ("score_nan","h0_vllm.finite",False),("no_cuda_test","h0_reference.cuda_sentinel",False),
    ("inference_after_denial","device_test.deny.inference_ok",True),
    ("same_process","device_test.deny.process_start_ns",110),("wrong_operation","device_test.deny.hook.operation","FILE_OPEN"),
    ("fallback","engine","transformers"), ("audit","policy.spec.enforcementMode","audit"),
    ("simulated","policy.status.evidenceMode","simulated"), ("omitted_lsm","active_lsms",["apparmor"]),
    ("no_device_hook","attached",["lsm/socket_connect"]), ("wrong_leaf","policy.status.appliedCgroupIDs",["2"]),
    ("old_policy","policy.status.appliedPolicyGeneration",6), ("map_audit","map_enforcement",0),
    ("override","device_test.deny.deny_override",1), ("benchmark","benchmark_mode",1),
    ("permitted_anyway","device_test.deny.opened",True), ("wrong_errno","device_test.deny.errno",13),
    ("no_errno","device_test.deny.errno",None), ("denial_in_log_only","device_test.deny.errno",0),
    ("wrong_pid","device_test.deny.hook.pid",13), ("wrong_cgroup","device_test.deny.hook.leaf",2),
    ("prior_denial","device_test.deny.hook.prior_ret",-1), ("missing_device","device_test.deny.visible",[]),
    ("no_positive","device_test.allow.inference_ok",False), ("wrong_engine","device_test.allow.inference_engine","transformers"),
    ("lost_trace","device_test.deny.lost",1), ("boot_changed","device_test.allow.boot","other"),
    ("stale","issued",914), ("wrong_session","context.session","wrong"), ("invalid","valid",False),
    ("noncompliant","authorized_and_compliant",False), ("incorrect_token","h0_vllm.token_ids",[[34],[33],[32]]),
    ("unknown_binding","hardware_binding",False), ("cc_off","cc_on",False), ("unprotected","shutdown_protection",False)
]:
    setattr(Checks,"test_reject_"+name,reject(path,value))

if __name__=="__main__":
    unittest.main(verbosity=2)
