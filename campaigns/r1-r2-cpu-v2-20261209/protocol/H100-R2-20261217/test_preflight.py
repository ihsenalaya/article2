"""Synthetic fixtures only. There are no vendor attestations or GPU results here."""
import copy
import os
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import preflight as gate


def fixture():
    # Simulate the interface of a trusted verifier with an ephemeral test pin.
    rights = ["/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia0"]
    ctx = dict(node="lab", boot="test-boot", gpu="test-uuid", session="test", uid="test-pod",
               nonce="test-nonce", leaf=112, generation=7, image="fixture.invalid/test@sha256:" + "a"*64,
               vllm="test", deadline=1000)

    def policy(uid, leaf, paths):
        return dict(metadata=dict(generation=7),
                    spec=dict(enforcementMode="enforce", binding=dict(nodeIdentity="lab", podUID=uid),
                              deviceAccess=dict(defaultAction="deny"), fileAccess=dict(allowedPathPrefixes=paths)),
                    status=dict(decision="active", verificationStatus="Verified", appliedPolicyGeneration=7,
                                appliedNodeName="lab", appliedCgroupIDs=["2", str(leaf)], evidenceMode="real",
                                conditions=[dict(type="EnforcementReady", status="True", observedGeneration=7)]))

    def control(grant):
        case = "allow" if grant else "deny"
        leaf = 110 if grant else 111
        paths = list(rights) if grant else rights[:2]
        return dict(uid=case, boot=ctx["boot"], gpu=ctx["gpu"], image=ctx["image"], attempt=case,
                    pid=11, tid=12, leaf=leaf, paths=paths, visible=list(rights), policy=policy(case, leaf, paths),
                    trusted_derive=True, lost=0, map_enforcement=1, deny_override=0, benchmark_mode=0,
                    hook=dict(name="lsm/file_open", path=rights[-1], generation=7, leaf=leaf, attempt=case,
                              pid=11, tid=12, prior_ret=0, verdict=case),
                    errno=0 if grant else 1, opened=grant, inference_ok=grant, inference_engine="vllm")

    ref = dict(engine="transformers", labels=["A","B","C"], token_ids=[[32],[33],[34]],
               gpu="H100 TEST", cuda="test", versions=dict(torch="test", transformers="test"))
    candidate = copy.deepcopy(ref)
    candidate["engine"] = "vllm"
    candidate["versions"]["vllm"] = "test"
    return dict(schema="rg-h100-enforce-v2",context=ctx, issued=925, deadline=1000, engine="vllm",
                revision=gate.MODEL, manifest_sha256=gate.MANIFEST, active_lsms=["bpf"],
                attached=["lsm/file_open", "lsm/socket_connect"], valid=True, authorized_and_compliant=True,
                hardware_binding=True, cc_on=True, trusted_derive=True, shutdown_protection=True,
                no_trace_loss=True, map_enforcement=1, deny_override=0, benchmark_mode=0, h0_reference=ref,
                h0_vllm=candidate, paths=rights, policy=policy(ctx["uid"],ctx["leaf"],rights),
                device_test=dict(allow=control(True),deny=control(False)))


class Checks(unittest.TestCase):
    def setUp(self):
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
