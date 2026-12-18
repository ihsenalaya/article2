"""Offline controller tests. Simulated hardware, native verifier and transport.

These tests use generated signing keys and real cryptographic operations.
They never run SSH, Kubernetes, cloud tooling, a TPM or inference.
"""
import base64
import copy
import json
import os
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'gate'))
sys.path.insert(0,str(Path(__file__).resolve().parent))
import e10_broker as service
import live_gate as g
from live_gate import c2, sha, strict
import broker as native_broker
from native import countersign_bytes
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"app"))
import e10_channel
import e10_workload

def wire(x):
    return json.dumps(x, separators=(",", ":")).encode()


def attestation(w,m,alloc,pin,trace):
    return dict(Recipient=sha(bytes.fromhex(pub(release))),GPU=m['GPU'])


def dt(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class TestGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.recipient = c2.pub(cls.key)
        cls.t = ec.generate_private_key(ec.SECP256R1())
        cls.signer = ed25519.Ed25519PrivateKey.generate()
        cls.sid = "a"*64
        cls.uid = "12345678-2222-3333-4444-123456789012"
        cls.docs = [dict(id=sha(str(n).encode()), text="CPU fixture") for n in range(100)]

    def put(self, name, obj):
        (self.w/name).write_bytes(wire(obj))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.w = w = Path(tmp.name)
        self.now = now = int(time.time())
        self.a = a = SimpleNamespace(ass=self.signer, d=w, ctrl=w, wire=wire, session=self.sid,
            check_guard=lambda:None, match=lambda x,o,pins,p:self.maps,
            kub=lambda cmd:wire(dict(apiVersion="aiops.imperium.io/v1alpha1",kind="AIPlacementDecisionList",metadata=dict(resourceVersion="12"), items=self.current)))
        self.maps = "3"*64
        self.record = dict(uid=self.uid, node="cpu", pod="fixture")
        m = dict(VM="simulated", UEID="unit", GPU="test", Node="cpu", UID=self.uid,
                 Boot="boot", Container="container", Cgroup="202", Name="vllm", PodSpecHash="f"*64,
                 Image="a"*64, Model="b"*64, RuntimeClass="nvidia", PID=4321)
        self.put("mapping", m)
        o = dict(m, Pod="fixture", ContainerID="container", Container="vllm",
                 Image="example@sha256:"+m["Image"], Phase="running", ContainerDeviceObserved=True)
        self.put("observation", o)
        leaf = dict(UID=self.uid, Node="cpu", GPU=m["GPU"], AssignmentSHA256=sha(wire(m)),
                 ImageDigest=o["Image"], ModelDigest=m["Model"], RuntimeClass="nvidia",
                 PodSpecHash=m["PodSpecHash"], Cgroup=202, Generation=1)
        target = dict(name="fixture", namespace="rg-h0")
        decision = dict(name="d-fixture", namespace="rg-h0")
        self.put("pin", dict(leaf=leaf, target=target, decision=decision))
        area = self.t.public_key().public_bytes(serialization.Encoding.X962,
                                               serialization.PublicFormat.UncompressedPoint)
        area = b"fixture" + b"\0\x20" + area[1:33] + b"\0\x20" + area[33:]
        self.put("bundle", dict(TPM=dict(Public=c2.b64(area))))
        ctx = dict(ID=self.sid, Nonce=c2.nonce(), Decision="c"*64, Policy="d"*64, Node="cpu",
                   UID=self.uid, Cgroup="202", Generation=1, KeyName="000b"+sha(area),
                   Recipient=c2.delivery_id(self.recipient), GPU=m["GPU"],
                   Assignment=leaf["AssignmentSHA256"], Image=m["Image"], Model=m["Model"])
        self.ctx = ctx
        v = dict(Session=ctx, Request={}, VM=m["VM"], UEID=m["UEID"],
                 PCRComposite=c2.b64(bytes(32)), GPUKeyDER="fixture", KeyID="sim")
        self.put("verifier", v)
        self.put("expected", dict(Verifier=v, Mapping=m, Issued=now, Expires=now+15))
        auth = dict(Assignment=ctx["Assignment"], Challenge=sha(wire(dict(
                     Domain="RuntimeGuard/session/v1", Session=ctx))), Binding="b"*64,
                     KeyName=ctx["KeyName"], Evidence="9"*64, Session=self.sid,
                     hardware_verified=False, may_release=False)
        self.put("external", auth)
        tr = dict(Handle=0x81000011, Composite="0"*64, Binding=auth["Binding"])
        for k in ("KeyName","UID","Node","Cgroup","Decision","Policy","Generation"):
            tr[k] = ctx[k]
        self.put("tpm", tr)
        body = dict(Session=self.sid, Boot=m["Boot"], Container=m["Container"], Name=m["Name"],
                    PID=m["PID"], Binding=auth["Binding"], Decision=ctx["Decision"],
                    Policy=ctx["Policy"], Evidence=auth["Evidence"], Challenge=auth["Challenge"],
                    KeyName=ctx["KeyName"], Issued=now, Expires=now+15, Leaf=leaf)
        self.permit = dict(Body=body, Signature=self.signer.sign(
                           b"RuntimeGuard/GPU/assignment/v1\0"+wire(body)).hex())
        self.put("permit", self.permit)
        self.put("payload", dict(expires_at=now+480))
        self.put("checked-T", dict(hardware_verified=False, may_release=False, signatures_consistent=True))
        owner = dict(kind="AIPlacementDecision", name="d-fixture", uid="dec", controller=True)
        p = dict(metadata=dict(ownerReferences=[owner]), spec=dict(enforcementMode="enforce"),
                 status=dict(appliedCgroupIDs=["202"], appliedPolicyGeneration=1))
        self.put("active", p)
        (w/"token").write_bytes(b"fixture")
        (w/"decision.pub").write_text("00"*32)
        d = dict(metadata=dict(decision, uid="dec", generation=1, annotations={
                    "ai.sovereign.io/placement-token":"fixture"}), status=dict(
                    observedGeneration=1, decision="allow", nodeName="cpu"),
                 spec=dict(targetRef=target, policyRef=dict(name="policy"), placementToken={"required":True}))
        self.put("decision", d)
        self.current = [d]
        a.audit = SimpleNamespace(verify=lambda *args:dict(decisionHash=ctx["Decision"],policyHash=ctx["Policy"]))
        self.x = dict(ob=o, utc=time.time(), policies=[p])
        (w/"archive"/self.uid).mkdir(parents=True)
        harness = patch.object(g,"_assignment",side_effect=lambda a,path,e:g._read(path/"external"))
        harness.start()
        self.addCleanup(harness.stop)
        self.gate = g.Gate(a, w, self.record, {}, self.recipient)
        self.tip(1)

    def tip(self, n, violation=False):
        status = dict(podUID=self.uid, cgroupID="202", policyGeneration=1, decisionHash="c"*64,
                      policyHash="d"*64, evidenceSequence=n, trustBinding="b"*64, monitorEpoch="epoch",
                      evidenceMode="real", previousEvidenceDigest=(sha(str(n-1).encode()) if n>1 else ""),
                      signature=dict(payloadDigest=sha(str(n).encode()), issuedAt=dt(self.now),
                                     expiresAt=dt(self.now+60)), lastHeartbeat=dt(self.now),
                      conformance="violation" if violation else "conform", authorizationState="authorized")
        obj = dict(spec=dict(nodeName="cpu"), status=status)
        self.raw = wire(obj)
        name = f"{n:020d}"
        root = self.w/"archive"/self.uid
        (root/(name+".published.json")).write_bytes(self.raw)
        (root/(name+".verified")).write_bytes(wire(dict(raw=sha(self.raw),valid=True)))
        self.x["chain"] = dict(tip=obj, reports={self.uid+"/"+name+".published.json":c2.b64(self.raw)})
        self.report = dict(valid=True, authorized_and_compliant=not violation, count=n, uid=self.uid,
                           digest=status["signature"]["payloadDigest"], epoch="epoch", binding_hash="b"*64,
                           leaf=202, generation=1, decision_hash="c"*64,policy_hash="d"*64)
        self.gate.observe(self.x, self.report, self.permit)

    def test_enrollment_and_real_crypto(self):
        gate = self.gate
        self.assertTrue(c2.validate_snapshot(gate.en, gate.point, gate.recipient, gate.policy,
                        gate.read_tip(), int(time.time()), gate.live))
        self.assertEqual(gate.profile()["Enrollment"], gate.en)
        self.assertEqual(gate.profile()["Expires"], self.now+50)
        self.tip(2, True)
        self.assertFalse(self.report["authorized_and_compliant"])
        self.assertTrue(gate.live()["active"])
        with self.assertRaises(ValueError):
            gate.reattest(self.w)

    def test_recipient_binds_assignment_and_rolls_back(self):
        global session
        session = self.sid
        a = SimpleNamespace(attestation=attestation,wire=wire)
        b = SimpleNamespace(attestation=attestation)
        restore = g.install_recipient(a,self.recipient,self.uid,self.sid,b)
        m,p = self.gate.mapping,self.gate.pin
        self.assertIs(a.attestation,b.attestation)
        self.assertEqual(a.attestation(None,m,sha(wire(m)),p,None)["Recipient"],self.ctx["Recipient"])
        with self.assertRaises(ValueError):
            b.attestation(None,dict(m,UID="different"),sha(wire(m)),p,None)
        restore()
        self.assertIs(a.attestation,attestation)

    def test_revocation_requires_controller_confirmation(self):
        self.current = []
        with self.assertRaises(ValueError):self.gate.live()
        self.gate.confirm_withdrawal()
        self.assertFalse(self.gate.live()["active"])
        self.a.kub = lambda _:b""
        with self.assertRaises(ValueError):self.gate.live()

    def test_profile_and_identity_drift(self):
        self.current[0]["metadata"]["uid"] = "other"
        with self.assertRaises(ValueError):self.gate.live()
        self.gate.en["challenge"] = "incorrect"
        with self.assertRaises(ValueError):self.gate.profile()

    def test_expired_clock(self):
        with patch.object(time,"time",return_value=self.now+6):
            with self.assertRaises(ValueError):self.gate.read_tip()
        with patch.object(time,"time",return_value=self.now+50):
            with self.assertRaises(ValueError):self.gate.profile()

    def test_bad_chain_bad_spool_and_changed_maps(self):
        self.maps = "0"*64
        with self.assertRaises(ValueError):self.tip(2)
        with self.assertRaises(ValueError):self.gate.read_tip()
        self.maps = "3"*64
        self.x["chain"]["reports"] = dict.fromkeys(self.x["chain"]["reports"],c2.b64(b"changed"))
        with self.assertRaises(ValueError):self.gate.observe(self.x,self.report,self.permit)
        root = self.w/"archive"/self.uid
        (root/f"{1:020d}.published.json").write_bytes(b"replaced")
        with self.assertRaises(ValueError):self.tip(2)

    def test_atomic_consumption(self):
        with self.gate.transaction():
            self.assertEqual(self.gate.read_tip(),self.raw)
            self.assertTrue(self.gate.live()["active"])
        with self.assertRaises(ValueError):self.gate.read_tip()

    def test_schedule_partition(self):
        rows = [dict(arm=arm, lot=n) for n in (2,1,1,2) for arm in ("control","guard")]
        cycles = service.cost_cycles(rows)
        self.assertEqual([len(c) for c in cycles],[4,4])
        self.assertEqual(sum(cycles,[]), rows)
        with self.assertRaises(ValueError):service._schedule(SimpleNamespace(rows=rows))
        with self.assertRaises(ValueError):service._schedule(SimpleNamespace(rows=rows[:3]))
        self.assertEqual(service._schedule(SimpleNamespace(rows=cycles[0])),(2,True))

    def test_one_boot_many_unique_enrollments(self):
        path = self.w / "sessions.sqlite3"
        initial = self.gate.en
        service._reserve_enrollment(path, initial)
        def another():
            return dict(initial, session=dict(initial["session"], UID=c2.nonce(),
                        Recipient=c2.nonce(), Assignment=c2.nonce(), Nonce=c2.nonce()),
                        challenge=c2.nonce(), binding=c2.nonce())
        service._reserve_enrollment(path, another())
        for field in ("UID","Recipient","Assignment","Nonce","challenge","binding"):
            altered = another()
            if field in ("challenge","binding"):
                altered[field] = initial[field]
            else:
                altered["session"][field] = initial["session"][field]
            with self.assertRaises(service.sqlite3.IntegrityError):
                service._reserve_enrollment(path, altered)

    def channel(self,rows):
        expected = dict(session=self.sid, e10=dict(recipient=self.recipient,
                        deadline=self.now+80, schedule=rows))
        receiver = e10_workload.Recipient(expected,self.signer.public_key(),self.key,
                            lambda docs,ids:[dict(id=v) for v in ids])
        frames = [receiver.ready({"synthetic":True})]
        channel = e10_channel.ControllerChannel(expected,self.signer,
                   lambda name,body:frames.append(receiver.step(body)), lambda index:frames[index])
        channel.ready()
        return channel

    def transport(self,cmd,raw=None,timeout=None):
        # Exposed transport is replaced only for this unit-test instance.
        if "exec " in cmd:
            req = strict(raw)
            self.assertEqual(req["ReportSequence"],self.report["count"])
            payload = countersign_bytes(self.gate.en,self.raw,req["Request"])
            sig = self.t.sign(payload,ec.ECDSA(c2.hashes.SHA256()))
            return wire(dict(signature=c2.b64(sig),native_sha256=sha(self.raw)))
        return b""

    def run_cycle(self, rows, violation=False):
        a = self.a
        a.sh = self.transport
        a.path = "/private/fixture"
        (self.w/"bin").mkdir()
        (self.w/"bin/verify-evidence").write_bytes(b"fixture")
        channel = self.channel(rows)
        def local_verifier(*args):
            return dict(valid=True,authorized_and_compliant=self.report["authorized_and_compliant"],
                        signature_verified=True,failed=[])
        with patch.dict(os.environ,RG_E10_CACHE="fixture"), \
             patch.object(service,"preflight",return_value=dict(fixture=True)), \
             patch.object(service,"_load",return_value=self.docs), \
             patch.object(c2,"PIN",sha(b"fixture")), \
             patch.object(native_broker,"live_verdict",side_effect=local_verifier):
            s = service.Service(a,self.gate,self.w,self.sid)
            try:
                s.refresh()
                for n,row in enumerate(rows,1):
                    deny = violation and row["lot"] == 4
                    if n > 1:self.tip(n,deny)
                    q,reply,box = s.release(row["arm"],row["lot"],channel)
                    receipt = channel.deliver(q,reply,box)
                    self.assertIs(receipt["decrypted"],not deny)
                    self.assertEqual(len(receipt["outputs"]),0 if deny else 10)
                    if deny:
                        self.assertEqual(reply["verdict"]["reason"],"T.violation")
                        self.assertTrue(reply["verdict"]["same_request_without_T_would_pass"])
                        self.assertNotIn("wrapped",reply)
                        with self.assertRaises(ValueError):s.release("guard",5,channel)
                channel.close()
            finally:
                s.close()

    def test_collection_contract(self):
        calls = []
        for kind,rv,more in (("List","",None),("AIPlacementDecisionList","",None),
                             ("AIPlacementDecisionList","12","more"),("List","12",None)):
            def api(command):
                calls.append(command)
                return wire(dict(apiVersion="aiops.imperium.io/v1alpha1",kind=kind,
                                 metadata={"resourceVersion":rv,"continue":more},items=self.current))
            self.a.kub = api
            with self.assertRaises(ValueError):
                self.gate._decision()
        self.assertEqual(calls,["get --raw=/apis/aiops.imperium.io/v1alpha1/namespaces/rg-h0/aiplacementdecisions"]*4)

    def test_ten_guarded_batches(self):
        self.run_cycle([dict(lot=n,arm="guard") for n in range(1,11)])

    def test_lot_four_violation(self):
        self.run_cycle([dict(lot=n,arm="guard") for n in range(1,5)],True)

    def test_private_cost_pair_permutation(self):
        self.run_cycle([dict(lot=n, arm=a) for n,order in [(2,("control","guard")),
                        (1,("guard","control"))] for a in order])


if __name__ == "__main__":
    unittest.main()
