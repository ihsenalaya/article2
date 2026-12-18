"""CPU fixtures only. No GPU, cloud access or model invocation."""
import copy
from contextlib import ExitStack
import importlib
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import authority as auth
from authority import wire, gate, pub, sha
import reports
import render
import run as fixtures
import startup
import test_preflight
import transport as certificates
import secure_transport as controller_transport
sys.path.insert(0,str(HERE.parent/"H100-R7-20261217/relay"))
import relay

class Journal(unittest.TestCase):
    def setUp(self):
        self.items=[]
        for i in range(1,4):
            self.items.append(dict(status=dict(evidenceSequence=i,podUID="U",monitorEpoch="A",cgroupID="11",
              trustBinding="B",evidenceMode="real",signature=dict(payloadDigest=str(i)*64),
              previousEvidenceDigest="" if i==1 else str(i-1)*64)))
    def validate(self):
        return reports.validate(self.items,"U",11,"A","B",3)
    def test_three(self):
        self.assertEqual(self.validate(),"3"*64)
    def test_missing_middle(self):
        del self.items[1]
        with self.assertRaises(ValueError): self.validate()
    def test_discontinuity(self):
        for k,v in dict(previousEvidenceDigest="x",cgroupID="8",podUID="foreign",lossUnknown=True,
                         eventsDroppedSinceLastEvidence=1,trustBinding="F",monitorEpoch="B",evidenceMode="audit",
                         evidenceSequence=1).items():
            with self.subTest(field=k):
                with patch.dict(self.items[1]["status"],{k:v}):
                    with self.assertRaises(ValueError):self.validate()

class Start(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.ledger=self.root/"seen"
        self.inode=auth.init_ledger(self.ledger)
        self.clock=int(time.time())
        self.keys=[Ed25519PrivateKey.generate() for i in range(4)]
        self.release,self.verifier,self.assignment,self.decision=self.keys
        self.stack=ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(gate.h0,"resolved_stack",side_effect=test_preflight.simulated_stack))
        self.init("vllm")

    def init(self,engine):
        now=self.clock
        a="H0-"+engine
        d,pin=fixtures.prepare("grant",now)
        leaf=pin["leaf"]
        token=dict(payload=d,signature=self.decision.sign(fixtures.wire(d)).hex())
        spec=gate.audit.derive(d,pin)
        tr=dict(decisionHash=gate.audit.digest(d),policyHash=gate.audit.digest(spec),
                derivationVersion=gate.audit.PROFILE,tokenHash=gate.audit.digest(token),
                evidenceHash=d["evidence_hash"],upstreamPolicyHash=d["policy_hash"])
        spec["derivation"]=tr
        p=dict(metadata=dict(generation=7),spec=spec,status=dict(decision="active",verificationStatus="Verified",
            appliedPolicyGeneration=7,appliedNodeName=leaf["Node"],evidenceMode="real",appliedCgroupIDs=["901"],
            conditions=[dict(type="EnforcementReady",status="True",observedGeneration=7)]))
        b=test_preflight.fixture()
        b.update(schema="rg-h100-enforce-v5",action=a,engine=engine,issued=now,deadline=now+15,policy=p,
                 token=fixtures.wire(token).decode(),paths=spec["deviceAccess"]["allowedDevicePaths"],manifest_sha256=gate.manifest())
        ctx=b["context"]
        ctx.update(leaf=901,uid=leaf["UID"],gpu=leaf["GPU"],admission=pin,decision_key=pub(self.decision),
                   decision_hash=tr["decisionHash"],policy_hash=tr["policyHash"],assignment_hash=leaf["AssignmentSHA256"],
                   deadline=now+15,process_start_ns=1000000000,container_id="f"*64)
        self.ob=dict(pid=ctx["pid"],leaf=ctx["leaf"],container_id=ctx["container_id"],boot=ctx["boot"],process_start_ticks=100)
        self.host=dict(action=a,session=ctx["session"],uid=ctx["uid"],image=ctx["image"].split("@sha256:")[1],
                     model=leaf["ModelDigest"],assignment_key=pub(self.assignment),decision_key=pub(self.decision),
                     release_key=pub(self.release),verifier_key=pub(self.verifier),deadline=now+15,process_start_ticks=100,clk_tck=100,epoch="epoch")
        self.client=dict(action=a,context=ctx,assignment_key=pub(self.assignment),verifier_key=pub(self.verifier))
        proof=dict(Binding=ctx["binding_hash"],Evidence=ctx["attestation_hash"],Session=ctx["session"],
                   KeyName="000b"+"b"*64,Assignment=ctx["assignment_hash"],Challenge="2"*64)
        body=dict(Session=ctx["session"],Boot=ctx["boot"],Name="vllm",Container=ctx["container_id"],PID=ctx["pid"],
                  Binding=proof["Binding"],Decision=tr["decisionHash"],Policy=tr["policyHash"],Evidence=proof["Evidence"],
                  Challenge=proof["Challenge"],KeyName=proof["KeyName"],Issued=now,Expires=now+15,Leaf=leaf)
        sig=self.assignment.sign(b"RuntimeGuard/GPU/assignment/v1\0"+fixtures.wire(body))
        permit=fixtures.wire(dict(Body=body,Signature=sig.hex()))
        report=dict(valid=True,authorized_and_compliant=True,count=1,digest="1"*64,epoch="epoch",agent=pin["agent"],
                    **{k:ctx[k] for k in ("uid","leaf","binding_hash","generation","decision_hash","policy_hash")})
        self.x=dict(body=b,permit=permit,proof=proof,observed=self.ob,report=report,api_sequence=1,
            api_payload_digest="1"*64,immutable_model=True,observed_oci_peer=True,native_hooks=True,
            fresh_assignment=True,shutdown_protected=True,mount_identity=True,gpu_controls_passed=True,
            no_pending_cleanup=True,maps_sha256="6"*64)
        self.make()

    def make(self):
        self.a=auth.Authority(host=self.host,client=self.client,observed=self.ob,ledger=self.ledger,inode=self.inode,
             release=self.release,verifier=self.verifier,inspect=lambda stage:copy.deepcopy(self.x))

    def hook(self):
        return startup.wait_for_release(self.host,lambda:self.ob,lambda q,t:self.a.reply(q))

    def live(self,stage,challenge=None):
        q=dict(stage=stage,session=self.host["session"],challenge=challenge or secrets.token_hex(32),
               context_sha256=sha(wire(self.client)),action=self.host["action"])
        v=self.a.reply(dict(observed=self.ob,request=q))
        self.verifier.public_key().verify(bytes.fromhex(v["signature"]),auth.transport.LIVE+wire(v["body"]))
        return v["body"]

    def test_restart_rejects_reuse(self):
        self.hook()
        self.make()
        with self.assertRaises(sqlite3.IntegrityError):self.hook()

    def test_challenge_reuse(self):
        self.hook()
        self.live("acquire","0"*64)
        with self.assertRaises(sqlite3.IntegrityError):self.live("before-consumption","0"*64)

    def test_e10_unavailable(self):
        self.host["action"]="E10"
        with self.assertRaises(ValueError):self.make()

    def test_missing_ledger(self):
        self.ledger.unlink()
        with self.assertRaises(ValueError):self.hook()

    def test_substituted_request(self):
        self.hook()
        self.client["context"]["uid"]="wrong"
        with self.assertRaises(ValueError):self.live("acquire")

    def test_gates(self):
        for key in ("native_hooks","immutable_model","shutdown_protected","mount_identity","gpu_controls_passed",
                    "no_pending_cleanup","observed_oci_peer","fresh_assignment"):
            with self.subTest(key=key):
                self.make()
                with patch.dict(self.x,{key:False}):
                    with self.assertRaises(ValueError):self.hook()

    def test_change_between_checks(self):
        self.hook()
        self.live("acquire")
        self.live("before-consumption")
        self.x["maps_sha256"]="9"*64
        with self.assertRaises(ValueError):self.live("after-consumption")

    def test_rejects_bad_reports(self):
        for k,v in dict(valid=False,authorized_and_compliant=False,count=2,agent="other",uid="unknown",epoch="stale").items():
            with self.subTest(field=k):
                self.make()
                with patch.dict(self.x["report"],{k:v}):
                    with self.assertRaises(ValueError):self.hook()

    def test_untrusted_policy(self):
        self.x["body"]["policy"]["spec"]["enforcementMode"]="audit"
        with self.assertRaises(ValueError):self.hook()

    def test_dispatch_hash(self):
        with self.assertRaises(ValueError):render.render("vllm","node","/usr/bin/python3","0"*64)
        h=sha((HERE.parent/"H100-activation-20261218/dispatch.py").read_bytes())
        for engine in ("vllm","transformers"):
            c=render.render(engine,"test","/usr/bin/python3",h)["spec"]["containers"][0]
            self.assertEqual(c["args"][0],"H0-"+engine)
            self.assertEqual(c["command"][1:3],["-I","-B"])
            self.assertTrue(all(v["readOnly"] for v in c["volumeMounts"] if v["name"] not in ("tmp","shm")))

    def through(self,engine):
        self.init(engine)
        # Real ephemeral TLS keys and Unix socket, simulated controller input.
        work=self.root/"run"
        work.mkdir(mode=0o700)
        cred=self.root/"cred"
        key=Ed25519PrivateKey.generate()
        name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"h0-relay")])
        csr=x509.CertificateSigningRequestBuilder().subject_name(name).sign(key,None)
        certificates.issue(csr.public_bytes(serialization.Encoding.PEM),cred)
        (cred/"client.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        ctx=relay.tls(cred/"controller-ca.pem",cred/"relay.pem",cred/"client.key")
        cert=x509.load_pem_x509_certificate((cred/"controller.pem").read_bytes())
        cfg=dict(address="127.0.0.1",port=19443,server_name="h0-verifier.invalid",server_cert_sha256=sha(cert.public_bytes(serialization.Encoding.DER)))
        (work/"admission.json").write_bytes(wire(self.host))
        errors=[]
        def thread(f,*args):
            def run():
                try:f(*args)
                except Exception as e:errors.append(e)
            t=threading.Thread(target=run,daemon=True)
            t.start()
            return t
        server=thread(auth.serve,work,self.a)
        ports=[]
        tcp=thread(lambda:controller_transport.serve(cred,work,port=0,on_listen=ports.append))
        end=time.monotonic()+7
        def ask(req,timeout):
            while time.monotonic()<end:
                if errors:raise errors[0]
                try:return relay.forward(cfg,ctx,req,end)
                except ConnectionRefusedError:time.sleep(.01)
            self.fail("handshake timeout")
        while (not ports or not (work/"authority.sock").exists()) and time.monotonic()<end and not errors:time.sleep(.01)
        if errors:raise errors[0]
        cfg["port"]=ports[0]
        self.assertEqual(startup.wait_for_release(self.host,lambda:self.ob,ask),self.ob)
        stages=iter(("acquire","before-consumption","after-consumption"))
        def live():
            q=dict(stage=next(stages),session=self.host["session"],challenge=secrets.token_hex(32),
                   context_sha256=sha(wire(self.client)),action=self.host["action"])
            v=ask(dict(observed=self.ob,request=q),4)
            self.verifier.public_key().verify(bytes.fromhex(v["signature"]),auth.transport.LIVE+wire(v["body"]))
            self.assertEqual(q,v["body"]["request"])
            return v["body"]
        received=live()
        self.assertTrue(received["reserved_by_external_ledger"])
        receipt=received["receipt"]
        facts=[]
        def inspect():
            b=live()
            self.assertEqual(sha(wire(receipt)),b["receipt_sha256"])
            facts.append(b["external_nonce_consumed"])
            return b["facts"]
        local=self.root/"test-sandbox.sqlite"
        local.touch(mode=0o600)
        # Never instantiate a model. Intercept the final engine call explicitly.
        with patch.dict(os.environ,{"RG_AUTHORIZED_PHASE":"H0"}),patch.object(gate.h0,"setup_environment"),\
             patch.object(gate.h0,"installed"),patch.object(gate.importlib.metadata,"version",return_value="0.34.0"),\
             patch.object(gate.h0,"_sentinel",return_value="CPU test stop") as sentinel:
            result=gate.dispatch(self.host["action"],self.root,receipt,pub(self.verifier),self.client["context"],local,inspect)
            self.assertEqual(result,"CPU test stop")
            sentinel.assert_called_once_with(engine,self.root)
        tcp.join(2)
        server.join(2)
        self.assertFalse(server.is_alive() or tcp.is_alive())
        self.assertEqual(errors,[])
        self.assertEqual(facts,[False,True])
        self.assertTrue(self.a.closed)
        with self.assertRaises(ValueError):self.live("after-consumption")

    def test_transformers(self):self.through("transformers")
    def test_vllm(self):self.through("vllm")

class Collector(unittest.TestCase):
    def setUp(self):
        import collector
        self.c=collector
        self.uid="11111111-2222-4333-8444-555555555555"
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.w=Path(tmp.name)
        self.rows={}
        for i in range(1,4):
            t=dict(spec={},status=dict(evidenceSequence=i,previousEvidenceDigest=str(i-1)*64 if i>1 else "",
                 podUID=self.uid,monitorEpoch="A",cgroupID="11",trustBinding="B",evidenceMode="real",
                 policyGeneration=4,policyHash="p",decisionHash="d",agentIntegrity=dict(imageDigest="img"),
                 signature=dict(payloadDigest=str(i)*64)))
            for phase in ("prepared","published"):
                self.rows[f"{self.uid}/{i:020d}.{phase}.json"]=wire(t)
        self.calls=[]
    def capture(self,n):
        def read(name):
            self.calls.append(name)
            return self.rows[name]
        obj=json.loads(self.rows[f"{self.uid}/{n:020d}.published.json"])
        with patch.object(reports,"verify",return_value=dict(valid=True,authorized_and_compliant=False)):
            return reports.capture(self.w/'archive',read,obj,uid=self.uid,leaf=11,epoch="A",binding="B",exe=None,policy=None,point=None)
    def test_api_skips_an_update(self):
        self.capture(1)
        v=self.capture(3)
        self.assertIn(self.uid+"/00000000000000000002.published.json",self.calls)
        self.assertEqual(v["count"],3)
        self.assertTrue(v["valid"])
        self.assertFalse(v["authorized_and_compliant"])
        self.assertEqual(self.capture(3)["digest"],v["digest"])
        with self.assertRaises(ValueError):self.capture(1)
    def test_uncertain_publication(self):
        self.capture(1)
        name=self.uid+"/00000000000000000002.published.json"
        raw=self.rows.pop(name)
        with self.assertRaises(KeyError):self.capture(3)
        self.rows[name]=raw
        self.assertEqual(self.capture(3)["count"],3)
    def test_substituted(self):
        self.capture(1)
        path=self.w/"archive"/self.uid/"00000000000000000001.published.json"
        path.write_bytes(b'{}')
        with self.assertRaises((KeyError,ValueError)):self.capture(3)
    def test_uncollected_tail(self):
        self.capture(3)
        names=[k.split("/")[1] for k in self.rows]
        def ssh(cmd):return "\n".join(names).encode()
        self.assertTrue(self.c.all_published(self.w,ssh,self.uid,3))
        names.append("00000000000000000004.prepared.json")
        with self.assertRaises(ValueError):self.c.all_published(self.w,ssh,self.uid,3)
    def test_cleanup_rejects_sandbox(self):
        bad=dict(cgroup_configs=[{"leaf":13185}],net_rules=[],exec_rules=[],file_rules=[])
        with patch.object(self.c,"read_tables",return_value=bad),patch.object(time,"sleep"):
            with self.assertRaises(ValueError):self.c.clean(None,self.w,{},attempts=2)
    def test_cleanup_needs_two(self):
        empty=dict(cgroup_configs=[],net_rules=[],exec_rules=[],file_rules=[])
        with patch.object(self.c,"read_tables",side_effect=[empty,dict(empty,exec_rules=[1]),empty,empty]) as read,patch.object(time,"sleep"):
            self.c.clean(None,self.w,{},attempts=4)
            self.assertEqual(read.call_count,4)
    def test_rejects_map_replacement(self):
        with patch.object(self.c,"baseline",return_value=dict(maps={"file_rules":41})):
            with self.assertRaises(ValueError):self.c.read_tables(None,dict(maps={"file_rules":42}))

if __name__=="__main__":
    unittest.main(verbosity=2)
