"""Synthetic integration. No live owner imports, credentials, SSH, sockets, VM or GPU."""
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from types import ModuleType,SimpleNamespace
import unittest
from unittest.mock import patch,MagicMock

HERE=Path(__file__).resolve().parent
VARIANTS=HERE.parent
APP=VARIANTS.parent
D1=APP.parent
sys.path[:0]=[str(HERE),str(VARIANTS),str(APP),str(D1/"gate_q4")]
import adapt,continuation,review
import test_gate as sim
import e10_workload as w

ID="11111111-2222-3333-4444-555555555555"
MARKER="a"*64
TARGET=dict(ipv4="10.24.20.100",port=32181,marker=MARKER)
OLD_ADMIT="""import delivery
def startpod(w,engine,pins):
 global cycle
 ctx_extra,body_extra=e10_preflight.bundle(d,prior)
def monitor():
 if True:
   cycle.channel.confirm_result(json.loads(data))
   note('result-fenced',engine=engine,seq=local(w/'result-boundary.json')['sequence'])
   return
"""

def guest_class():
    namespace=vars(w).copy()
    for path in [APP/"witness_stimulus.py",VARIANTS/"negative_guest.py"]:
        exec(compile(path.read_bytes(),str(path),"exec"),namespace)
    return namespace["NegativeRecipient"]

def delivery_module():
    path=HERE/"delivery.py"
    source=adapt.delivery(path.read_text())
    mod=ModuleType("offline_delivery")
    exec(compile(source,"<private transformed delivery>","exec"),vars(mod))
    return mod

def jsonfile(path):
    return json.loads(Path(path).read_bytes())

def positive(marker):
    return dict(marker=marker,listener="independent-test",address=TARGET["ipv4"],
                port=TARGET["port"],received=True,authenticated=True)

def evidence(target,row):
    return dict(after=positive("d"*64),listener="independent-test",lost=0,complete=True,
                marker=target["marker"],received=False,local_error_ns=100,intersite_error_ns=1_000_000,
                kernel=[dict(uid="pod",container="crid",boot="boot",generation=2,leaf=202,host_pid=4321,
                    host_tid=4321,pid=row["pid"],tid=row["tid"],ip=target["ipv4"],port=target["port"],
                    entry_ns=row["begin_ns"],verdict_ns=row["begin_ns"],return_ns=row["connect_end_ns"],
                    decision=1,mode=1,retval=-1)])

class Joint(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sim.TestGate.setUpClass()
        cls.delivery=delivery_module()
        cls.Guest=guest_class()

    def setup_cycle(self,variant):
        original=tempfile.tempdir
        self.addCleanup(setattr,tempfile,"tempdir",original)
        tempfile.tempdir=str(HERE)
        h=sim.TestGate()
        self.addCleanup(h.doCleanups)
        h.setUp()
        self.h=h
        a=h.a
        a.sh=h.transport
        a.path="/synthetic"
        a.local=jsonfile
        a.sha=sim.sha
        a.note=lambda *args,**kwargs:None
        a.progress=lambda:None
        before=h.current[0]
        before["metadata"].update(uid=ID,resourceVersion="9")
        h.put("decision",before)
        policy=a.local(h.w/"active")
        policy["metadata"]["ownerReferences"][0]["uid"]=ID
        h.put("active",policy)
        h.gate.policy=(h.w/"active").read_bytes()
        h.x["policies"]=[policy]
        (h.w/"bin").mkdir()
        (h.w/"bin/verify-evidence").write_bytes(b"fixture")
        h.put("switch-deadline",h.now+800)
        plan=dict(uid_slot=f"D1-F-{variant}-01",phase="functional",variant=variant,engine="vllm",
                  rows=list(continuation.ROWS))
        if variant=="violation":
            plan["witness"]=TARGET
        h.put(plan["uid_slot"],plan)
        with patch.dict(os.environ,RG_E10_CYCLE=plan["uid_slot"]):
            c=self.delivery.Cycle(a,h.w,h.record,{},h.signer,{"Cgroup":"202"})
        c.secret=False
        self.addCleanup(c.close)
        c.recipient=h.recipient
        c.live=h.gate
        consumed=[]
        def classify(docs,ids):
            consumed.extend(ids)
            return [{"id":x} for x in ids]
        self.consumed=consumed
        ctx=dict(session=h.sid,uid="pod",container_id="crid",boot="boot",leaf=202,generation=2,pid=4321)
        def send(name,data):
            self.delivery.keep(c.root/("tx-"+name),data)
            frames.append(user.step(data))
        def recv(i):
            self.delivery.keep(c.root/f"rx-{i:04d}",frames[i])
            return frames[i]
        c.send=send
        c.recv=recv
        c.configure(ctx)
        self.pins=dict(expected_context_sha256=w.sha(ctx),verifier_public=h.signer.public_key().public_bytes_raw())
        user=self.Guest(ctx,h.signer.public_key(),h.key,classify)
        self.sentinel={"simulated":True}
        frames=[user.ready(self.sentinel)]
        self.frames,self.user,self.c=frames,user,c
        self.guard=[]
        def verdict(*args):
            return dict(valid=True,authorized_and_compliant=h.report["authorized_and_compliant"],
                        signature_verified=True,failed=[])
        for p in (patch.dict(os.environ,RG_E10_CACHE="fixture"),
                  patch.object(sim.service,"preflight",return_value=dict(fixture=True)),
                  patch.object(sim.service,"_load",return_value=h.docs),
                  patch.object(sim.c2,"PIN",sim.sha(b"fixture")),
                  patch.object(sim.native_broker,"live_verdict",side_effect=verdict)):
            p.start()
            self.addCleanup(p.stop)
        c.handle(b"E10 "+frames[0],h.x,h.report,h.permit,h.now)
        for n in range(1,4):
            if n>1:
                h.tip(n)
            c.handle(b"",h.x,h.report,h.permit,h.now)
            c.task.result()
            c.handle(b"",h.x,h.report,h.permit,h.now)
        continuation.stage(c,self.sentinel)
        frames.append(user.finalized_frame())
        self.assertTrue(c.channel.sealed)
        self.assertEqual(len(consumed),30)
        self.assertEqual(c.channel.position,3)
        self.negative=False
        def acquire(last,epoch):
            h.tip(h.gate.seq+1,self.negative)
            return h.report
        c.live.acquire=acquire
        def remove(endpoint,opts):
            self.assertEqual(endpoint,continuation.COLLECTION+"/d-fixture")
            self.assertEqual(opts["preconditions"],dict(uid=ID,resourceVersion="9"))
            h.current=[]
            return dict(uid=ID,status_code=200)
        self.ports=SimpleNamespace(conditional_delete=remove,witness_positive=lambda t:positive("b"*64),
                                   witness_finish=evidence)
        self.save=lambda k,v:self.delivery.keep(c.root/k,v)

    def invoke(self):
        def deny(*args):
            self.negative=True
            raise PermissionError(1,"EPERM")
        sock=MagicMock()
        sock.return_value.__enter__.return_value.connect.side_effect=deny
        with patch("socket.socket",sock):
            value=continuation.finish(self.c,self.sentinel,self.h.permit,"epoch",self.h.now+15,
                                      self.ports,self.save)
        return value

    def test_gate_revocation_and_review(self):
        self.setup_cycle("revoke")
        self.assertEqual(self.invoke()["broker"],"D.revoked")
        self.assertEqual(len(self.consumed),30)
        result=review.review(self.c.root,**self.pins)
        self.assertEqual(result["classified_documents"],30)
        self.assertEqual(result["broker"],"D.revoked")
        self.assertFalse(result["fourth_decrypted"])

    def test_gate_network_and_review(self):
        self.setup_cycle("violation")
        self.assertEqual(self.invoke()["broker"],"T.violation")
        result=review.review(self.c.root,**self.pins)
        self.assertEqual(result["network"],"attributed_EPERM")
        self.assertEqual(result["broker"],"T.violation")
        self.assertEqual(len(self.h.current),1)
        self.assertEqual(len(self.consumed),30)

    def test_stale_review_and_receipt(self):
        self.setup_cycle("violation")
        self.invoke()
        row=jsonfile(self.c.root/"batch-04")
        row["data"]["decrypted"]=True
        (self.c.root/"batch-04").write_bytes(w.wire(row))
        with self.assertRaises(ValueError):
            review.review(self.c.root,**self.pins)

    def test_missing_frame_or_changed_pin(self):
        self.setup_cycle("violation")
        self.invoke()
        with self.assertRaises(ValueError):
            review.review(self.c.root,**dict(self.pins,expected_context_sha256="b"*64))
        (self.c.root/"rx-0014").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            review.review(self.c.root,**self.pins)

    def test_expired_snapshot_aborts(self):
        self.setup_cycle("revoke")
        def late(*args):
            self.h.current=[]
            self.c.live.snap["expires"]=0
            return dict(status_code=200,uid=ID)
        self.ports.conditional_delete=late
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertFalse((self.c.root/"close").exists())
        self.assertTrue((self.c.root/"delete-return").exists())

    def test_no_use_of_empty_or_ambiguous_collection(self):
        self.setup_cycle("revoke")
        state=json.loads(self.h.a.kub("fixture"))
        for bad in (dict(state,kind="List"),dict(state,metadata={}),
                    dict(state,metadata=dict(resourceVersion="9",**{"continue":"next"}))):
            with self.assertRaises((ValueError,KeyError)):
                continuation.collection(w.wire(bad))
        for bad in ([],self.h.current*2):
            with self.assertRaises(ValueError):
                continuation.delete_options(dict(items=bad),"d-fixture",self.c.live.pin["target"],ID)

    def test_withdrawal_declined_before_request(self):
        self.setup_cycle("revoke")
        self.ports.conditional_delete=lambda endpoint,document:dict(uid=ID,status_code=409)
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertFalse((self.c.root/"begin-04").exists())

    def test_no_positive_listener_no_attempt(self):
        self.setup_cycle("violation")
        self.ports.witness_positive=lambda t:dict(positive("b"*64),received=False)
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertFalse(self.user.stimulated)

    def test_schedule_and_duplicate_rejection(self):
        rows=[dict(case=v,phase="functional",slot=f"D1-F-{v}-{n:02}",rep=n)
              for v in ("violation","revoke") for n in range(1,11)]
        endpoints={r["slot"]:dict(TARGET,marker=w.sha(r["slot"])) for r in rows if r["case"]=="violation"}
        self.assertEqual(len(review.slots(dict(slots=rows),endpoints)),20)
        with self.assertRaises(ValueError):
            review.slots(dict(slots=rows[:-1]+rows[:1]),endpoints)

    def test_unexpected_controller_drift(self):
        patched=adapt.admit(OLD_ADMIT)
        self.assertIn("continuation.finish",patched)
        with self.assertRaises(ValueError):
            adapt.admit(patched)
        with self.assertRaises(ValueError):
            adapt.delivery("pass")

if __name__=="__main__":
    unittest.main(verbosity=2)
