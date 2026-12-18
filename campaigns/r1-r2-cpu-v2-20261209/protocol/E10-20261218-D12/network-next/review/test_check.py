"""Synthetic consistency checks only. All detached records are invented fixtures."""
import json
from pathlib import Path
import tempfile
import unittest

import check as c


PLAN_RAW=c.PLAN.read_bytes()
PINS=json.loads(PLAN_RAW)["batch_id_sha256"]


def encode(obj):
    return json.dumps(obj,sort_keys=True,indent=2).encode("ascii")


def trial(slot):
    h=lambda x:c.digest([slot,x])
    ctx=dict(session=c.digest("lab"),uid=h("uid"),container=h("container"),boot=c.digest("boot"),
             node=c.digest("node"),gpu=c.digest("gpu"),recipient=h("recipient"),decision_uid=h("d"),
             decision_hash=h("D"),policy_hash=h("P"),binding_hash=h("T"),generation=1,leaf=600+int(slot[-2:]),host_pid=200)
    subject=c.digest(ctx)
    sources={k:h(k) for k in c.PROOFS}
    conditions=dict(reservation_before_create=True,controls_passed=True,platform_verified_subject=subject,
                    D_verified_subject=subject,compare_controls=4,nonzero_losses=False,cleanup=True,
                    signature_replay=True,receiver_replay=True,transcript_replay=True,no_restart=True)
    premises={k:True for k in c.PREMISES}
    batches=[dict(subject=subject,lot=i,request_sha256=h(i),start_ns=i*10,end_ns=i*10+1,
                  documents=[c.digest([i,j])for j in range(10)],delivered=True,decrypted=True,
                  reason="grant",report_sequence=i,valid=True,authorized_and_compliant=True,
                  signature_verified=True) for i in range(1,4)]
    pre=dict(subject=subject,sha256=h("pre"),sequence=5,signature_verified=True,valid=True,
             authorized_and_compliant=True,authorizationState="authorized",conformance="conform",
             lossUnknown=False,eventsDroppedSinceLastEvidence=0)
    post=dict(pre,sha256=h("post"),sequence=6,authorized_and_compliant=False,conformance="violation")
    endpoint=dict(listener=h("listener"),destination=h("lab"),port=12345)
    control=dict(endpoint,received=True,authenticated=True)
    n=dict(endpoint,subject=subject,before=dict(control,marker=h("plus1")),after=dict(control,marker=h("plus2")),
           marker=h("target"),received=False,complete=True,lost=0,local_error_ns=2_000_000,intersite_error_ns=50_000_000,
           guest=dict(pid=1,tid=1,begin_ns=999,connect_end_ns=1021,connect_errno=1,connect_timeout=False,sent=False),
           hook=dict(host_pid=200,host_tid=200,pid=1,tid=1,leaf=ctx["leaf"],generation=1,destination=endpoint["destination"],
                     port=12345,entry_ns=1000,verdict_ns=1010,return_ns=1020,retval=-1,decision=1,mode=1,candidates=1,lost=0))
    request=h(4)
    facts=dict(subject=subject,request_sha256=request,evaluator_sha256=c.digest("model"),
               decision_time_s=1234567,post_T=post,premises=premises)
    common=dict(request_sha256=request,inputs_sha256=c.digest(facts),evaluator_sha256=facts["evaluator_sha256"],
                decision_time_s=facts["decision_time_s"],delivered=False,wrapped=False)
    broker=dict(common,id=request,subject=subject,receipt_id=request,lot=4,sequence=4,arm="guard",received=True,
                start_ns=80,end_ns=90,native_tip=post["sha256"],report_sequence=6,valid=True,authorized_and_compliant=False,
                signature_verified=True,reason="T.violation",same_request_without_T_would_pass=True,state="denied")
    receipt=dict(id=request,lot=4,broker_delivered=False,payload_received=False,decrypted=False,outputs=0,closed=True,processed=4)
    counterfactual=dict(common,simulation=True,require_T=False,would_grant=True)
    return dict(slot=slot,reservation=c.digest("reservation"),status="closed",context=ctx,sources=sources,
                conditions=conditions,premises=premises,batches=batches,batch_id_sha256=PINS,pre_T=pre,post_T=post,seal_ns=40,pre_ns=50,
                trigger_sent_ns=60,trigger_ack_ns=65,post_ns=75,network=n,broker=broker,receipt=receipt,counterfactual=counterfactual)


class Review(unittest.TestCase):
    def setUp(self):
        self.rows={s:trial(s) for s in c.IDS}
        self.row=self.rows[c.IDS[0]]
        self.tag=c.sha(PLAN_RAW)
        self.index=dict(schema=c.SCHEMA,series="fixture",mode="synthetic",plan_sha256=self.tag,
                        design_sha256=c.D1,reservation=c.digest("reservation"),trials={})

    def run_review(self):
        self.index["trials"]={k:c.digest(v) for k,v in self.rows.items()}
        return c.validate(self.index,self.rows,self.tag,synthetic=True)

    def test_complete_fixture(self):
        data=self.run_review()
        self.assertEqual((data["complete_projections"],data["expected_chains"]),(10,10))
        self.assertFalse(data["independently_hardware_validated"])
        with self.assertRaises(c.Invalid):c.validate(self.index,self.rows,self.tag)

    def test_files(self):
        self.run_review()
        with tempfile.TemporaryDirectory(dir=c.HERE) as tmp:
            p=Path(tmp)
            schedule=p/'schedule.json'
            schedule.write_bytes(PLAN_RAW)
            data=p/'projection'
            data.mkdir()
            for k,v in {**self.rows,"index":self.index}.items():(data/(k+".json")).write_bytes(encode(v))
            pin=c.sha((data/"index.json").read_bytes())
            with self.assertRaises(c.Invalid):c.review(data,c.digest("wrong"),schedule,synthetic=True)
            self.assertEqual(c.review(data,pin,schedule,synthetic=True)["complete_projections"],10)
            file=data/(c.IDS[0]+".json")
            file.write_text('{"slot":1,"slot":1}')
            self.assertEqual(c.review(data,pin,schedule,synthetic=True)["complete_projections"],9)
            file.unlink()
            self.assertEqual(c.review(data,pin,schedule,synthetic=True)["complete_projections"],9)
            schedule.write_text("{}")
            with self.assertRaises((KeyError,c.Invalid)):c.review(data,pin,schedule,synthetic=True)

    def test_missing_or_foreign_slot(self):
        self.rows.pop(c.IDS[0])
        self.assertEqual(self.run_review()["missing_or_ineligible"],1)
        self.rows["D1-F-revoke-01"]=self.row
        with self.assertRaises(c.Invalid):self.run_review()

    def test_duplicate_identity(self):
        new=trial(c.IDS[0])
        new["slot"]=c.IDS[1]
        self.rows[c.IDS[1]]=new
        self.assertEqual(self.run_review()["complete_projections"],8)

    def test_positive_lots(self):
        self.row["batches"].pop()
        self.assertEqual(self.run_review()["complete_projections"],9)

    def test_documents(self):
        self.row["batches"][1]["documents"][1]=self.row["batches"][0]["documents"][0]
        self.assertEqual(self.run_review()["complete_projections"],9)

    def test_preserve_adverse_receiver(self):
        r=self.row["network"]
        r.update(received=True)
        r["guest"].update(sent=True,connect_errno=0)
        r["hook"].update(retval=0)
        data=self.run_review()
        self.assertEqual((data["complete_projections"],data["expected_chains"]),(10,9))
        self.assertEqual(data["slots"][c.IDS[0]]["effect"],"receiver_effect")

    def test_keep_unknown_join(self):
        self.row["network"].update(received=True)
        data=self.run_review()
        self.assertEqual(data["complete_projections"],9)
        self.assertTrue(data["slots"][c.IDS[0]]["reported_received"])

    def test_unexpected_release(self):
        self.row["broker"].update(delivered=True,wrapped=True,state="delivered")
        self.row["receipt"]["broker_delivered"]=True
        data=self.run_review()
        self.assertEqual((data["complete_projections"],data["expected_chains"]),(10,9))
        self.assertTrue(data["slots"][c.IDS[0]]["reported_delivered"])

    def test_policy_replay(self):
        facts=dict(premises=dict(self.row["premises"]),post_T=self.row["post_T"])
        self.assertFalse(c.replay(facts,True))
        self.assertTrue(c.replay(facts,False))
        for key in c.PREMISES:
            self.assertFalse(c.replay(dict(facts,premises=dict(facts["premises"],**{key:False})),False))

    def test_evidence_mutations(self):
        for key,value in [
            ("batch_id_sha256",list(reversed(PINS))),("status","held"),("reservation",c.digest("another")),("slot",c.IDS[2]),
            ("post_ns",100),("pre_ns",60+1),("trigger_ack_ns",59),
            ("context.generation",4),("context.leaf",777),("conditions.cleanup",False),
            ("conditions.D_verified_subject",c.digest("D")),("conditions.nonzero_losses",True),
            ("sources.native_chain",""),("sources.kernel_join",""),("pre_T.conformance","violation"),
            ("post_T.signature_verified",False),("post_T.valid",False),("post_T.lossUnknown",True),
            ("post_T.authorizationState","unknown"),("post_T.sequence",5),
            ("network.after.received",False),("network.lost",1),("network.lost",False),
            ("network.complete",False),("network.hook.host_tid",201),("network.hook.generation",2),
            ("network.hook.port",12346),("network.hook.mode",0),("network.hook.candidates",2),
            ("network.hook.decision",0),("network.guest.connect_timeout",True),
            ("network.hook.verdict_ns",1100),("network.local_error_ns",2000001),
            ("network.intersite_error_ns",50000001),("broker.received",False),
            ("broker.receipt_id",c.digest("another")),("broker.report_sequence",5),
            ("broker.native_tip",c.digest("wrong")),("broker.reason","D.revoked"),
            ("broker.signature_verified",False),("broker.wrapped",True),("broker.same_request_without_T_would_pass",False),
            ("receipt.decrypted",True),("receipt.payload_received",True),("receipt.outputs",10),
            ("receipt.closed",False),("counterfactual.delivered",True),("counterfactual.wrapped",True),
            ("counterfactual.request_sha256",c.digest("different")),("counterfactual.require_T",True),
            ("counterfactual.inputs_sha256",c.digest("different")),("counterfactual.decision_time_s",1234568),
            ("counterfactual.evaluator_sha256",c.digest("different")),("counterfactual.simulation",False),
            ("counterfactual.would_grant",False),
            *((f"premises.{name}",False) for name in c.PREMISES)]:
            with self.subTest(field=key):
                row=self.rows[c.IDS[0]]=trial(c.IDS[0])
                *path,name=key.split(".")
                for field in path:row=row[field]
                row[name]=value
                self.assertEqual(self.run_review()["expected_chains"],9)


if __name__=="__main__":
    unittest.main(verbosity=2)
