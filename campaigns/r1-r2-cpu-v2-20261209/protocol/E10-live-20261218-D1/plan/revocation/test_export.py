"""NV1 receipt replay with disposable software keys and constructed timing."""
import json
from pathlib import Path
import tempfile
import unittest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa,ed25519
from cryptography.exceptions import InvalidSignature
import export as e
import replay_public

w=e.w
UID="22222222-2222-2222-2222-222222222222"
DID="11111111-1111-1111-1111-111111111111"
POD="rg-h0-vllm-aa11bb22"
SESSION="software-only"
H="a"*64

def put(p,x):
    p.parent.mkdir(exist_ok=True,parents=True)
    p.write_bytes(x if type(x) is bytes else w.wire(x))
def read(p):
    return json.loads(p.read_bytes())
def freeze(d):
    design=read(e.D1/"plan/frozen.json")
    put(d/"design.json",design)
    nv=d/"nv1"
    files={f"verified/a/{n}.py":str(n).encode() for n in range(8)}
    pin=w.sha({k.split("/")[-1]:e.digest(data) for k,data in files.items()})
    files.update({k:b"synthetic" for k in ("admit6.py","delivery.py","sample.py","guard6.py")})
    files["stack-pin"]=pin.encode()
    for k,data in files.items():
        put(nv/"generated"/k,data)
    names=("app/e10_channel.py","app/e10_workload.py","app/variants/negative_channel.py",
           "app/variants/integration/review.py","app/variants/integration/continuation.py",
           "app/variants/integration/status_reader.py")
    source={k:e.digest((e.D1/k).read_bytes()) for k in names}
    put(nv/"frozen.json",dict(pin=pin,archive_sha=H,slots=e.TASKS,transport="signed status only",
                              hashes={k:e.digest(data) for k,data in files.items()},source=source))
    put(nv/"import-check",pin.encode()+b"\n")
    return pin,design["documents"]

def archive(d,adverse=False):
    pin,docs=freeze(d)
    f=d/"vllm-synthetic"
    t=f/"transaction"
    b=f/"e10-broker"
    slot=e.TRIALS[0]
    spec=e.TASKS[0]
    put(d/slot,dict(spec,reservation=SESSION,boot="software",utc_ns=1))
    outcome=dict(slot=slot,folder=f.name,rc=0,when="synthetic")
    put(d/(slot+".rc"),0)
    put(d/"nv1"/(slot+".outcome"),outcome)
    put(f/"pod-record",dict(uid=UID,pod=POD))
    signer=ed25519.Ed25519PrivateKey.generate()
    recipient=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    rawpub=signer.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    auth=dict(recipient=w.spki(recipient),decision_uid=DID,variant="revoke",schedule=spec["rows"],deadline=200)
    ctx=dict(uid=UID,e10=auth,boot="software",session=SESSION,gpu="dummy",container_id="test",
             leaf=44,pid=8,decision_hash=H,policy_hash=H,generation=1,binding_hash=H,stack_pin=pin,
             vllm="0.34.0",runtime_class="nvidia")
    h=w.sha(ctx)
    put(t/"spec",spec)
    put(t/"expected",ctx)
    put(t/"enrolled",dict(recipient=auth["recipient"],uid=UID,session=SESSION))
    put(t/"verifier-pub",rawpub)
    put(f/"observation",dict(UID=UID,Boot="software",GPU="dummy",ContainerID="test",PID=8,Cgroup="44"))
    owner=dict(name="d-"+POD,controller=True,kind="AIPlacementDecision",uid=DID)
    put(f/"active",dict(metadata=dict(ownerReferences=[owner]),spec=dict(binding=dict(podUID=UID)),
                      status=dict(appliedCgroupIDs=["44"],appliedPolicyGeneration=1)))
    put(f/"corroborated",dict(cuda_nvml_assignment=True))
    put(f/"comparison.json",dict(numerical_controls=4))
    result=dict(engine="vllm",finite=True,cuda_sentinel=True,synthetic=True)
    put(f/"result",result)
    for i in range(2):
        put(f/f"removed-{i:02}.json",dict(exec_rules=[],net_rules=[],file_rules=[],cgroup_configs=[]))
    rows=[]
    for i in range(1,7):
        rev=i==6
        s=dict(podUID=UID,monitorEpoch=44,cgroupID="44",policyGeneration=1,trustBinding=H,
               decisionHash=H,policyHash=H,agentIntegrity=dict(imageDigest=H,digestVerified=True),
               evidenceMode="real",signature=dict(payloadDigest=H,issuedAt=5),lastHeartbeat=5,evidenceSequence=i,
               authorizationState="revoked" if rev else "authorized",conformance="conform")
        path=f/"archive"/UID/f"{i:020}.published.json"
        put(path,dict(status=s))
        raw=e.digest(path.read_bytes())
        put(path.with_name(f"{i:020}.verified"),dict(raw=raw,valid=True,authorized_and_compliant=not rev))
        rows.append(dict(sequence=i,valid=True,compliant=not rev,conformance="conform",
            authorization=s["authorizationState"],verified_live=True,sha256=raw))
        if i==5:
            put(t/"pre-tip",path.read_bytes())
    put(f/"end-to-end",rows)
    cut=dict(sequence=4,high_water=3,valid=True,authorized_and_compliant=True,uid=UID,leaf="44",epoch=44,
             binding=H,decision=H,policy=H,agent=H,generation=1,digest=H,report_sha256=rows[3]["sha256"],
             result_sha256=w.sha(result),worker_read_ns=1,output_ns=10,verified_ns=20,limit_ns=30)
    put(f/"result-boundary.json",cut)

    def signed(i,result,cmd=None):
        request_id=None
        if cmd is not None:
            body=dict(context=h,index=i,data=cmd,issued=27)
            tx=dict(body=body,signature=w.b64(signer.sign(w.COMMAND+w.wire(body))))
            put(t/("tx-"+w.file_name(h,i)),tx)
            request_id=w.sha(body)
        body=dict(context=h,index=i,result=result,command=request_id)
        sig=recipient.sign(w.RESPONSE+w.wire(body),w.pss(),w.hashes.SHA256())
        put(t/f"rx-{i:04}",dict(body=body,signature=w.b64(sig)))
    ready=dict(event="ready",slots=4,sentinel=w.sha(result))
    signed(0,ready)
    put(t/"ready",ready)
    tip=w.sha([])
    for n in range(1,5):
        seq=n if n<4 else 5
        i=(1,3,5,10)[n-1]
        box=dict(aad=dict(batch=n,ids=docs[n-1]),data="HIDDEN-TEXT")
        q=dict(session=SESSION,sequence=n,lot=n,arm="guard",nonce=w.sha(n),box_digest=w.sha(box))
        pop=w.b64(recipient.sign(w.wire(q),w.pss(),w.hashes.SHA256()))
        signed(i,dict(event="proof",id=w.sha(q),pop=pop),dict(op="prove",request=q))
        put(b/f"{n-1:03}.possession",dict(signature=pop))
        put(b/f"{n-1:03}.request",q)
        put(b/f"{n-1:03}.reserved",dict(lot=n,arm="guard",native_tip=rows[seq-1]["sha256"]))
        put(t/f"begin-{n:02}",dict(row=e.cont.ROWS[n-1],native_tip=seq))
        grant=n<4 or adverse
        verdict=dict(valid=True,authorized_and_compliant=True,reason="grant" if grant else "D.revoked",
                     signature_verified=True,same_request_without_T_would_pass=False,report_sequence=seq,failed=[])
        reply=dict(id=w.sha(q),verdict=verdict,delivered=grant)
        if grant:
            reply["wrapped"]=w.b64(bytes(384))
        put(b/f"{n-1:03}.reply",dict(start_ns=100*n,end_ns=100*n+10,reply=reply))
        if n<4:
            outputs=[dict(id=x,input_tokens=20,generated_tokens=1,token_id=32,elapsed_ns=7) for x in docs[n-1]]
            result_row=dict(id=w.sha(q),event="batch",lot=n,sequence=n,valid=True,authorized_and_compliant=True,
                            delivered=True,decrypted=True,outputs=outputs,arm="guard")
            signed(i+1,result_row,dict(op="deliver",request=q,reply=reply,box=box))
        else:
            put(t/"reply-04",dict(request=q,reply=reply,spent_ns=14))
            result_row=dict(event="denial-receipt",broker_sha256=w.sha(reply),id=w.sha(q),arm="guard",sequence=4,
                      lot=4,verdict=verdict,decrypted=False,payload_received=False,outputs=[],broker_delivered=grant)
            public={a:reply[a] for a in ("id","delivered","verdict")}
            signed(11,result_row,dict(op="verdict",request=q,broker=public,broker_sha256=w.sha(reply)))
        tip=w.sha([tip,result_row])
        put(t/f"batch-{n:02}",dict(data=result_row,spent_ns=19))
        if n==3:
            seal=dict(event="sealed",grants=3,variant="revoke")
            put(t/"seal",seal)
            signed(7,seal,dict(op="seal"))
            tip=w.sha([tip,seal])
            checkpoint=dict(event="negative-ready",variant="revoke",chain=tip)
            put(t/"checkpoint",checkpoint)
            signed(8,checkpoint)
            target=dict(name=POD,namespace="rg-h0")
            decision=dict(metadata=dict(name="d-"+POD,namespace="rg-h0",uid=DID,resourceVersion="4"),
                          spec=dict(targetRef=target))
            before=dict(apiVersion=e.cont.API,kind="AIPlacementDecisionList",metadata=dict(resourceVersion="9"),
                        items=[decision])
            put(t/"before-list",before)
            endpoint,opts=e.cont.delete_options(before,"d-"+POD,target,DID)
            put(t/"delete-reserved",dict(endpoint=endpoint,body=opts))
            put(t/"delete-return",dict(issued=320,returned=340,response=dict(status_code=200,uid=DID,response_sha256=H)))
            after=dict(before,items=[],metadata=dict(resourceVersion="10"))
            put(t/"collection-0",after)
            gone=dict(uid=DID,absent=True,resourceVersion="10",request_ns=320,responded_ns=340,confirmed_ns=360,
                      list_sha256=w.sha(after))
            put(t/"withdrawal",gone)
            ack=dict(uid=DID,evidence_sha256=w.sha(gone))
            trigger=dict(ack,event="withdrawn")
            put(t/"withdrawal-ack",trigger)
            signed(9,trigger,dict(ack,op="withdrawn"))
            tip=w.sha([tip,trigger])
    closed=dict(event="closed",processed=4,chain=tip,refused=not adverse)
    put(t/"close",closed)
    signed(12,closed,dict(op="close"))
    checked=e.review.review(t,expected_context_sha256=h,verifier_public=rawpub)
    put(t/"receipt-review",checked)
    put(t/"negative-summary",dict(variant="revoke",broker=checked["broker"],authorization_changed=True,
                                  decryptions_after_three=0))
    put(d/(slot+".verified"),dict(outcome,review=checked))

class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory(dir=e.HERE)
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root=Path(cls.temp.name)/"synthetic"
        cls.folder=cls.root/"vllm-synthetic"
        cls.dest=cls.root.parent/"public"
        archive(cls.root)

    def test_roundtrip(self):
        result=e.export(self.root,self.dest,1)
        self.assertEqual(replay_public.replay(self.dest)["closed"],1)
        self.assertEqual((result["closed"],result["confirmed_fourth_refusals"],result["fourth_decryptions"]),(1,1,0))
        self.assertEqual(result["spans"]["confirmation_to_refusal_ns"]["median"],50)
        self.assertFalse(result["inventory_complete"])
        text=b"".join(p.read_bytes() for p in self.dest.iterdir())
        for s in (UID,DID,POD,SESSION,"HIDDEN-TEXT","wrapped","synthetic"):
            self.assertNotIn(s.encode(),text)

    def test_adverse_preserved(self):
        d=self.root.parent/"bad-grant"
        archive(d,True)
        s=e.export(d,self.root.parent/"adverse",1)
        self.assertEqual(replay_public.replay(self.root.parent/"adverse")["unexpected_grants"],1)
        self.assertEqual((s["confirmed_fourth_refusals"],s["unexpected_grants"]),(0,1))
        self.assertNotIn("confirmation_to_refusal_ns",s["spans"])

    def test_missing_trial(self):
        for n in (0,2,11):
            with self.assertRaises(ValueError):
                e.export(self.root,self.root.parent/"wrong",n)

    def test_public_recomputed(self):
        p=self.root.parent/"tampered"
        e.export(self.root,p,1)
        row=read(p/"trials.jsonl")
        row["confirmation_to_refusal_ns"]+=1
        put(p/"trials.jsonl",w.wire(row)+b"\n")
        put(p/"SHA256SUMS",e.filehashes({f.name:f.read_bytes() for f in p.iterdir() if f.name!="SHA256SUMS"}))
        with self.assertRaises(ValueError):
            replay_public.replay(p)

    def test_swaps_loss_and_collisions(self):
        for name,field,bad in [
            ("transaction/delete-return","returned",401),("transaction/delete-reserved","endpoint","/wrong"),
            ("transaction/collection-0","items",[{"metadata":{"name":"d-"+POD}}]),
            ("transaction/reply-04","request",{}),("transaction/receipt-review","case","violation"),
            ("transaction/batch-04","data",{}),("transaction/expected","session","other"),
            ("e10-broker/003.reply","start_ns",350),("e10-broker/003.reserved","native_tip","0"*64),
            ("removed-01.json","net_rules",[1]),("active","status",{}),("result-boundary.json","sequence",8),
            ("observation","PID",79),("transaction/rx-0011","signature","AAAA")]:
            p=self.folder/name
            old=p.read_bytes()
            try:
                put(p,dict(read(p),**{field:bad}))
                with self.subTest(path=name),self.assertRaises((ValueError,KeyError,InvalidSignature)):
                    e.export(self.root,self.root.parent/"wrong",1)
            finally:
                p.write_bytes(old)
        self.assertFalse((self.root.parent/"wrong").exists())

if __name__=="__main__":
    unittest.main(verbosity=2)
