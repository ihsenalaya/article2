"""Synthetic D1 archive. No GPU, private dataset, KBS or hardware credentials."""
from pathlib import Path
import tempfile
import time
import unittest
import secrets
import itertools
from unittest.mock import patch
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519,rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import cost
from cost import w,dump
import e10_channel

def put(p,x):
    p.write_bytes(x if type(x) is bytes else w.wire(x))

def synth(folder,slots,docs):
    # Synthetic timestamps must remain ordered on Windows as well as Linux.
    # This fixture never supplies a clock to an acquisition or the replay validator.
    with patch.object(w.time, "monotonic_ns", side_effect=itertools.count(100,50).__next__):
        return build_synthetic(folder,slots,docs)

def build_synthetic(folder,slots,docs):
    root,broker=folder/"transaction",folder/"e10-broker"
    root.mkdir(parents=True)
    broker.mkdir()
    key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    signer=ed25519.Ed25519PrivateKey.generate()
    recipient=w.spki(key)
    schedule=[cost.row(s) for s in slots]
    auth=dict(recipient=recipient,schedule=schedule,deadline=int(time.time())+600)
    expected=dict(session="test-only",uid="synthetic-pod",e10=auth)
    put(root/"verifier-pub",signer.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
    put(root/"expected",expected)
    put(root/"enrolled",dict(recipient=recipient,uid=expected["uid"],session=expected["session"]))
    put(root/"spec",dict(engine="vllm",rows=schedule))
    put(broker/"schedule.json",dict(plan=auth,rows=schedule))
    def predict(group,ids):
        return [dict(id=i,product=cost.PRODUCTS[0],input_tokens=27,generated_tokens=1,token_id=32,
                     elapsed_ns=1) for i in ids]
    guest=w.Recipient(expected,signer.public_key(),key,predict)
    sentinel=dict(engine="vllm",cuda_sentinel=True,finite=True,synthetic=True)
    put(folder/"result",sentinel)
    put(root/"rx-0000",guest.ready(sentinel))
    def send(name,frame):
        put(root/("tx-"+name),frame)
        put(root/f"rx-{guest.index:04}",guest.step(frame))
    host=e10_channel.ControllerChannel(expected,signer,send,lambda n:(root/f"rx-{n:04}").read_bytes())
    put(root/"ready",host.ready())
    for i,r in enumerate(schedule):
        lot=r["lot"]
        put(root/f"begin-{i+1:02}",dict(row=r))
        put(broker/f"{i:03}.reserved",r)
        ids=docs[lot-1]
        aad=dict(batch=lot,ids=ids)
        dek=AESGCM.generate_key(256)
        iv=secrets.token_bytes(12)
        plain=w.wire([dict(id=x,text="SYNTHETIC-PRIVATE") for x in ids])
        box=dict(aad=aad,data=w.b64(iv+AESGCM(dek).encrypt(iv,plain,w.wire(aad))))
        q=dict(session=expected["session"],sequence=i+1 if slots[0]["phase"]=="valid" else 1+i//2,
               nonce=secrets.token_hex(32),box_digest=w.sha(box),**r)
        put(broker/f"{i:03}.request",q)
        pop=host.recipient_proof(w.wire(q))
        put(broker/f"{i:03}.possession",dict(signature=pop))
        verdict=dict(valid=True,authorized_and_compliant=True,reason="grant",
                     signature_verified=r["arm"]=="guard",report_sequence=i+1)
        reply=dict(id=w.sha(q),wrapped=w.b64(key.public_key().encrypt(dek,w.oaep(q))),delivered=True,verdict=verdict)
        put(broker/f"{i:03}.reply",dict(reply=reply,start_ns=i*100+10,end_ns=i*100+60))
        result=host.deliver(q,reply,box)
        put(root/f"batch-{i+1:02}",dict(data=result,spent_ns=1000000000))
    put(root/"close",host.close())

class TestCost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.folder=Path(cls.tmp.name)
        cls.cycle=cls.folder/"private"
        cls.public=cls.folder/"public"
        slots,docs=cost.plan("pilot")
        synth(cls.cycle,slots,docs)
        cls.stats=cost.export("pilot",cls.public,[cls.cycle])
        cls.records=[cost.c.v.parse(l) for l in (cls.public/"arms.jsonl").read_bytes().splitlines()]
        cls.manifest=cost.evidence(cls.public,"manifest.json")
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_roundtrip(self):
        self.assertEqual(self.stats,cost.replay(self.public))
        self.assertEqual((self.stats["document_pairs"],self.stats["classifications"],self.stats["key_deliveries"]),(20,40,4))
        text=b"".join(p.read_bytes() for p in self.public.iterdir())
        for s in [b"test-only",b"synthetic-pod",b"SYNTHETIC-PRIVATE",b"wrapped",b"session",b"recipient_key"]:
            self.assertNotIn(s,text)
        self.assertFalse(self.stats["hardware_qualification"])

    def test_invalid_command(self):
        p=next((self.cycle/"transaction").glob("tx-*"))
        before=p.read_bytes()
        try:
            packet=w.readwire(before)
            packet["body"]["issued"]-=1
            put(p,packet)
            with self.assertRaises(InvalidSignature):
                cost.export("pilot",self.folder/"bad",[self.cycle])
        finally:
            put(p,before)

    def test_partial_pairs_and_ambiguity(self):
        body=b"".join(dump(x) for x in self.records[:2])
        r=cost.analyze(self.manifest,body)
        self.assertFalse(r["complete_inventory"])
        self.assertNotIn("ci95_ns",r["effects"]["classification_ns"])
        for items in (self.records[:1],self.records[::-1],self.records[:2]*2):
            with self.assertRaises(ValueError):
                cost.analyze(self.manifest,b"".join(dump(x) for x in items))
        with self.assertRaises(ValueError):
            cost.analyze(self.manifest,body.replace(b'"release_ns":50',b'"release_ns":-1'))

    def test_synthetic_main(self):
        slots,_=cost.plan("main")
        rows=[]
        for i,s in enumerate(slots):
            template=next(r for r in self.records if r["arm"]==s["arm"])
            rows.append(dict(template,cycle=1+i//2,slot=s["slot"],lot=s["lot"],rep=s["rep"],position=s["position"]))
        m=dict(self.manifest,phase="main",private_commitments=[w.sha(i) for i in range(30)])
        stats=cost.analyze(m,b"".join(dump(r) for r in rows))
        self.assertEqual(stats["document_pairs"],300)
        self.assertEqual(stats["classifications"],600)
        self.assertEqual(stats["effects"]["classification_ns"]["ci95_ns"],[0,0])

    def test_discordance_retained(self):
        one=self.records[0]
        body=dump(dict(one,documents=[dict(one["documents"][0],token_id=33)]+one["documents"][1:]))+dump(self.records[1])
        self.assertEqual(cost.analyze(self.manifest,body)["discordant_outputs"],1)

    def test_archived_valid_prefix(self):
        private=self.folder/"cpu-only"
        wdir=private/"vllm-test"
        nam="D1-F-valid-01"
        slots,docs=cost.plan("valid")
        synth(wdir,slots[:10],docs)
        put(private/"design.json",cost.evidence(Path(__file__).resolve().parent,"frozen.json"))
        spec=cost.evidence(wdir/"transaction","spec")
        spec["uid_slot"]=nam
        put(wdir/"transaction/spec",spec)
        put(private/nam,dict(spec,boot="example",reservation="test"))
        put(private/(nam+".rc"),b"0")
        tip=cost.evidence(wdir/"transaction","close")["chain"]
        put(private/(nam+".verified"),dict(uid="synthetic-pod",folder=wdir.name,tip=tip,lots=10,requests=100))
        put(wdir/"pod-record",dict(uid="synthetic-pod"))
        put(wdir/"corroborated",dict(cuda_nvml_assignment=True))
        put(wdir/"comparison.json",dict(numerical_controls=4))
        for i in range(2):
            put(wdir/f"removed-{i:02}.json",{})
        paths=cost.archived(private,"valid")
        r=cost.export("valid",self.folder/"valid-prefix",paths)
        self.assertEqual((r["valid_sessions"],r["classifications"],r["key_deliveries"]),(1,100,10))
        self.assertFalse(r["complete_inventory"])
        put(private/"D1-F-valid-03.verified",{})
        with self.assertRaises(ValueError):
            cost.archived(private,"valid")

if __name__=="__main__":
    unittest.main(verbosity=2)
