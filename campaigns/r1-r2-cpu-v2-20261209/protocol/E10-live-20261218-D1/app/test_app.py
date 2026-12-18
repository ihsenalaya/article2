"""D1 host/guest integration replay. Synthetic inputs, local cryptography, no cloud or CUDA."""
import hashlib
import importlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = Path(__file__).resolve().parent
PROTO = HERE.parents[1]
sys.path[:0] = [str(HERE), str(PROTO/"H100-launch-20261218-A11")]
import e10_workload as w
import e10_channel as ch
import overlay

class WorkloadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import assemble11
        cls.temp = tempfile.TemporaryDirectory(dir=HERE)
        cls.addClassCleanup(cls.temp.cleanup)
        cls.out = Path(cls.temp.name) / "generated"
        assemble11.build(cls.out)
        cls.initial = (cls.out / "stack-pin").read_text()
        cls.changed = overlay.apply(cls.out)
        sys.path.insert(0,str(cls.out/"verified"/"H100-R5-20261217"))
        cls.pre = importlib.import_module("preflight")
        cls.adapter = cls.pre.model_adapter
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.signer = ed25519.Ed25519PrivateKey.generate()

    def setUp(self):
        self.open()

    def open(self, schedule=None, count=1, **fields):
        self.generated = 0
        self.sentinel = dict(engine="vllm", synthetic=True)
        self.plan = dict(recipient=w.spki(self.key), deadline=int(time.time())+600)
        if schedule is None:
            self.plan.update(arm="guard", first=1, count=count)
        else:
            self.plan.update(schedule=schedule)
        self.plan.update(fields)
        self.expected = dict(uid="pod", session=secrets.token_hex(32), leaf=404, e10=self.plan)
        self.user = self.adapter.Recipient(self.expected, self.signer.public_key(), self.key, self.predict)
        self.trace = [self.user.ready(self.sentinel)]
        self.sent = []
        self.host = ch.ControllerChannel(self.expected, self.signer, self.send, self.trace.__getitem__)
        self.host.ready()

    def predict(self, docs, ids):
        def generate(text):
            self.generated += 1
            return "A", 44, [32], -0.5
        return self.adapter.classify(docs,ids,generate)

    def send(self, name, data):
        self.assertEqual(name, w.file_name(w.sha(self.expected),len(self.trace)))
        self.sent.append(data)
        self.trace.append(self.user.step(data))

    def fixture(self, n=1, lot=1, arm="guard", deny=False, duplicate=False):
        docs = [dict(id=w.sha(i), text="synthetic text never logged") for i in range(10)]
        if duplicate:
            docs[9] = docs[0]
        aad = dict(ids=[d["id"] for d in docs],batch=lot)
        self.aes = os.urandom(32)
        iv = os.urandom(12)
        box = dict(aad=aad, data=w.b64(iv + AESGCM(self.aes).encrypt(iv, w.wire(docs), w.wire(aad))))
        q = dict(session=self.expected["session"], sequence=n, lot=lot, arm=arm,
                 nonce=secrets.token_hex(32), box_digest=w.sha(box))
        v = dict(valid=True, authorized_and_compliant=not deny, signature_verified=(arm=="guard"),
                 reason="T.violation" if deny else "grant")
        reply = dict(id=w.sha(q),verdict=v,delivered=not deny)
        if not deny:
            reply.update(wrapped=w.b64(self.key.public_key().encrypt(self.aes,w.oaep(q))))
        return q,reply,box

    def prove(self,q):
        pop = self.host.recipient_proof(w.wire(q))
        self.key.public_key().verify(w.un64(pop),w.wire(q),w.pss(),hashes.SHA256())

    def test_exact_overlay_pin_and_identity(self):
        self.assertNotEqual(self.initial,self.pre.manifest())
        self.assertEqual(self.pre.manifest(), (self.out/"stack-pin").read_text())
        self.assertEqual(len(self.changed),7)
        self.assertIn('action == "E10"', (self.out/"dispatchD1.py").read_text())
        self.assertIn("pin['action'] == 'E10'", (self.out/"handler11.py").read_text())
        self.assertEqual((self.out/"e10_workload.py").read_bytes(),(HERE/"e10_workload.py").read_bytes())
        self.assertEqual(self.adapter.spki(self.key),self.plan["recipient"])
        with self.assertRaises(ValueError):
            overlay.apply(self.out)

    def test_actual_dispatch_fails_before_load_if_not_approved(self):
        with patch.object(self.adapter,"Engine",side_effect=AssertionError), patch.dict(os.environ,
               RG_H0_STACK_SHA256=self.pre.manifest(),RG_AUTHORIZED_PHASE="E10",RG_H0_PROFILE="E10-D1"):
            with self.assertRaises((ValueError, KeyError)):
                self.pre.dispatch("E10",Path("."),{},'00'*32,dict(self.expected,profile="E10-D1",
                    stack_pin=self.pre.manifest()),Path("never-created"),lambda: {})
            with self.assertRaises(ValueError):
                self.pre.validate({},'00'*32,self.expected,time.time(),"H0-vllm")

    def test_ten_batches_and_signed_exit(self):
        self.open(count=10)
        for lot in range(1,11):
            q,reply,box = self.fixture(n=lot,lot=lot)
            self.prove(q)
            a = self.host.deliver(q,reply,box)
            self.assertTrue(a["decrypted"])
            self.assertEqual(len(a["outputs"]),10)
            self.assertNotIn(w.b64(self.aes).encode(),b"".join(self.trace+self.sent))
        self.assertEqual(self.generated,100)
        self.assertEqual(self.host.close()["processed"],10)
        self.host.confirm_result(self.sentinel)
        with self.assertRaises(ValueError):
            self.host.confirm_result(dict(self.sentinel,drift=True))
        self.assertNotIn(b"synthetic text",b"".join(self.trace+self.sent))
        self.assertNotIn(b"PRIVATE KEY",b"".join(self.trace+self.sent))

    def test_denial_after_three_grants(self):
        self.open(count=10)
        for lot in range(1,5):
            q,reply,box = self.fixture(n=lot,lot=lot,deny=lot==4)
            self.prove(q)
            a = self.host.deliver(q,reply,None if lot==4 else box)
        self.assertFalse(a["decrypted"])
        self.assertEqual(a["outputs"],[])
        self.assertNotIn("unwrap_start_ns",a)
        self.assertEqual(self.generated,30)
        with self.assertRaises(ValueError):
            self.prove(self.fixture(n=5,lot=5)[0])
        self.assertTrue(self.host.close()["refused"])

    def test_repeated_cost_arm_fixed_order(self):
        order=[dict(lot=2,arm=a) for a in ("control","guard","guard","control")]
        self.open(schedule=order)
        for i,k in enumerate(order):
            q,reply,box=self.fixture(i+1,**k)
            self.prove(q)
            self.host.deliver(q,reply,box)
        self.assertEqual(self.host.close()["processed"],4)
        self.assertEqual(self.generated,40)

    def test_cross_session_wrong_lot_arm(self):
        q,reply,box=self.fixture()
        for bad in (dict(session="other"),dict(lot=2),dict(arm="control"),dict(sequence=True)):
            with self.assertRaises(ValueError):
                self.prove(dict(q,**bad))
        self.assertFalse(self.sent)

    def test_no_proof_for_wrong_signer(self):
        self.host.signing_key=ed25519.Ed25519PrivateKey.generate()
        with self.assertRaises(InvalidSignature):
            self.prove(self.fixture()[0])
        self.assertIsNone(self.user.pending)

    def test_no_replay_no_early_close(self):
        with self.assertRaises(ValueError):
            self.host.close()
        q,reply,box=self.fixture()
        self.prove(q)
        with self.assertRaises(ValueError):
            self.user.step(self.sent[-1])
        self.host.deliver(q,reply,box)
        with self.assertRaises(ValueError):
            self.user.step(self.sent[-1])

    def test_command_integrity_and_deadline(self):
        q,_,_=self.fixture()
        self.prove(q)
        changed=json.loads(self.sent[0])
        changed["body"]["data"]["request"]["arm"]="control"
        with self.assertRaises(InvalidSignature):
            self.user.step(w.wire(changed))
        self.user.deadline=0
        with self.assertRaises(ValueError):
            self.user.step(self.sent[0])

    def test_duplicate_and_altered_response(self):
        a=self.trace[0]
        self.assertEqual(ch.extract(b"text\nE10 "+a+b"\n",0),a)
        with self.assertRaises(ValueError):
            ch.extract((b"E10 "+a+b"\n")*2,0)
        changed=json.loads(a)
        changed["body"]["result"]["slots"]=999
        with self.assertRaises(InvalidSignature):
            w.decode_response(w.wire(changed),self.key.public_key(),w.sha(self.expected),0,None)

    def test_conflicting_release_flags_and_incorrect_grant(self):
        for updates in (dict(signature_verified=False),dict(valid=False),dict(reason="T.violation"),
                        dict(authorized_and_compliant=False)):
            self.open()
            q,reply,box=self.fixture()
            reply["verdict"].update(updates)
            self.prove(q)
            with self.assertRaises(ValueError):
                self.host.deliver(q,reply,box)
            self.assertEqual(self.generated,0)
            self.assertTrue(self.host.failed)

    def test_no_delivery_without_pop_and_expiry(self):
        q,reply,box=self.fixture()
        with self.assertRaises(ValueError):
            self.host.deliver(q,reply,box)
        self.prove(q)
        self.user.expires=0
        with self.assertRaises(ValueError):
            self.host.deliver(q,reply,box)

    def test_invalid_key_tag_digest_and_duplicates(self):
        for failure in ("key","tag","digest","duplicate","label"):
            self.open()
            q,reply,box=self.fixture(duplicate=failure=="duplicate")
            if failure=="tag":
                box["data"]=w.b64(os.urandom(40))
                q["box_digest"]=w.sha(box)
                reply.update(id=w.sha(q),wrapped=w.b64(self.key.public_key().encrypt(self.aes,w.oaep(q))))
            elif failure=="key":
                reply["wrapped"]=w.b64(self.key.public_key().encrypt(os.urandom(32),w.oaep(q)))
            elif failure=="digest":
                box["data"]=w.b64(os.urandom(50))
            elif failure=="label":
                reply["wrapped"]=w.b64(self.key.public_key().encrypt(self.aes,w.oaep(dict(q,lot=2))))
            self.prove(q)
            with self.assertRaises((ValueError,InvalidTag)):
                self.host.deliver(q,reply,box)
            self.assertEqual(self.generated,0)

    def test_recipient_binds_identity(self):
        a=w.key_name("s","u",1)
        self.assertEqual(a,w.key_name("s","u","1"))
        for args in (("x","u",1),("s","v",1),("s","u",2)):
            self.assertNotEqual(a,w.key_name(*args))
        with self.assertRaises(ValueError):
            self.open(recipient=w.spki(rsa.generate_private_key(public_exponent=65537,key_size=2048)))

if __name__=="__main__":
    unittest.main(verbosity=2)
