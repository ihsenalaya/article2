"""Offline test of the actual generated negative branch. No network or GPU."""
import io
import os
from pathlib import Path
import secrets
import sys
import tempfile
import time
import unittest
from unittest.mock import patch,MagicMock

from cryptography.hazmat.primitives.asymmetric import ed25519,rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parents[2]/"H100-launch-20261218-A11")]
import assemble11
import negative_channel
import negative_overlay
import e10_workload as w

class TestNegative(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp=tempfile.TemporaryDirectory(dir=HERE)
        cls.addClassCleanup(temp.cleanup)
        cls.out=Path(temp.name)/"out"
        assemble11.build(cls.out)
        negative_overlay.apply(cls.out)
        sys.path.insert(0,str(cls.out/"verified"/"H100-R5-20261217"))
        import preflight
        cls.g=preflight.model_adapter
        cls.pre=preflight
        cls.key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
        cls.signer=ed25519.Ed25519PrivateKey.generate()
        cls.target=dict(ipv4="10.24.20.100",port=32181,marker=secrets.token_hex(32))
        cls.decision="1"*8+"-1111-1111-1111-"+"1"*12

    def send(self,name,data):
        self.sent.append(data)
        self.trace.append(self.user.step(data))

    def open(self,variant="violation"):
        self.calls=0
        self.sentinel={"engine":"vllm","fixture":True}
        plan=dict(recipient=w.spki(self.key),deadline=int(time.time()+90),first=1,count=4,
                  arm="guard",variant=variant)
        if variant=="violation":
            plan["witness"]=self.target
        else:
            plan["decision_uid"]=self.decision
        self.ctx=dict(session=secrets.token_hex(32),uid="pod",leaf=95,e10=plan)
        def fake(docs,ids):
            def predict(text):
                self.calls+=1
                return ("A",20,[32],-0.1)
            return self.g.classify(docs,ids,predict)
        self.user=self.g.NegativeRecipient(self.ctx,self.signer.public_key(),self.key,fake)
        self.sent=[]
        self.trace=[self.user.ready(self.sentinel)]
        self.h=negative_channel.NegativeChannel(self.ctx,self.signer,self.send,self.trace.__getitem__)
        self.h.ready()

    def fixture(self,n,reason="grant"):
        docs=[{"id":w.sha([n,i]),"text":"synthetic"} for i in range(10)]
        aad=dict(batch=n,ids=[d["id"] for d in docs])
        iv,key=os.urandom(12),os.urandom(32)
        box=dict(aad=aad,data=w.b64(iv+AESGCM(key).encrypt(iv,w.wire(docs),w.wire(aad))))
        q=dict(session=self.ctx["session"],sequence=n,lot=n,arm="guard",nonce=secrets.token_hex(32),box_digest=w.sha(box))
        v=dict(reason=reason,valid=True,authorized_and_compliant=reason!="T.violation",signature_verified=True,
               same_request_without_T_would_pass=reason=="T.violation",report_sequence=n+9,failed=[])
        reply=dict(id=w.sha(q),verdict=v,delivered=reason=="grant")
        if reply["delivered"]:
            reply["wrapped"]=w.b64(self.key.public_key().encrypt(key,w.oaep(q)))
        return q,reply,box

    def first_three(self):
        for n in range(1,4):
            q,reply,box=self.fixture(n)
            self.h.recipient_proof(w.wire(q))
            receipt=self.h.deliver(q,reply,box)
            self.assertTrue(receipt["decrypted"])
        self.assertEqual(self.calls,30)
        self.h.seal()
        self.assertIsNone(self.user.classify_one)

    def retire(self):
        self.trace.append(self.user.finalized_frame())
        self.h.after_fence(self.sentinel)

    def witness(self,error):
        socket=MagicMock()
        socket.return_value.__enter__.return_value.connect.side_effect=error
        with patch.object(self.g.socket,"socket",socket):
            row=self.h.witness()
        socket.return_value.__enter__.return_value.connect.assert_called_once_with(
            (self.target["ipv4"],self.target["port"]))
        if error is not None:
            socket.return_value.__enter__.return_value.sendall.assert_not_called()
        else:
            socket.return_value.__enter__.return_value.sendall.assert_called_once_with(
                (self.target["marker"]+"\n").encode())
        return row

    def last(self,reason):
        q,reply,box=self.fixture(4,reason)
        self.h.recipient_proof(w.wire(q))
        with patch.object(self.g,"AESGCM",side_effect=AssertionError("unexpected decrypt")):
            receipt=self.h.deliver(q,reply,box)
        self.assertFalse(receipt["decrypted"])
        self.assertFalse(receipt["payload_received"])
        self.assertNotIn(box["data"].encode(),self.sent[-1])
        if "wrapped" in reply:
            self.assertNotIn(reply["wrapped"].encode(),self.sent[-1])
        self.assertEqual(self.calls,30)
        self.h.close()
        self.h.confirm_result(self.sentinel)
        return negative_channel.classification(self.h.variant,receipt)

    def test_numeric_stage_and_signal_order(self):
        self.assertEqual(self.pre.manifest(),(self.out/"stack-pin").read_text())
        self.open()
        self.first_three()
        self.g._negative=self.user
        output=io.StringIO()
        with patch("sys.stdout",output),patch.object(self.g,"guest_read",side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                self.pre.wait_for_retirement(self.sentinel,limit=1)
        lines=output.getvalue().splitlines()
        self.assertTrue(lines[0].startswith("H0 awaiting retirement "))
        self.assertTrue(lines[2].startswith("E10 "))
        self.assertIn("negative-ready",lines[2])
        self.assertFalse(self.user.stimulated)

    def test_witness(self):
        self.open()
        self.first_three()
        self.retire()
        row=self.witness(PermissionError(1,"EPERM"))
        self.assertEqual(row["connect_errno"],1)
        self.assertFalse(row["sent"])
        self.assertEqual(self.last("T.violation"),"T.violation")

    def test_revoke(self):
        self.open("revoke")
        self.first_three()
        self.retire()
        event=dict(uid=self.decision,absent=True,resourceVersion="61",request_ns=1,confirmed_ns=2)
        with self.assertRaises(ValueError):
            self.h.withdrawal(self.decision,dict(event,absent=False))
        self.h.withdrawal(self.decision,event)
        self.assertEqual(self.last("D.revoked"),"D.revoked")

    def test_unexpected_delivery_is_preserved_and_quarantined(self):
        self.open()
        self.first_three()
        self.retire()
        row=self.witness(None)
        self.assertTrue(row["sent"])
        self.assertEqual(self.last("grant"),"unexpected_grant")

    def test_timeout_not_eperm_and_different_reason(self):
        self.open()
        self.first_three()
        self.retire()
        row=self.witness(TimeoutError())
        self.assertIsNone(row["connect_errno"])
        self.assertTrue(row["connect_timeout"])
        self.assertEqual(self.last("D.revoked"),"different_reason")

    def test_cannot_skip_phase_reuse_or_resume(self):
        self.open()
        with self.assertRaises(ValueError):
            self.h.seal()
        self.first_three()
        with self.assertRaises(ValueError):
            self.h.witness()
        self.retire()
        q,reply,box=self.fixture(4)
        with self.assertRaises(ValueError):
            self.h.recipient_proof(w.wire(q))
        self.witness(PermissionError(1,"EPERM"))
        with self.assertRaises(ValueError):
            self.h.witness()
        with self.assertRaises(ValueError):
            self.user.consume(q,reply,box)
        self.last("T.violation")
        with self.assertRaises(ValueError):
            self.user.step(self.sent[-1])

    def test_never_connect_outside_private_witness(self):
        self.open()
        for ip in ("127.0.0.1","169.254.169.254","0.0.0.0","ff02::1","192.0.2.1","example.invalid"):
            plan=dict(self.h.plan,witness=dict(self.target,ipv4=ip))
            with self.assertRaises(ValueError):
                self.g.witness_target(plan,self.h.rows)

    def test_reject_signed_payload_four(self):
        self.open()
        self.first_three()
        self.retire()
        self.witness(PermissionError(1,"EPERM"))
        q,reply,box=self.fixture(4)
        self.h.recipient_proof(w.wire(q))
        with self.assertRaises(ValueError):
            self.h._invoke(dict(op="deliver",request=q,reply=reply,box=box))
        self.assertEqual(self.calls,30)

if __name__=="__main__":
    unittest.main(verbosity=2)
