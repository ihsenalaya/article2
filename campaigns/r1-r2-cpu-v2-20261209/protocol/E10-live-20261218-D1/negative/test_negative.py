"""CPU-only tests for the deny-only processor. No real request or key release."""
from pathlib import Path
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from negative import Journal, canon, companion_controls, raw, sha
from common import b64, pub, pss
from native import countersign_bytes
from verify_ledger import verify

HERE = Path(__file__).resolve().parent


class Negative(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_published_summary_and_mutation(self):
        self.assertTrue((HERE/"A11-offline-01"/"negative-ledger.jsonl").is_file(), "missing mandatory A11 control ledger")
        ref = HERE/"A11-offline-01"
        self.assertTrue(verify(ref)["valid_chain"])
        ledger = "negative-ledger.jsonl"
        (self.root/ledger).write_bytes((ref/ledger).read_bytes().replace(b"reserved",b"suppressed",1))
        (self.root/"summary.json").write_bytes((ref/"summary.json").read_bytes())
        with self.assertRaises(ValueError):
            verify(self.root)

    def test_refuse_reserved_or_duplicate_rows(self):
        j = Journal(self.root/"journal")
        j.test("case","1"*64,"method",lambda:dict(reason="denied"))
        with self.assertRaises(ValueError):
            j.test("case","1"*64,"method",lambda:dict(reason="denied"))
        with self.assertRaises(FileExistsError):
            Journal(self.root/"journal")

    def test_challenges_without_delivery(self):
        receiver = rsa.generate_private_key(public_exponent=65537,key_size=3072)
        signer = ec.generate_private_key(ec.SECP256R1())
        key = pub(receiver)
        point = signer.public_key().public_bytes(serialization.Encoding.X962,
                  serialization.PublicFormat.UncompressedPoint).hex()
        ctx = dict(ID="synthetic",Nonce="1"*64,Decision="2"*64,Policy="3"*64,
                   Cgroup="123",UID="test",Node="unit",Generation=7,Recipient=sha(raw(key)))
        en = dict(session=ctx,binding="4"*64,challenge="5"*64,evidence="6"*64)
        q = dict(session="synthetic",nonce="7"*64,box_digest="8"*64,arm="guard",sequence=1,lot=6)
        report = canon(dict(spec=dict(nodeName="unit"),status=dict(decisionHash=ctx["Decision"],
                 policyHash=ctx["Policy"],cgroupID=ctx["Cgroup"],podUID=ctx["UID"],policyGeneration=7,
                 trustBinding=en["binding"],evidenceMode="real",evidenceSequence=3)))
        pop = b64(receiver.sign(canon(q),pss(),hashes.SHA256()))
        sig = b64(signer.sign(countersign_bytes(en,report,q),ec.ECDSA(hashes.SHA256())))
        answer = dict(signature=sig,native_sha256=sha(report))
        host = dict(input=dict(Request=q,ReportSequence=3),answer=answer)
        records = {"000.request":q, "000.possession":dict(signature=pop),
                   "enrollment.json":dict(point=point,enrollment=en,recipient=key),
                   "host-000.json":host}
        for path, obj in records.items():
            (self.root/path).write_bytes(canon(obj))
        j = Journal(self.root/"journal")
        companion_controls(self.root,point,0,report,j)
        self.assertEqual(j.tally,{"rejected":3})
        (self.root/"000.possession").write_bytes(canon(dict(signature=b64(b"bad"))))
        with self.assertRaises(InvalidSignature):
            companion_controls(self.root,point,0,report,j)


if __name__=="__main__":
    unittest.main()
