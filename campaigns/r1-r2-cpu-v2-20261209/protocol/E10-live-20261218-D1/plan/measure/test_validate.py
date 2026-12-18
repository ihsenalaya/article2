"""Cross-language compatibility with disposable software keys and simulated timing."""
import os
import subprocess
import tempfile
import unittest
from validate import *
from cryptography.exceptions import InvalidSignature

class SoftwareOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.folder=Path(cls.tmp.name)/"synthetic"
        env={**os.environ,"E10_COST_FIXTURE":str(cls.folder),"GOMAXPROCS":"1","GOPROXY":"off",
             "GOSUMDB":"off","GOTOOLCHAIN":"local","GOWORK":"off","CGO_ENABLED":"0","GOMEMLIMIT":"100MiB"}
        for k in ("GOOS","GOARCH"):env.pop(k,None)
        subprocess.run(["go","test","-mod=readonly","-count=1","-p","1","-v","."],
                       env=env,cwd=Path(__file__).parent,check=True)
        cls.plan=cls.folder/"bench.json"
        cls.pin=digest(cls.plan.read_bytes())
        cls.point=parse(cls.plan.read_bytes())["Point"]
        cls.records=cls.folder/"signatures.jsonl"
        cls.raw=cls.records.read_bytes()
    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()
    def setUp(self):
        self.records.write_bytes(self.raw)
    def verify(self,**kw):
        return verify(self.point,self.plan,self.pin,self.records,**kw)
    def test_roundtrip(self):
        row=parse(self.raw.splitlines()[0])
        v=self.verify(binding=row["Binding"],key_name=row["KeyName"])
        self.assertTrue(v["context_pins_supplied"])
        self.assertEqual((v["count"],v["median"],v["p99"]),(1000,100,100))
    def test_omission(self):
        self.records.write_bytes(b"\n".join(self.raw.splitlines()[1:]))
        with self.assertRaises(ValueError):self.verify()
    def test_order_duplicate_nonce_signature_time(self):
        original=self.raw.splitlines()
        for field in ("Index","Nonce","Signature","ElapsedNS","Binding","Digest","Reservation"):
            with self.subTest(field=field):
                row=parse(original[1])
                row[field]=parse(original[0])[field] if field in ("Index","Nonce","Signature") else "0"*64
                self.records.write_bytes(original[0]+b"\n"+canonical(row)+b"\n".join(original[2:]))
                with self.assertRaises((ValueError,InvalidSignature)):self.verify()
    def test_corrupt_signature(self):
        lines=self.raw.splitlines()
        row=parse(lines[0])
        sig=bytearray.fromhex(row["Signature"]);sig[0]^=1
        row["Signature"]=sig.hex()
        self.records.write_bytes(canonical(row)+b"\n".join(lines[1:]))
        with self.assertRaises((ValueError,InvalidSignature)):self.verify()
    def test_key_substitution(self):
        with self.assertRaises(ValueError):self.verify(key_name="000b"+"b"*64)
    def test_creation_one_use(self):
        path=self.folder/"frozen.json"
        self.assertEqual(freeze("test",self.point,path),digest(path.read_bytes()))
        self.assertEqual(len(set(parse(path.read_bytes())["Nonces"])),1000)
        with self.assertRaises(FileExistsError):freeze("test",self.point,path)
if __name__=="__main__":unittest.main(verbosity=2)
