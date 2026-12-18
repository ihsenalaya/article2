"""Non-hardware export tests with the Go software fixture."""
from pathlib import Path
import tempfile
import unittest
import collect as c
import test_validate as fixture
from cryptography.exceptions import InvalidSignature

class Export(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        f=fixture.SoftwareOnly
        f.setUpClass()
        cls.folder=f.folder
        row=c.v.parse(f.raw.splitlines()[0])
        cls.meta=dict(reservation=row["Reservation"],key_name=row["KeyName"],binding=row["Binding"],
                      algorithm="ECDSA-P256-SHA256",point=f.point,plan_sha256=f.pin,tool_sha256="b"*64)
        (f.folder/"reserved.json").write_bytes(c.dump(cls.meta))
        result=c.v.verify(f.point,f.plan,f.pin,f.records,binding=row["Binding"],key_name=row["KeyName"])
        (f.folder/"summary.json").write_bytes(c.dump(result))
        (f.folder/"private-name").write_text("PRIVATE-TOKEN-DO-NOT-PUBLISH")
        cls.out=f.folder/"public"
        cls.result=c.export(f.folder,cls.out)
        cls.raw=(cls.out/"signatures.jsonl").read_bytes()
        cls.m=c.v.parse((cls.out/"manifest.json").read_bytes())

    @classmethod
    def tearDownClass(cls):
        fixture.SoftwareOnly.tearDownClass()

    def test_roundtrip(self):
        self.assertEqual(self.result,c.replay(self.out))
        self.assertEqual(self.result["count"],1000)
        self.assertEqual(self.result["p99"],100)
        self.assertIsNone(self.m["timing"]["absolute_error_bound_ns"])
        text=b"".join(p.read_bytes() for p in self.out.iterdir())
        for hidden in ["PRIVATE-TOKEN",self.meta["key_name"],self.meta["binding"],self.meta["reservation"],
                       "StartedUTC","Expires","Cgroup","KeyName","Binding","Session","Node","Handle"]:
            self.assertNotIn(hidden.encode(),text)

    def test_refuse_substitution_or_payload(self):
        for k,bad in (("nonce","q"*64),("digest","f"*64),("signature","1"*128),("index",2),
                      ("end_ns",80),("private","unexpected")):
            with self.subTest(field=k):
                first,tail=self.raw.split(b"\n",1)
                row=c.v.parse(first)
                row[k]=bad
                with self.assertRaises((ValueError,InvalidSignature)):
                    c.replay_rows(self.m,c.dump(row)+tail)
        with self.assertRaises(ValueError):
            c.replay_rows(self.m,self.raw.split(b"\n",1)[1])

    def test_extras_and_checksums(self):
        with tempfile.TemporaryDirectory() as td:
            out=Path(td)
            for p in self.out.iterdir():
                (out/p.name).write_bytes(p.read_bytes())
            (out/"secret").write_bytes(b"private")
            with self.assertRaises(ValueError):
                c.replay(out)
            (out/"secret").unlink()
            (out/"statistics.json").write_bytes(b"{}\n")
            with self.assertRaises(ValueError):
                c.replay(out)

    def test_do_not_export_unreviewed_data(self):
        path=self.folder/"reserved.json"
        saved=path.read_bytes()
        try:
            path.write_bytes(c.dump({**self.meta,"Host":"private"}))
            with self.assertRaises(ValueError):
                c.export(self.folder,self.folder/"wrong")
            self.assertFalse((self.folder/"wrong").exists())
        finally:
            path.write_bytes(saved)

if __name__=="__main__":
    unittest.main(verbosity=2)
