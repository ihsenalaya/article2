"""CPU-only checks. No cloud client or production signing key is loaded."""
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from attestation import references
from enrollment_stage import live
from owner import digest, freeze, read, save, sha, wire
import session_enrollment as en


class Enrollment(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)/"e10-p9"
        d.mkdir()
        self.d = d
        self.stage = d/"owner-enrollment"
        self.key = Ed25519PrivateKey.generate()
        pk = self.key.public_key().public_bytes_raw().hex()
        self.pins = dict(vm={"VM":"vm","PCRComposite":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="},
                         gpu={"UEID":"device"},gpu_uuid_sha256=sha(b"assigned"),
                         ak_sha256="ak",t_name="t",signers={"kid":"signer"},
                         issuer_roster={"kid":{"public_key":"signer","entry":"digest"}},
                         allocation=dict(session="session",boot="boot",node="node"))
        self.info = dict(keys={"model-owner":pk},pins={},expected={})
        self.base = freeze(dict(references(self.pins),gpu_ueid_sha256=sha(b"prior")),
                           {pk:"model-owner","reader":"reader"})
        self.c = SimpleNamespace(d=d,s=Path(tmp.name),session="session",valid=lambda:3000)
        self.now = int(time.time())
        self.lease = dict(scope="E10-P9",start=self.now-100,deadline=self.now+3400,
                          expires=self.now+4400,usd=8.73)
        save(d/"lease.json",self.lease)
        save(d/"single-entry",dict(owner_freeze=en.PARENT,rule_sha256=digest(en.RULE)))
        for name in ("archive-opened-identity","archive-owner-identity"):
            save(d/name,dict(boot="boot"))
        parent = {k:v for k,v in self.pins.items() if k not in ("allocation","issuer_roster")}
        for name, result in (("original",(self.info,parent,self.base)),
                             ("qualify",(self.pins,{"simulated":True}))):
            obj = patch.object(en,name,return_value=result)
            obj.start()
            self.addCleanup(obj.stop)
        actor = patch.object(en.campaign,"principal",return_value=self.key)
        actor.start()
        self.addCleanup(actor.stop)

    def test_six_cases_one_commitment(self):
        commitment = en.seal(self.c,self.d)
        self.assertNotEqual(commitment,en.PARENT)
        for case in range(2,8):
            pins,plan,record = en.current(self.c,self.d,commitment,time.time_ns())
            self.assertEqual(pins,self.pins)
            self.assertEqual(digest(record),commitment)
            self.assertEqual(plan["cases"]["2"],self.base["cases"]["2"])
            different = {k for k in plan["cases"]["3"] if
                         plan["cases"][str(case)].get(k) != plan["cases"]["3"][k]}
            if case != 2:
                self.assertEqual(different,{4:{"vm_pcr_sha256"},5:{"gpu_ueid_sha256"}}.get(case,set()))
        with self.assertRaises(FileExistsError):
            en.seal(self.c,self.d)

    def test_late_enrollment(self):
        for name in ("stop","off","step-switch.reserved","P1-F-02.reserved","vllm-attempt"):
            (self.d/name).touch()
            with self.subTest(name=name), self.assertRaises(ValueError):
                en.seal(self.c,self.d)
            (self.d/name).unlink()

    def test_tampering(self):
        commitment = en.seal(self.c,self.d)
        for name in ("plan","anchors","diagnostics","freeze","signature"):
            path = self.stage/(name+".json")
            old = path.read_bytes()
            changed = read(path)
            if name == "signature":
                changed["value"] = "00"*64
            elif name == "anchors":
                changed["gpu"]["UEID"] = "other"
            else:
                changed["injected"] = True
            path.write_bytes(wire(changed))
            with self.subTest(name=name), self.assertRaises((ValueError,InvalidSignature)):
                en.current(self.c,self.d,commitment,time.time_ns())
            path.write_bytes(old)

    def test_session_and_order(self):
        commitment = en.seal(self.c,self.d)
        record = read(self.stage/"freeze.json")
        for session,boot,stamp in [("other","boot",time.time_ns()),("session","new",time.time_ns()),
                                   ("session","boot",record["frozen_ns"]),
                                   ("session","boot",record["expires"]*10**9)]:
            with self.assertRaises(ValueError):
                en.validate(self.stage,self.info,self.base,self.lease,session,boot,commitment,stamp)
        with self.assertRaises(ValueError):
            en.current(self.c,self.d,"0"*64,time.time_ns())
        (self.d/"stop").touch()
        with self.assertRaises(ValueError):
            en.current(self.c,self.d,commitment,time.time_ns())

    def test_changed_device_or_vm(self):
        mapping = dict(Boot="boot",Node="node",VM="vm",UEID="device",GPU="assigned")
        en.check_mapping(self.pins,mapping,"session")
        for key in mapping:
            with self.subTest(key=key),self.assertRaises(ValueError):
                en.check_mapping(self.pins,dict(mapping,**{key:"other"}),"session")

    def test_bound_verifier(self):
        source = Path(__file__).with_name("attestation_live.py").read_text()
        current = live(source)
        self.assertLess(current.index("check_mapping(pins, m"),current.index("nonce = challenge(ctx)",current.index("def acquire(")))
        self.assertEqual(current.count("selected = component_pins("),1)
        self.assertIn("result = assess(subset, pins=selected,",current)
        with self.assertRaises(ValueError):
            live(source+"\n")


if __name__ == "__main__":
    unittest.main()
