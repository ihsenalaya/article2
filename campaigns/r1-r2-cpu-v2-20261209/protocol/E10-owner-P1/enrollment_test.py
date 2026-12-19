"""Synthetic negative controls for diagnostic pairing and reference continuity."""
import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from enrollment_review import invariant, original, pair, signed_bundle, signer
from owner import wire


def fixture(arm):
    first = arm == "grant"
    serial = "1" if first else "2"
    change = {k:k+serial for k in ("Nonce","UID","Cgroup","Assignment","Decision","Policy")}
    return dict(pins=dict(vm={"VM":"known","PCRComposite":"fixed"},ak_sha256="AK",t_name="T",
                          gpu=dict(UEID="device",Driver="expected",VBIOS="pinned",Model="model",Algorithm="ES384"),
                          gpu_uuid_sha256="assigned",gpu_cert_sha256="device-chain",
                          vcek_sha256="platform",signers={"kid"+serial:"key"+serial}),
                context=dict(ID="diagnostics",Node="node",GPU="one",KeyName="T",Image="image",
                             Model="probe",**change),
                challenge="challenge"+serial,boot="one",
                audit=dict(arm=arm,issued=100 if first else 120,signed_at=103 if first else 123))


class DiagnosticPair(unittest.TestCase):
    def setUp(self):
        self.a, self.b = fixture("grant"), fixture("withhold")

    def test_paired_issuers(self):
        p = pair(self.a,self.b)
        self.assertEqual(p["signers"],{"kid1":"key1","kid2":"key2"})
        self.assertEqual(self.a,fixture("grant"))

    def test_unrelated_or_reused(self):
        for k in ("Nonce","UID","Cgroup","Assignment","Decision","Policy",
                  "ID","Node","GPU","KeyName","Image","Model"):
            bad = copy.deepcopy(self.b)
            bad["context"][k] = (self.a["context"][k] if self.a["context"][k] !=
                                 self.b["context"][k] else "changed")
            with self.subTest(field=k), self.assertRaises(ValueError):
                pair(self.a,bad)
        for k,v in (("challenge",self.a["challenge"]),("boot","other")):
            with self.subTest(field=k), self.assertRaises(ValueError):
                pair(self.a,dict(self.b,**{k:v}))

    def test_different_device(self):
        for k in ("gpu_uuid_sha256","gpu_cert_sha256","vcek_sha256","ak_sha256","t_name"):
            bad = copy.deepcopy(self.b)
            bad["pins"][k] = "changed"
            with self.subTest(field=k), self.assertRaises(ValueError):
                pair(self.a,bad)
        self.b["pins"]["gpu"]["UEID"] = "elsewhere"
        with self.assertRaises(ValueError):
            pair(self.a,self.b)

    def test_signer_conflict(self):
        self.b["pins"]["signers"] = {"kid1":"wrong"}
        with self.assertRaises(ValueError):
            pair(self.a,self.b)
        with self.assertRaises(ValueError):
            invariant(self.a["pins"],self.b["pins"])

    def test_reverse_order_and_timeout(self):
        with self.assertRaises(ValueError):
            pair(self.b,self.a)
        self.b["audit"]["signed_at"] += 200
        with self.assertRaises(ValueError):
            pair(self.a,self.b)

    def test_parent_constraints(self):
        p = self.a["pins"]
        for k in ("Driver","Model","VBIOS","Algorithm"):
            with self.subTest(field=k), self.assertRaises(ValueError):
                invariant(p,dict(p,gpu=dict(p["gpu"],**{k:"changed"})))
        for k in ("vm","ak_sha256","t_name"):
            with self.subTest(field=k), self.assertRaises(ValueError):
                invariant(p,dict(p,**{k:"changed"}))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("anchors","freeze","plan"):
                (root/(name+".json")).write_bytes(wire({}))
            with self.assertRaises(ValueError):
                original(root)

    def test_unpinned_issuer(self):
        item = dict(kid="one",x5c=["YQ==","Yg=="])
        for items in ([],[item],[item,item]):
            with self.subTest(count=len(items)), self.assertRaises(ValueError):
                signer(dict(KeyID="one"),dict(keys=items),100)

    def test_snapshot_not_authority(self):
        for status, trusted, release, consistent in ((1,False,False,True),(0,True,False,True),
                                                      (0,False,True,True),(0,False,False,False)):
            response = wire(dict(hardware_verified=trusted,may_release=release,signatures_consistent=consistent))
            with patch("enrollment_review.subprocess.run") as stub, self.assertRaises(ValueError):
                stub.return_value.returncode = status
                stub.return_value.stdout = response
                signed_bundle("checker",b"input",b"proof",99)


if __name__ == "__main__":
    unittest.main()
