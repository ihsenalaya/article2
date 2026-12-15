"""Offline checks for QCPU release selection and journal completeness."""
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from release import CAMPAIGN, EXPECTED, targets
from replay import inspect, ROOT


class Selection(unittest.TestCase):
    def setUp(self):
        self.vms = [dict(name=name, role=name.removeprefix("runtimeguard-"),
                    size=size, campaign=CAMPAIGN, location="eastus2", vmId="test-"+name)
                    for name, size in EXPECTED.items()]
        self.one = "runtimeguard-worker-a"
        self.leases = {self.one:dict(holders=["QCPU"], vmId="test-"+self.one)}

    def test_subset(self):
        rows = targets(self.vms,[self.one],self.leases,"QCPU")
        self.assertEqual([x["name"] for x in rows],[self.one])

    def test_reject_ambiguous_or_unowned(self):
        for names in [[],[self.one,self.one],["other"],[self.one,"runtimeguard-pilot"]]:
            with self.assertRaises(ValueError):
                targets(self.vms,names,self.leases,"QCPU")

    def test_reject_shared(self):
        self.leases[self.one]["holders"].append("different-session")
        with self.assertRaises(ValueError):
            targets(self.vms,[self.one],self.leases,"QCPU")

    def test_reject_replacement(self):
        self.leases[self.one]["vmId"] = "previous"
        with self.assertRaises(ValueError):
            targets(self.vms,[self.one],self.leases,"QCPU")

    def test_reject_tag_change(self):
        for vm in self.vms:
            vm["campaign"] = "unrelated"
        with self.assertRaises(ValueError):
            targets(self.vms,[self.one],self.leases,"QCPU")


class Journal(unittest.TestCase):
    def test_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)/"test"
            shutil.copytree(ROOT/"local/1",d)
            f = d/"policy.jsonl"
            lines = f.read_text().splitlines()
            self.assertEqual(json.loads(lines[-1])["type"],"COLLECTION_STOPPED")
            f.write_text("\n".join(lines[:-1])+"\n")
            with self.assertRaisesRegex(ValueError, "Incomplete stream"):
                inspect(d, None, Path(tmp))


if __name__ == "__main__":
    unittest.main()
