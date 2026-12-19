"""Exercise synthetic success checkpoints and the published P8 incident."""
import copy
import unittest
from unittest.mock import patch
import verify as api
from summary_p2 import project, verify, _wire
from summary_p2_test import fixture, REFS


class Publication(unittest.TestCase):
    def setUp(self):
        self.plan={"cases":{"3":REFS}}
        self.table={str(n):dict(state="not_started",observed=None) for n in range(2,8)}
        self.files={}
        self.rows=[]
        self.exists=patch.object(type(api.ROOT),"exists",lambda p: p in self.files)
        self.orig=type(api.ROOT).read_bytes

    def add(self,n):
        private=fixture(n)
        row=project(private)
        self.rows.append(row)
        d=api.ROOT/f"{n:02d}"
        self.files[d/"review.json"]=row
        c=private["control"]
        t=dict(case=n,attempt=row["attempt"],evidence_sha256=row["evidence_sha256"],
               issued_ns=1, closed_ns=2,cleanup=True,boundary_begin_s=c["first_utc"],
               boundary_end_s=c["last_utc"],leader_exit_ns=c["leader_exit_ns"],
               first_exec_ns=c["first_exec_ns"],stage=c["stage"])
        self.files[d/"timing.json"]=t
        self.table[str(n)]=dict(attempt=row["attempt"],state="complete",observed=row["reason"],
                                sha256=api.sha(_wire(row)),timing_sha256=api.sha(_wire(t)))
        self.files[api.ROOT/"P7-summary.json"]=verify(self.rows,complete=n==7,refs=REFS)

    def replay(self):
        def read_bytes(p):
            if p in self.files:
                return _wire(self.files[p])
            if api.ROOT in p.parents:
                raise FileNotFoundError(p)
            return self.orig(p)
        with patch.object(type(api.ROOT),"read_bytes",read_bytes), self.exists, \
             patch.object(api,"read",lambda p:copy.deepcopy(self.files[p])):
            return api.verify_hardware(self.plan,self.table)

    def test_checkpoints(self):
        self.assertEqual(self.replay(),0)
        for n in range(2,8):
            self.add(n)
            self.assertEqual(self.replay(),n-1)

    def test_timing(self):
        for n in range(2,8):
            self.add(n)
        for case,key,value in [(2,"first_exec_ns",0),(4,"first_exec_ns",1),
                               (5,"cleanup",False),(6,"attempt","different"),(7,"issued_ns",2)]:
            p=api.ROOT/f"{case:02d}"/"timing.json"
            original=self.files[p][key]
            self.files[p][key]=value
            self.table[str(case)]["timing_sha256"]=api.sha(_wire(self.files[p]))
            with self.assertRaises((ValueError,RuntimeError,AssertionError)):
                self.replay()
            self.files[p][key]=original
            self.table[str(case)]["timing_sha256"]=api.sha(_wire(self.files[p]))

    def test_p8_incident_integrity(self):
        original = api.read
        table = original(api.ROOT/"results.json")
        api.check_p8_outcome(table)
        for file, key, bad in [
            ("P8-session.json", "supervisor_restored", False),
            ("P8-session.json", "formal_verified_by_driver", 1),
            ("P8-session.json", "estimate_p1_to_p8_usd", 0),
            ("02/incident-p8.json", "owner_refusal_demonstrated", True),
            ("02/incident-p8.json", "challenge_created", True),
            ("02/incident-p8.json", "trace_drops", 1),
            ("02/incident-p8.json", "gpu", {"state":"absent"}),
        ]:
            def altered(path):
                data = original(path)
                if path == api.ROOT/file:
                    data[key] = bad
                return data
            with self.subTest(file=file, key=key), patch.object(api,"read",altered):
                with self.assertRaises(ValueError):
                    api.check_p8_outcome(table)

    def test_p8_wrong_lineage(self):
        table = api.read(api.ROOT/"results.json")
        table["2"]["previous_id"] = table["2"]["attempt"]
        with self.assertRaises(ValueError):
            api.check_p8_outcome(table)

    def test_p9_closure(self):
        original = api.read
        table = original(api.ROOT/"results.json")
        api.check_p9_closure(table)
        for path, bad in [
            (("view","status"),"PowerState/stopped"),
            (("attempts",4,"pair_valid"),True),
            (("attempts",2,"reason"),"Approved"),
            (("attempts",5,"derived_P_verified"),False),
            (("attempts",1,"closure_sha256"),"0"*64),
            (("supervisor_restored",),False),
            (("estimate_p1_to_p9_usd",),0),
            (("events",0,"guard"),"2026-12-19T11:46:07Z"),
        ]:
            def altered(file):
                data = original(file)
                if file == api.ROOT/"P9-session.json":
                    target = data
                    for part in path[:-1]:
                        target = target[part]
                    target[path[-1]] = bad
                return data
            with self.subTest(path=path), patch.object(api,"read",altered):
                with self.assertRaises(ValueError):
                    api.check_p9_closure(table)

    def test_aggregate(self):
        self.add(2)
        self.files[api.ROOT/"P7-summary.json"]["counts"]["starts"]=0
        with self.assertRaises((ValueError,RuntimeError,AssertionError)):
            self.replay()


if __name__=="__main__":
    unittest.main()
