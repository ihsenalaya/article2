#!/usr/bin/env python3
"""Synthetic archive checks for the activity supplement."""
import csv
import hashlib
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

import audit_activity as a


NAME = "rgs-e9-0123456789ab-000"
NAMESPACE = "run-rgs-e9-0123456789ab"
NODE = "runtimeguard-worker-a"
UID = "12345678-4321-1234-1234-123456789012"
IDENTITY = dict(name=NAME, uid=UID, node=NODE)
PLAN = dict(slot="P1-01", condition="P1", placement="A", rate=2, pods=1, warmup_s=0, duration_s=3, updates=0)
START = 100*a.NS


def encode(value):
    return (json.dumps(value)+"\n").encode()


def table(rows):
    f = io.StringIO(newline="")
    writer = csv.DictWriter(f, fieldnames=list(dict.fromkeys(k for r in rows for k in r)))
    writer.writeheader()
    writer.writerows(rows)
    return f.getvalue().encode()


def record():
    rows = []
    for i in range(8):
        begin = START+100+i*a.NS
        rows.append(dict(second=i, phase="measure" if i<3 else "tail", start_ns=begin, end_ns=begin+a.NS,
                         offered=2, attempted=2, failed=0, close_failed=0, first_errno=0, missed=0, errno_counts={}))
    rows[1].update(failed=2, first_errno=1, errno_counts={"1":2})
    rows[2].update(attempted=1, missed=1)
    rows[4].update(failed=1, first_errno=2, errno_counts={"2":1})  # tail excluded
    return dict(uid=UID, index=0, errors=[], seconds=rows, ready=dict(version=2),
                armed=dict(index=0, mono_ns=START-1, origin_ns=START+100),
                done=dict(completed_s=8, interrupted=False),
                plan=dict(population=1, index=0, start_ns=START+100, warmup_s=0, duration_s=3, tail_s=5, rate=2),
                cri=dict(path=f"{NAMESPACE}_{NAME}_{UID}/probe/0.log", timestamps=[0]*9, sha256="a"*64))


def synthetic(root):
    parent = root/"sessions"/"test"
    d = parent/"slot-P1-01-0123456789ab"
    d.mkdir(parents=True)
    (parent/"preflight.json").write_bytes(encode(dict(generator_sha256=a.GENERATOR_SHA)))
    (root/"roster.csv").write_bytes(table([PLAN]))
    (d/"release.json").write_bytes(encode(dict(verified_absent=True,namespace=NAMESPACE)))
    slot = dict(**PLAN, attempt=d.name, pilot=False, names={NAME:NODE}, namespace=NAMESPACE)
    observations = dict.fromkeys(a.REPORTS, 0)
    observations.update(report_revisions=2, signature_verified_reports=1, verified_reports=1,
                        positive_reports=1, unbound_reports=1)
    uid = dict(**IDENTITY, **observations, ready=1, stable=1, policy_at_start=1, restarts=0, successful_each_second=0,
               active=0, signed=0, valid=0, compliant=0)
    metrics = dict(**observations, ready_pods=1, stable_pods=1, active_pods=0, signed_pods=0, valid_pods=0,
                   compliant_pods=0, offered_ops=6, attempted_ops=5, achieved_ops=3, failed_ops=2, missed_ops=1,
                   close_failed_ops=0)
    (d/"result.json").write_bytes(encode(dict(slot=PLAN["slot"], status="ok", attempt=d.name,
                                               pilot=False, metrics=metrics)))
    rec = record()
    worker = dict(rec["plan"])
    del worker["index"]
    worker["pods"] = [dict(index=0,name=NAME)]
    messages = [dict(kind="created", name=NAME, uid=UID),
                dict(kind="pod", obj=dict(metadata=dict(name=NAME, namespace=NAMESPACE, uid=UID),
                                          spec=dict(nodeName=NODE))),
                dict(kind="offset", label="ready", node=NODE, lo_ns=50, hi_ns=150),
                dict(kind="schedule", start_ns=START,duration_s=3,updates=0)]
    events = [dict(**IDENTITY, event="initial", version=1, at_ns=START-100, active_receipt_ns=START-50)]
    for rv in (1,2):
        at = START+rv*a.NS
        messages.extend([dict(kind="report", mono_ns=at,
                              obj=dict(metadata=dict(name=NAME,resourceVersion=str(rv)),status=dict(podUID=UID))),
                         dict(kind="verdict", name=NAME, rv=str(rv), mono_ns=at+20, received=at, begin_ns=at+1,
                              rc=rv-1, result=dict(valid=rv==1, authorized_and_compliant=rv==1,
                                                    checks=[dict(name="signature",passed=True),
                                                            dict(name="policy-hash",passed=rv==1)]))])
        events.append(dict(**IDENTITY, event="report", at_ns=at, verdict_ns=at+20, rv=str(rv),
                           generation=2, version=1, sequence=rv, in_window=1, bound=2-rv, signature_verified=2-rv))
    messages.append(dict(kind="closed", verdicts=2))
    files = {"slot.json":encode(slot), "metrics.json":encode(metrics), "uid.csv":table([uid]),
             "events.csv":table(events), "pilot.jsonl":b"".join(map(encode,messages)),
             "a-load.json":encode(dict(ok=True,pods={NAME:rec})), "a-plan.json":encode(worker)}
    with tarfile.open(d/"raw.tar.gz", "w:gz") as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member,io.BytesIO(data))
            if name in ("slot.json","uid.csv","events.csv"):
                (d/name).write_bytes(data)
    sha = hashlib.sha256((d/"raw.tar.gz").read_bytes()).hexdigest()
    hashes = {k:hashlib.sha256(v).hexdigest() for k,v in files.items()}
    (d/"manifest.json").write_bytes(encode(dict(sha256=sha,members=hashes)))
    return d


class AuditTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root/"out"

    def read(self,name):
        with (self.out/(name+".csv")).open(newline="",encoding="utf-8") as f:
            return list(csv.DictReader(f))

    def test_end_to_end_and_adverse_events(self):
        d = synthetic(self.root)
        for name, status, pilot in (("bad","invalid",False), ("pilot","ok",True)):
            (d.parent/name).mkdir()
            (d.parent/name/"result.json").write_bytes(encode(dict(status=status,pilot=pilot)))
        self.assertEqual(a.audit(self.root, self.out), (1,1))
        for file in ("by_trial","by_uid"):
            row, = self.read(file)
            for key, value in dict(attempted_every_eligible=1, successful_any_eligible=1,
                                   successful_any_eligible_signed=1, successful_every_eligible_signed=0,
                                   active=0, signed=0, failed=2, missed=1, successful=3,
                                   first_no_success_second=1, last_no_success_second=1, failed_checks=1).items():
                self.assertEqual(int(row[key]),value,key)
            self.assertEqual(json.loads(row["errno_counts"]),{"1":2})
        fail, = self.read("verifier_failures")
        self.assertEqual(fail["check"], "policy-hash")
        self.assertEqual(fail["reported_uid"],UID)
        self.assertEqual(fail["signature_check_passed"],"1")
        self.assertEqual(fail["bound"],"0")
        self.assertEqual(fail["verdict_elapsed_ns"],str(2*a.NS+20))
        self.assertEqual([r["second"] for r in self.read("adverse_seconds")],["1","2"])
        with self.assertRaises(FileExistsError):
            a.audit(self.root,self.out)

    def test_invalid_identity_version_and_schedule(self):
        for mutate in (lambda r:r.update(uid="other"), lambda r:r["ready"].update(version=1),
                       lambda r:r["plan"].update(rate=4),lambda r:r["armed"].update(index=1),
                       lambda r:r["cri"].update(path="other/probe/0.log"),
                       lambda r:r["seconds"][1].update(offered=0)):
            rec = record()
            mutate(rec)
            with self.subTest(mutate), self.assertRaises(ValueError):
                a.check_generator(rec,dict(PLAN,namespace=NAMESPACE),IDENTITY)

    def test_damaged_archive(self):
        d = synthetic(self.root)
        with (d/"raw.tar.gz").open("ab") as f:
            f.write(b"x")
        with self.assertRaisesRegex(ValueError,"archive digest"):
            a.audit(self.root,self.out)

    def test_missing_second(self):
        rec = record()
        rec["seconds"].pop(1)
        with self.assertRaisesRegex(ValueError,"incomplete"):
            a.activity(rec,3,IDENTITY,lambda x:None)

    def test_missed_second_does_not_count_as_attempt(self):
        rec = record()
        rec["seconds"][0].update(attempted=0, missed=2)
        out = a.activity(rec,3,IDENTITY,lambda x:None)
        self.assertEqual(out["attempted_any"],1)
        self.assertEqual(out["attempted_every"],0)
        self.assertEqual(out["first_no_success_second"],0)
        self.assertEqual(out["last_no_success_second"],1)
        self.assertEqual(out["first_error_second"],1)


if __name__ == "__main__":
    unittest.main()
