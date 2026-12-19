"""Synthetic A3 ledger and join tests. No Azure operations or collector imports."""
import csv
from io import BytesIO
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

import bundle as b


def write(path, obj):
    path.write_bytes(json.dumps(obj).encode())


def jsonl(rows):
    return b"".join(json.dumps(r).encode()+b"\n" for r in rows)


def session(root, seq, hold=False):
    folder = root/"sessions"/f"20261219T0{seq}0000Z-solo"
    folder.mkdir(parents=True)
    off = dict.fromkeys(b.ROLES | {b.B}, b.OFF)
    views = dict.fromkeys(b.ROLES, "PowerState/deallocated")
    active = dict(off, **dict.fromkeys(b.ROLES, "VM running"))
    steps = [(0, dict(session=folder.name, initial=off)),
             (1, dict(reservation="A3", roles=sorted(b.ROLES), limit=3000, hourly="1.059")),
             (2, dict(views=active))]
    if hold:
        write(folder/"hold.json", {"reason": "enrollment failed"})
    else:
        worker, pilot = str(UUID(int=100+seq)), str(UUID(int=200+seq))
        cap = dict(worker=b.A, boot=worker, cpu=8, online="0-7")
        baseline = dict(**cap, original_agent={"image": "agent"})
        pre = dict(hosts={b.A: {"boot": worker}, b.PILOT: {"boot": pilot}},
                   worker_boot=worker, pilot_boot=pilot, baseline=baseline)
        write(folder/"preflight.json", pre)
        write(folder/"cpu-limit.json", dict(boot=worker,operation="limit",online_before="0-7",
              online_after="0-1",prior={"x":6},after={"x":0}))
        write(folder/"cpu-restore.json", dict(boot=worker,operation="restore",online_before="0-1",
              online_after="0-7",prior={"x":0},after={"x":6}))
        write(folder/"setup.json", dict(session=folder.name, cpu=2, online="0-1", boot=worker, worker=b.A,
                                        template_sha256="b", flags=["--lsm-path=/dev/null"],
                                        patch=dict(uid="id", original="a", sha256="b")))
        restore = dict(worker=cap, capacity=cap, baseline=baseline, image_removed=True,
                       agent_template=dict(uid="id", original="a", sha256="a"))
        restore.update({b.A: True, b.PILOT: True})
        write(folder/"restored.json", dict(restored=True, cpu=8, errors={}, steps=restore))
        steps.append((500, dict(action="restore", rc=0)))
    steps += [(510, dict(deallocation_requested=sorted(b.ROLES))), (520, dict(views=off)),
              (521, dict(instance_views=views)), (522, dict(confirmed=views, totals=dict(pending=None)))]
    power = [dict(utc=seq*1000+t, elapsed=t, **ev) for t, ev in steps]
    (folder/"power.jsonl").write_bytes(jsonl(power))
    return folder


class Bundle(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.session = session(self.root, 1)
        self.verified = {}
        replay = patch.object(b, "replay", side_effect=lambda path: self.verified[path])
        replay.start()
        self.addCleanup(replay.stop)

    def wave(self, phase, slot, exclude=False, prior=None):
        seq = len(self.verified)+1
        code = f"{seq:012x}"
        path = self.session/"attempts"/code
        path.mkdir(parents=True)
        req = dict(id=code, phase=phase, retry_of=prior.name if prior else None, **b.plan.slots()[slot-1])
        start = b.reservation(self.session)["opened"]+10*seq
        ns = "run-rgs-a3-"+code
        write(path/"plan.json", dict(**req, start_utc=start, namespace=ns))
        created = min(req["concurrency"], 1) if exclude else req["concurrency"]
        write(path/"result.json", dict(**req, utc=start+5, created=created,
                                        status="excluded" if exclude else "accepted",
                                        reason="collection failed" if exclude else None))
        pre = b.get(self.session/"preflight.json")
        logs, rows, details = [], [], []
        for i in range(created):
            ident = seq*1000+i
            name, uid = f"pod-{ident}", str(UUID(int=ident))
            logs += [dict(kind="created", name=name, uid=uid), dict(kind="log_error", name=name),
                     dict(kind="log", name=name, status=200)]
            row = dict(concurrency=req["concurrency"], repetition=req["repetition"], attempt=code,
                       uid=uid, name=name, generation=1, boot_id=pre["worker_boot"],
                       tp_ns=1_000, ts_ns=4_000, tr_ns=1_100_000_000 if i == 1 else 50_000,
                       created_ns=[1_100, 1_300], started_ns=[2_000, 2_500], main_ns=3_000)
            rows.append(row)
            details.append(dict(**row, cid=f"{ident:064x}", cgroup_id=ident, policy_uid="p"+uid,
                                decision_uid="d"+uid, api=True, cri=True, reads=2, queries=2, get_errors=0))
        with tarfile.open(path/"raw.tar.gz", "w:gz") as raw:
            member = tarfile.TarInfo("pilot.jsonl")
            encoded = jsonl(logs)
            member.size = len(encoded)
            raw.addfile(member, BytesIO(encoded))
        clocks = [dict(label=key, worker_boot_id=pre["worker_boot"], pilot_boot_id=pre["pilot_boot"],
                       worker_first_ns=seq*100+10*j, worker_last_ns=seq*100+10*j+5,
                       observed=24, during=12 if j == 1 else 0, width_ns=100_000)
                  for j, key in enumerate(("before", "during", "after"))]
        self.verified[path] = None if exclude else dict(rows=rows, details=details, clocks=clocks)
        if not exclude:
            write(path/"qualified.json", self.verified[path])
            write(path/"cleanup.json", dict(namespace=ns, cleared=True, utc=start+4))
        return path

    def calibrate(self):
        a = self.wave("pilot", 1)
        z = self.wave("pilot", 11)
        write(self.session/"calibrated.json", dict(attempts=[a.name, z.name], utc=b.get(z/"result.json")["utc"]))

    def test_complete_replay_and_retries(self):
        session(self.root, 0, hold=True)
        self.wave("pilot", 1, exclude=True)
        self.session = session(self.root, 2)
        self.calibrate()
        for i in range(1, 16):
            if i == 6:
                old = self.wave("primary", 6, exclude=True)
                self.session = session(self.root, 3)
                self.calibrate()
                self.wave("primary", 6, prior=old)
            else:
                self.wave("primary", i)
        dest = self.root/"results"
        result = b.build(self.root, dest)
        self.assertEqual(result, b.get(dest/"closure.json"))
        self.assertEqual((result["series"], result["measurements"], result["cooperative_n"]), (15, 305, 415))
        self.assertEqual((result["created_excluded"], result["pilot_measurements"]), (2, 102))
        self.assertEqual((result["created_all"], result["excluded"], result["archives"]), (409, 2, 21))
        self.assertEqual((result["clock_observations"], result["during"]), (1080, 180))
        self.assertEqual((result["reads_after_first"], result["over_1s"]), (305, 10))
        with (dest/"cooperative.csv").open(encoding="utf-8", newline="") as stream:
            combined = list(csv.DictReader(stream))
        self.assertEqual(len({r["pod_uid"] for r in combined}), 415)
        self.assertEqual([sum(r["experiment"] == k for r in combined) for k in ("A1","A2","A3")],
                         [30, 80, 305])
        self.assertEqual(sum(r["source"] == "v1.0.0" for r in combined), 110)
        for filename, rows in (("times", 407), ("clocks", 57), ("archives", 21),
                               ("observation", 21), ("reservations", 4), ("a3_pods", 305)):
            with (dest/(filename+".csv")).open(encoding="utf-8", newline="") as stream:
                self.assertEqual(len(list(csv.DictReader(stream))), rows)
        with self.assertRaises(FileExistsError):
            b.build(self.root, dest)

    def test_power_and_restore(self):
        path = self.session/"power.jsonl"
        initial = path.read_bytes()
        for edit in (lambda r: r[1].update(reservation="F1"),
                     lambda r: r[2]["views"].update({b.B: "VM running"}),
                     lambda r: r[3].update(rc=1),
                     lambda r: r[-1].update(elapsed=3001),
                     lambda r: r[-1]["totals"].update(pending={}),
                     lambda r: r[-1]["confirmed"].pop(b.PILOT)):
            rows = [json.loads(line) for line in initial.splitlines()]
            edit(rows)
            path.write_bytes(jsonl(rows))
            with self.assertRaises(ValueError):
                b.reservation(self.session)
        path.write_bytes(initial)
        restored = self.session/"restored.json"
        state = b.get(restored)
        state["steps"]["agent_template"]["sha256"] = "b"
        write(restored, state)
        with self.assertRaisesRegex(ValueError, "restored configuration"):
            b.reservation(self.session)

    def test_without_calibration(self):
        self.wave("primary", 1)
        with self.assertRaisesRegex(ValueError, "calibration"):
            b.replay_all(self.root)

    def test_wrong_retry(self):
        self.calibrate()
        self.wave("primary", 1, exclude=True)
        self.wave("primary", 1)
        with self.assertRaisesRegex(ValueError, "retry lineage"):
            b.replay_all(self.root)

    def test_edited_qualification(self):
        path = self.wave("pilot", 1)
        write(path/"qualified.json", {})
        with self.assertRaisesRegex(ValueError, "qualified results"):
            b.replay_all(self.root)

    def test_wrong_coverage(self):
        path = self.wave("pilot", 1)
        result = path/"result.json"
        write(result, dict(b.get(result), created=0))
        with self.assertRaisesRegex(ValueError, "creation or log coverage"):
            b.replay_all(self.root)

    def test_incomplete_prefix(self):
        self.calibrate()
        self.wave("primary", 1)
        with self.assertRaisesRegex(ValueError, "incomplete primary"):
            b.build(self.root, self.root/"results")
        self.assertFalse((self.root/"results").exists())

    def test_namespace_released_before_acceptance(self):
        path = self.wave("pilot", 1)
        cleanup = path/"cleanup.json"
        write(cleanup, dict(b.get(cleanup), utc=b.get(path/"result.json")["utc"]+1))
        with self.assertRaisesRegex(ValueError, "cleanup identity or time"):
            b.replay_all(self.root)

    def test_changed_boot(self):
        path = self.wave("pilot", 1)
        self.verified[path]["rows"][0]["boot_id"] = str(UUID(int=999))
        write(path/"qualified.json", self.verified[path])
        with self.assertRaisesRegex(ValueError, "Pod measurement identity"):
            b.replay_all(self.root)

    def test_overlapping_attempts(self):
        path = self.wave("pilot", 1)
        second = self.wave("pilot", 11)
        req = second/"plan.json"
        write(req, dict(b.get(req), start_utc=b.get(path/"result.json")["utc"]-1))
        with self.assertRaisesRegex(ValueError, "overlapping attempts"):
            b.replay_all(self.root)

    def test_pilot_order(self):
        self.wave("pilot", 11)
        with self.assertRaisesRegex(ValueError, "pilot order"):
            b.replay_all(self.root)


if __name__ == "__main__":
    unittest.main()
