"""Synthetic public E4 journals for the offline reservation reviewer."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import power_review as review


def journal(mode="solo"):
    roles = sorted(review.ALL if mode == "split" else review.CORE)
    off = {n: review.OFF for n in review.ALL}
    active = {n: "VM running" if n in roles else review.OFF for n in review.ALL}
    views = {n: review.CONFIRMED for n in roles}
    origin = datetime(2026, 12, 19, 8, 10, tzinfo=timezone.utc).timestamp()

    def event(t, **fields):
        return dict(utc=origin+t, elapsed=t, **fields)

    return [
        event(0, session="20261219T081000Z-"+mode, initial=off.copy()),
        event(0.1, reservation="E4", roles=roles.copy(), limit=4200,
              hourly="1.588" if mode == "split" else "1.059"),
        event(12, views=active.copy()),
        event(3100, action="collect", rc=0),
        event(3310, action="restore", rc=0),
        event(3311, views=active.copy()),
        event(3312, deallocation_requested=roles.copy()),
        event(3596, views=off.copy()),
        event(3599, instance_views=views.copy()),
        event(3600, confirmed=views.copy(), totals=dict(seconds=120000, active=112000, worker_b=5550,
                                                       usd="36.1234", pending=None, chain="a"*64))
    ]


def encode(rows):
    return b"".join(json.dumps(r).encode()+b"\n" for r in rows)


class Review(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def verify(self, rows, name=None):
        folder = self.root/(name or rows[0]["session"])
        folder.mkdir(exist_ok=True)
        (folder/"power.jsonl").write_bytes(encode(rows))
        return review.review(folder)

    def test_solo_and_split(self):
        for mode, roles, rate in (("solo", 3, 1.059), ("split", 4, 1.588)):
            rows = journal(mode)
            out = self.verify(rows)
            self.assertTrue(all(not isinstance(x, (dict, list, tuple)) for x in out.values()))
            self.assertEqual((out["role_count"], out["deallocated"]), (roles, roles))
            self.assertEqual((out["elapsed_s"], out["hourly"], out["estimate_usd"]), (3600, rate, rate))
            self.assertEqual(out["instance_views_utc"], rows[-2]["utc"])
            self.assertEqual(out["confirmed_utc"], rows[-1]["utc"])
            self.assertEqual(out["power_sha256"], hashlib.sha256(encode(rows)).hexdigest())

    def test_interrupted_admission_without_work(self):
        rows = journal("split")
        rows = rows[:2] + rows[-3:]
        out = self.verify(rows)
        self.assertIsNone(out["collect_rc"])
        self.assertIsNone(out["restore_rc"])
        self.assertEqual(out["deallocated"], 4)

    def test_failed_collection_then_retry(self):
        rows = journal()
        rows[3]["rc"] = 1
        self.assertEqual(self.verify(rows)["collect_rc"], 1)
        rows.insert(4, dict(utc=rows[3]["utc"]+1, elapsed=3101, review="ab12"))
        rows.insert(5, dict(utc=rows[3]["utc"]+50, elapsed=3150, action="resume", rc=0))
        out = self.verify(rows)
        self.assertEqual((out["collect_rc"], out["resumes"], out["resume_rc"]), (1, 1, 0))

    def test_close_only_recovery(self):
        rows = journal("split")
        proof = rows[-2]
        proof["recovery_views"] = proof.pop("instance_views")
        proof["inventory"] = rows.pop(-3)["views"]
        rows[-1].update(interrupted=True, elapsed=proof["elapsed"])
        self.assertTrue(self.verify(rows)["interrupted"])
        rows[-1]["interrupted"] = False
        with self.assertRaises(ValueError):
            self.verify(rows)

    def test_scope_and_claim(self):
        for edit in (lambda r: r[0]["initial"].update({review.A: "VM stopped"}),
                     lambda r: r[1].update(reservation="A3"),
                     lambda r: r[1].update(hourly="1.588"),
                     lambda r: r[1]["roles"].append(review.A),
                     lambda r: r[1]["roles"].append(review.B),
                     lambda r: r[2]["views"].update({review.B: "VM running"}),
                     lambda r: r[6]["deallocation_requested"].append(review.B),
                     lambda r: r[6]["deallocation_requested"].append("other")):
            rows = journal()
            edit(rows)
            with self.assertRaises(ValueError):
                self.verify(rows)
        with self.assertRaises(ValueError):
            self.verify(journal(), "20261219T081000Z-split")
        with self.assertRaises(ValueError):
            self.verify(journal(), "20261319T081000Z-solo")

    def test_complete_instance_proof_required(self):
        for edit in (lambda r: r[-2]["instance_views"].pop(review.B),
                     lambda r: r[-1]["confirmed"].pop(review.B),
                     lambda r: r[-2]["instance_views"].update({review.B: "PowerState/stopped"}),
                     lambda r: r[-3]["views"].update({review.A: "VM deallocating"}),
                     lambda r: r.pop(-2),
                     lambda r: r.pop(-3),
                     lambda r: r.append(r[-1])):
            rows = journal("split")
            edit(rows)
            with self.assertRaises(ValueError):
                self.verify(rows)

    def test_order_and_time(self):
        for edit in (lambda r: r[4].update(utc=r[2]["utc"]),
                     lambda r: r[4].update(elapsed=1000),
                     lambda r: r[-1].update(elapsed=4201),
                     lambda r: r[1].update(limit=2000),
                     lambda r: r[4].update(elapsed=float("nan")),
                     lambda r: r[5].update(utc=float("inf")),
                     lambda r: r[3].update(action="restore"),
                     lambda r: r[7].update(action="resume", rc=1)):
            rows = journal()
            edit(rows)
            with self.assertRaises(ValueError):
                self.verify(rows)

    def test_ledger(self):
        for changes in (dict(pending={"event": "open"}), dict(seconds=216001), dict(active=125000),
                        dict(worker_b=21601), dict(chain="broken"), dict(usd="NaN"), dict(usd="70.01")):
            rows = journal()
            rows[-1]["totals"].update(changes)
            with self.assertRaises(ValueError):
                self.verify(rows)

    def test_ledger_floor_at_instance_view(self):
        rows = journal("split")
        # A later journal append cannot increase the already settled account.
        close = rows[-1]["totals"]
        close.update(seconds=3599, active=3300, worker_b=3599, usd="1.588")
        self.assertEqual(self.verify(rows)["ledger_worker_b_s"], 3599)
        close["worker_b"] = 3598
        with self.assertRaises(ValueError):
            self.verify(rows)
        close.update(worker_b=3599, usd="0.5")
        with self.assertRaises(ValueError):
            self.verify(rows)

    def test_empty_incomplete_and_duplicate_key(self):
        rows = journal()
        folder = self.root/rows[0]["session"]
        folder.mkdir()
        with self.assertRaises(ValueError):
            review.review(folder)
        for data in (b"", encode(rows[:-1]), encode(rows).replace(b'"pending": null', b'"pending": 1, "pending": null')):
            (folder/"power.jsonl").write_bytes(data)
            with self.assertRaises(ValueError):
                review.review(folder)


if __name__ == "__main__":
    unittest.main()
