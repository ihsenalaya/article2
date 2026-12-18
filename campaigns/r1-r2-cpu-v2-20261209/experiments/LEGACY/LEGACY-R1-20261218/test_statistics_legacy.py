"""Synthetic fixtures only. No cluster, enrollment keys or campaign outputs."""
import csv
import tempfile
from pathlib import Path
import unittest

from plan import plan
import statistics_legacy as stats


def receipt(s, i):
    n, name, attempt = s["pods"], s["slot"], "example-"+str(i)
    dt = float(s["repetition"])
    details = [dict(name=f"pod-{j}", uid=f"uid-{i}-{j}", outcome="active",
                    assignment_seen_after_timeout=False, assigned_ms=0.1, running_ms=0.3,
                    ready_ms=0.4, decision_ms=0.2, active_ms=dt) for j in range(n)]
    counters = dict(generated=2400, emitted=2396, dropped=3, residual=1)
    m = dict(slot=name, attempt=attempt, requested=n, created=n, active=n, assigned=n, running=n, ready=n,
             decision=n, create_failed=0, assignment_timeout=0, decision_failed=0, convergence_timeout=0,
             assignment_seen_after_timeout=0, processes_observed=n, activation_mean_ms=dt,
             activation_median_ms=dt, available_before=104, node_counters=counters, details=details,
             clocks=[dict(label=k, width_ns=50, lower_ns=10, upper_ns=60)
                     for k in ("before", "load1", "after")])
    if s["series"] == "E4":
        by_uid = [dict(uid=r["uid"], running="indeterminate" if j == 1 else "yes",
                       verified_trial=j in (0, 1, 2), positive_window=j == 0,
                       verified_window="yes" if j == 0 else "indeterminate" if j == 1 else "no")
                  for j, r in enumerate(details)]
        left, right = stats.NS * 10, stats.NS * 50
        m["watch"] = dict(freeze_to_window_ns=[1000, 1300])
        m["lifecycles"] = [dict(uid=r["uid"], attempt=attempt, node="worker", boot_id="boot",
                                observed_ns=[0, right+1000], complete=True, spans=[
                                    dict(cid="cid-"+r["uid"], start_ns=[0, left+1 if j == 1 else left-1],
                                         end_ns=[right, right+20], end_kind="observed_running")])
                           for j, r in enumerate(details)]
        reports = []
        for j, bounds in enumerate(([left, left+10], [right-10, right], [right, right+1], None)):
            r = details[j]
            reports.append(dict(attempt=attempt, uid=r["uid"], reported_uid=r["uid"], name=r["name"],
                                sha256=f"{i*10+j:064x}", signed_ns=bounds, boot_id="boot", mode="simulated",
                                node="worker", rejected_by=[] if bounds else ["freshness"],
                                valid=bool(bounds), online_valid=bool(bounds), ed25519=True, digest_match=True,
                                authorized_and_compliant=j == 0, disagreements=[]))
        m["e4"] = dict(attempt=attempt, status="evaluable", node="worker", boot_id="boot", requested=100,
                       trial_ns=[0, right+1000], window_ns=[left,right], counter_read_bounds_ns=[
                           [left-5, left], [right, right+10]], by_uid=by_uid, running=99, running_indeterminate=1,
                       verified_trial=3, verified_window=1, verified_window_indeterminate=1,
                       running_and_verified_window=1, positive_window=1, reports=4,
                       rejected_reports=[reports[-1]["sha256"]], node_counter_delta=counters.copy())
        m["appraisals"] = dict(signed=4, signature_verified=4, valid=3, rejected=1, positive=1,
                               unsigned=0, duplicates=0, created=n, reject_freshness=1)
        m["audit"] = reports
    return dict(status="ok", attempt=attempt, slot=name, pilot=False, metrics=m, archive_sha256=f"{i:064x}",
                profile=dict(attempt=attempt, samples=4, max_gap_ns=100, observed_uids=[r["uid"] for r in details],
                             unsampled_processes=[]),
                issuer=dict(attempt=attempt, slot=name, session="test", created=n, accepted=n, verified_decisions=n))


def fixtures():
    return [receipt(s, i) for i, s in enumerate(plan())]


def read(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


class Statistics(unittest.TestCase):
    def test_artifacts(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            result = stats.write_metrics(fixtures(), folder)
            self.assertEqual({p.name for p in folder.iterdir()}, set(stats.FILES))
            self.assertEqual(result["requested"], 1305)
            self.assertEqual(result["e4_rejected_reports"], 5)
            self.assertEqual(len(read(folder/"uids.csv")), 1305)
            self.assertTrue(read(folder/"uids.csv")[-1]["spans"])
            deployments = read(folder/"deployments.csv")
            self.assertEqual(len(deployments), 25)
            self.assertEqual((deployments[-1]["running_40s"], deployments[-1]["running_upper"]), ("99", "100"))
            self.assertEqual((deployments[-1]["joint_40s"], deployments[-1]["joint_upper"]), ("1", "2"))
            self.assertEqual([r["window_class"] for r in read(folder/"e4_reports.csv")[:4]],
                             ["inside", "boundary", "outside", "rejected"])
            self.assertEqual(len(read(folder/"clocks.csv")), 75)
            self.assertIn("1/99", (folder/"tables.md").read_text(encoding="utf-8"))
            with self.assertRaises(ValueError):
                stats.write_metrics(fixtures(), folder)

    def test_student_mean(self):
        deployments, *_ = stats.reconcile(fixtures())
        means = [x for x in stats.estimates(deployments) if x["metric"] == "activation_mean_ms"]
        self.assertEqual(len(means), 5)
        for x in means:
            self.assertEqual(x["n"], 5)
            self.assertAlmostEqual(x["mean"], 3.0)
            self.assertAlmostEqual(x["mean_ci95_low"], 1.03675684, places=6)
            self.assertAlmostEqual(x["mean_ci95_high"], 4.96324316, places=6)

    def test_no_activation_is_undefined(self):
        rows = fixtures()
        m = rows[0]["metrics"]
        m.update(active=0, convergence_timeout=1, activation_mean_ms=None, activation_median_ms=None)
        m["details"][0].update(active_ms=None, outcome="convergence_timeout")
        deployments, *_ = stats.reconcile(rows)
        x = next(r for r in stats.estimates(deployments) if r["metric"] == "activation_mean_ms")
        self.assertEqual((x["n"], x["undefined"], x["mean"]), (4, 1, 3.5))
        self.assertIsNone(stats.ratio(0, 0))

    def test_duplicate_or_pilot(self):
        rows = fixtures()
        for bad in (rows[:-1], [rows[0]] + rows[:-1], [dict(rows[0], pilot=True)] + rows[1:]):
            with self.assertRaises(ValueError):
                stats.reconcile(bad)

    def test_uid_reuse(self):
        rows = fixtures()
        rows[1]["metrics"]["details"][0]["uid"] = rows[0]["metrics"]["details"][0]["uid"]
        rows[1]["profile"]["observed_uids"] = []
        with self.assertRaisesRegex(ValueError, "UID reused"):
            stats.reconcile(rows)

    def test_rejected_receipt_or_counter_corruption(self):
        for field in ("rejection", "counter", "timing", "cohort"):
            with self.subTest(field=field):
                rows = fixtures()
                m = rows[-1]["metrics"]
                if field == "rejection":
                    m["appraisals"]["rejected"] = 0
                elif field == "counter":
                    m["e4"]["node_counter_delta"]["residual"] = 0
                elif field == "timing":
                    m["audit"][0]["signed_ns"][0] -= 1
                else:
                    m["e4"]["by_uid"].pop()
                with self.assertRaises(ValueError):
                    stats.reconcile(rows)

    def test_full_zero_drops_are_explicit(self):
        self.assertEqual(stats.counter_values(dict(generated=3, emitted=3, dropped=0, residual=0), "hold")
                         ["hold_dropped"], 0)
        with self.assertRaises((ValueError, KeyError)):
            stats.counter_values(dict(generated=3, emitted=3, residual=0), "hold")


if __name__ == "__main__":
    unittest.main()
