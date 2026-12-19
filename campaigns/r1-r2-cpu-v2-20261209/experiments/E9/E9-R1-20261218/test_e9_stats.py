#!/usr/bin/env python3
"""Synthetic, offline tests of E9 summary generation. No Azure access."""
import csv
import json
import tempfile
import unittest
from pathlib import Path

from e9_stats import analyze, describe


HEADER = "slot,condition,repeat,pods,maxPods\n"
PLAN = HEADER + "a,A,1,100,110\nb,A,2,100,110\nc,A,3,100,110\nd,B,1,100,250\n"


def trial(slot, number, active=100, signed=85, **metrics):
    return {"slot": slot, "attempt": slot + str(number), "status": "ok",
            "metrics": dict(metrics, active_pods=active, signed_pods=signed)}


class AnalysisTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(work.cleanup)
        base = Path(work.name)
        self.plan, self.data, self.out = base / "plan.csv", base / "attempts.jsonl", base / "out"
        self.plan.write_text(PLAN, encoding="utf-8-sig")

    def run_rows(self, rows, required=()):
        self.data.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
        return analyze(self.plan, self.data, self.out, required)

    def read_rows(self, filename):
        with (self.out / filename).open(encoding="utf-8", newline="") as stream:
            return list(csv.DictReader(stream))

    def test_trial_distribution_and_zero_denominator(self):
        report = self.run_rows([
            trial("a", 1, 25, 10, rate=1), trial("b", 1, 100, 100, rate=2),
            trial("c", 1, 0, 0, rate=3), trial("d", 1, rate=0),
        ], ["rate"])
        self.assertTrue(report["complete"])
        self.assertEqual(report, json.loads((self.out / "coverage.json").read_text()))
        stats = {(s["condition"], s["metric"]): s for s in self.read_rows("stats.csv")}
        rate = stats["A", "rate"]
        self.assertEqual((rate["n"], float(rate["mean"]), float(rate["sd"])), ("3", 2, 1))
        self.assertAlmostEqual(float(rate["mean_ci95_low"]), -0.484138, places=5)
        self.assertAlmostEqual(float(rate["mean_ci95_high"]), 4.484138, places=5)
        self.assertEqual(stats["B", "rate"]["mean_ci95_low"], "")
        self.assertEqual(stats["B", "rate"]["mean"], "0")
        self.assertEqual(stats["A", "signed_fraction"]["n"], "2")
        self.assertEqual(stats["A", "signed_fraction"]["absent_or_undefined"], "1")
        self.assertEqual(json.loads(stats["A", "signed_fraction"]["attempts"]), ["a1", "b1"])
        trials = self.read_rows("trials.csv")
        self.assertEqual(trials[0]["active_fraction"], "0.25")
        self.assertEqual(trials[0]["signed_fraction"], "0.4")
        self.assertEqual(trials[2]["signed_fraction"], "")
        self.assertEqual(trials[2]["active_fraction"], "0.0")
        self.assertEqual(trials[3]["maxPods"], "250")
        self.assertEqual(trials[3]["input_line"], "4")
        with self.assertRaises(FileExistsError):
            analyze(self.plan, self.data, self.out)

    def test_retry_partial_missing_and_not_started(self):
        report = self.run_rows([
            dict(trial("a", 1, rate=900), status="invalid", reason="interrupted", finished=False),
            trial("a", 2, rate=0),
            trial("c", 1, rate=None),
            dict(trial("d", 1, rate=12), status="invalid", reason="export failed"),
        ], ["rate"])
        self.assertFalse(report["complete"])
        self.assertEqual(report["launched_attempts"], 4)
        self.assertEqual(report["finished_attempts"], 3)
        self.assertEqual(report["attempted_slots"], 3)
        self.assertEqual(report["retry_attempts"], 1)
        self.assertEqual(report["evaluable_slots"], 1)
        self.assertEqual(report["unattempted_slots"], ["b"])
        self.assertEqual(report["missing_slots"], ["b", "c", "d"])
        self.assertEqual(report["excluded_attempts"][1]["missing_required"], "rate")
        self.assertEqual([r["status"] for r in self.read_rows("trials.csv")],
                         ["invalid", "ok", "unattempted", "incomplete", "invalid"])
        rows = [r for r in self.read_rows("stats.csv") if r["metric"] == "rate"]
        self.assertEqual([(r["n"], r["mean"]) for r in rows], [("1", "0"), ("0", "")])

    def test_counts_are_required_without_extra_flags(self):
        report = self.run_rows([trial("a", 1, signed=None), trial("b", 1, active=None)])
        self.assertEqual(report["evaluable_slots"], 0)
        self.assertEqual([r["missing_required"] for r in report["excluded_attempts"]],
                         ["signed_pods", "active_pods"])

    def test_empty_ledger(self):
        report = self.run_rows([])
        self.assertEqual(report["unattempted_slots"], ["a", "b", "c", "d"])
        self.assertEqual(report["launched_attempts"], 0)
        self.assertFalse(report["complete"])

    def test_ambiguous_or_impossible_attempt_rejected(self):
        row = trial("a", 1)
        for rows in [
                [row, trial("a", 2)], [row, dict(trial("b", 1), attempt="a1")],
                [trial("a", 1, 65, 66)], [trial("a", 1, 101, 100)],
                [trial("a", 1, 0, -1)], [trial("a", 1, 100.5)], [trial("z", 1)],
                [dict(row, status="invalid")], [dict(row, status="pilot")],
                [dict(row, finished=False)], [trial("a", 1, rate=True)],
                [trial("a", 1, rate=float("nan"))], [trial("a", 1, rate=float("inf"))],
                [trial("a", 1, maxPods=110)], [trial("a", 1, signed_fraction=1)]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.run_rows(rows)
        self.assertFalse(self.out.exists())

    def test_bad_roster(self):
        for rows in [PLAN+"e,A,1,100,110\n", PLAN+"a,A,4,100,110\n",
                     PLAN+"e,A,4,50,110\n", HEADER, HEADER+"a,A,1,100\n"]:
            self.plan.write_text(rows)
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.run_rows([])

    def test_duplicate_json_key(self):
        self.data.write_text('{"slot":"a","slot":"b","attempt":"x","status":"ok"}\n')
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            analyze(self.plan, self.data, self.out)

    def test_no_spurious_ci(self):
        self.assertEqual(describe([]), {})
        self.assertNotIn("mean_ci95_low", describe([1]))
        self.assertEqual(describe([25]*5)["mean_ci95_high"], 25)
        self.assertAlmostEqual(describe([1, 2, 3, 4, 5])["mean_ci95_high"], 4.963243, places=5)


if __name__ == "__main__":
    unittest.main()
