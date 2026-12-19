"""Offline tests. Generated timestamps and rendered artifacts stay in memory or a temporary folder."""
import csv
from itertools import combinations_with_replacement
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from xml.etree import ElementTree

import a3_analysis as a3


def fixtures():
    rows = []
    for n, rep in a3.SERIES:
        for i in range(n):
            p = 10**17 + len(rows)*10**12
            duration = (n*n*rep+i)*a3.NS_MS
            first = p+duration if i % 9 else p-1
            r = max(first, p) + (100-rep)*a3.NS_MS
            c = first-duration*2//3
            b = first-duration//3
            rows.append(dict(concurrency=n, repetition=rep, attempt=f"series-{n}-{rep}",
                             uid=f"synthetic-{n}-{rep}-{i}", generation=rep, boot_id="test-boot",
                             tp_ns=p, ts_ns=first, tr_ns=r, created_ns=[c, c+100],
                             started_ns=[b-200, b+100], main_ns=first-20_000))
    return rows


def event(**changes):
    row = fixtures()[0]
    row.update(tp_ns=10, ts_ns=100, tr_ns=115, created_ns=30, started_ns=45, main_ns=60)
    row.update(changes)
    return row


class TimingTests(unittest.TestCase):
    def test_creation_share_uses_only_complete_stage_rows(self):
        trial = [a3.measure(event(created_ns=[29,31])),
                 a3.measure(event(created_ns=None)),
                 a3.measure(event(tp_ns=30, created_ns=[29,31]))]
        summary = a3.summarize(trial, 1)
        self.assertEqual((summary["n_ready_before_cgroup"], summary["n_stages"]), (1, 2))
        self.assertAlmostEqual(summary["before_creation_share_lo_pct"], 1900/190)
        self.assertAlmostEqual(summary["before_creation_share_hi_pct"], 2200/190)

    def test_orders(self):
        for p, bounds in [(10, (20, 15, 55)), (30, (0, 15, 55)), (38, (0, 7, 55)),
                          (45, (0, 0, 55)), (51, (0, 0, 49)), (100, (0, 0, 0)),
                          (104, (0, 0, 0)), (115, (0, 0, 0))]:
            pod = a3.measure(event(tp_ns=p))
            self.assertEqual(pod["total_ns"], 115-p)
            self.assertEqual(pod["pre_ns"], sum(bounds))
            self.assertEqual(pod["residual_ns"], 115-max(100, p))
            for stage, x in zip(a3.STAGES, bounds):
                for side in ("lo", "hi"):
                    self.assertEqual(pod[f"{stage}_{side}_ns"], x)

    def test_stages_match_brute_force_for_overlapping_and_clipped_intervals(self):
        intervals = list(combinations_with_replacement(range(6), 2))
        for clo, chi in intervals:
            for slo, shi in intervals:
                allowed = [(c, b) for c in range(clo, chi+1) for b in range(slo, shi+1)
                           if c <= b <= 4]
                if not allowed:
                    with self.assertRaises(ValueError):
                        a3._lifecycle((clo, chi), (slo, shi), 4)
                    continue
                bounds = a3._lifecycle((clo, chi), (slo, shi), 4)
                for p in range(6):
                    candidates = [(max(0, c-p), max(0, b-max(p, c)), max(0, 4-max(p, b)))
                                  for c, b in allowed]
                    expected = tuple((min(stage), max(stage)) for stage in zip(*candidates))
                    self.assertEqual(a3._stage_bounds(bounds, p, max(0, 4-p)), expected)

    def test_missing_events(self):
        for label in ("tp_ns", "tr_ns"):
            pod = a3.measure(event(**{label: None}))
            self.assertIsNone(pod["total_ns"])
            self.assertIsNone(pod["over_1s"])
            self.assertIsNone(pod["residual_ns"])
        no_s = a3.measure(event(ts_ns=None, reason="test"))
        self.assertEqual(no_s["total_ns"], 105)
        self.assertIsNone(no_s["pre_ns"])
        self.assertIsNone(no_s["residual_ns"])
        self.assertEqual(no_s["reason"], "test")
        for label in ("created_ns", "started_ns"):
            pod = a3.measure(event(**{label: None}))
            self.assertEqual(pod["pre_ns"], 90)
            self.assertEqual(pod["residual_ns"], 15)
            self.assertIsNone(pod["creation_to_start_hi_ns"])

    def test_optional_main_entry_and_readiness_clipping(self):
        for p, lo, hi, init in ((10, 0, 20, 40), (50, 0, 10, 40), (65, 0, 0, 35), (105, 0, 0, 0)):
            pod = a3.measure(event(tp_ns=p, started_ns=[40, 75]))
            self.assertEqual(pod["start_to_main_lo_ns"], lo)
            self.assertEqual(pod["start_to_main_hi_ns"], hi)
            self.assertEqual(pod["main_to_check_ns"], init)
            self.assertEqual(pod["start_to_check_hi_ns"], hi+init)
        row = event()
        del row["main_ns"]
        pod = a3.measure(row)
        self.assertIsNone(pod["main_to_check_ns"])
        self.assertEqual(pod["start_to_check_hi_ns"], 55)
        self.assertEqual(a3.summarize([pod], 1)["n_main"], 0)

    def test_inconsistent_clock_or_identity(self):
        for kwargs in (dict(tp_ns=116), dict(ts_ns=116), dict(tr_ns=9), dict(ts_ns=44),
                       dict(created_ns=[48, 47]), dict(started_ns=101), dict(created_ns=46),
                       dict(tr_ns=True), dict(tp_ns=1.5), dict(started_ns=-1), dict(uid=""),
                       dict(main_ns=101), dict(main_ns=44)):
            with self.assertRaises(ValueError):
                a3.measure(event(**kwargs))

    def test_strict_threshold_denominators_and_shares(self):
        second = a3.ONE_SECOND
        batch = [a3.measure(event(tp_ns=0, ts_ns=s, tr_ns=r))
                 for s, r in [(100, second), (second, second+1), (None, 2*second),
                              (second, 3*second), (100, None)]]
        report = a3.summarize(batch, 1, long_only=True)
        self.assertEqual((report["n_requested"], report["n_available"], report["n_total"],
                          report["n_decomposed"]), (5, 4, 3, 2))
        self.assertEqual(report["n_pre_positive"], 2)
        self.assertEqual(report["n_pre_gt_residual"], 1)
        self.assertEqual(report["n_residual_gt_1s"], 1)
        self.assertEqual(report["pre_positive_median_ms"], 1000)
        self.assertEqual(report["residual_median_ms"], 1000.0000005)
        self.assertEqual(report["total_p95_ms"], 2900)
        self.assertEqual(report["residual_p95_ms"], 1900.00000005)
        self.assertAlmostEqual(report["residual_share_pct"], 100*(2*second+1)/(4*second+1))

    def test_zero_pre_and_empty_strata(self):
        batch = [a3.measure(event(tp_ns=100)) for _ in range(5)]
        all_rows = a3.summarize(batch, 1)
        self.assertEqual(all_rows["n_pre_positive"], 0)
        self.assertIsNone(all_rows["pre_positive_median_ms"])
        self.assertEqual(all_rows["residual_share_pct"], 100)
        long = a3.summarize(batch, 1, long_only=True)
        self.assertEqual(long["n_long"], 0)
        self.assertIsNone(long["residual_share_pct"])
        self.assertIsNone(long["residual_p95_ms"])
        self.assertIsNone(long["start_to_check_median_lo_ms"])


class OutputTests(unittest.TestCase):
    def test_full_design_repeatable_and_order_independent(self):
        rows = fixtures()
        with TemporaryDirectory() as tmp:
            d = Path(tmp)
            result = a3.analyze(rows, d)
            self.assertEqual(result["cooperative_n"], 415)
            self.assertEqual([x["n_total"] for x in result["levels"]], [5, 50, 250])
            self.assertEqual(len(result["series"]), 15)
            self.assertEqual(len(result["long"]), 18)
            for x in result["levels"]:
                self.assertEqual(x["n_stages"], x["n_total"])
                self.assertEqual(x["n_main"], x["n_total"])
                self.assertEqual(x["paired_pre_ns"] + x["paired_residual_ns"], x["paired_total_ns"])
            files = {f.name: f.read_bytes() for f in d.iterdir()}
            self.assertEqual(set(files), {"a3_series.csv", "a3_levels.csv", "a3_long.csv",
                                          "a3_pods.csv", "tables.md", "summary.svg", "summary.pdf"})
            for file, count in (("a3_series.csv", 15), ("a3_levels.csv", 3),
                                ("a3_long.csv", 18), ("a3_pods.csv", 305)):
                self.assertEqual(len(list(csv.DictReader(files[file].decode().splitlines()))), count)
            self.assertIn("svg", ElementTree.fromstring(files["summary.svg"]).tag)
            self.assertTrue(files["summary.pdf"].startswith(b"%PDF-"))
            self.assertEqual(a3.analyze(rows[::-1], d), result)
            self.assertEqual(files, {f.name: f.read_bytes() for f in d.iterdir()})

    def test_missing_measurements_are_preserved(self):
        rows = fixtures()
        rows[0].update(ts_ns=None, reason="missing test record")
        rows[1].update(tr_ns=None)
        rows[2].update(tp_ns=None)
        rows[3].update(started_ns=None)
        for row in rows[5:]:
            row["tr_ns"] = None
        with TemporaryDirectory() as tmp:
            result = a3.analyze(rows, tmp)
            self.assertEqual(result["cooperative_n"], 113)
            level = result["levels"][0]
            self.assertEqual((level["n_total"], level["n_decomposed"], level["n_stages"]), (3, 2, 1))
            with (Path(tmp)/"a3_pods.csv").open(encoding="utf-8", newline="") as stream:
                pods = list(csv.DictReader(stream))
            self.assertEqual(len(pods), 305)
            self.assertEqual(pods[0]["reason"], "missing test record")
            self.assertEqual(pods[0]["missing"], "ts_ns")
            self.assertEqual(pods[0]["pre_ns"], "")
            self.assertTrue(pods[0]["total_ns"])
            self.assertIn("Pre-check stages for all margins", (Path(tmp)/"summary.svg").read_text(encoding="utf-8"))

    def test_reject_duplicate_incomplete_or_inconsistent_series(self):
        rows = fixtures()
        with TemporaryDirectory() as tmp:
            for bad in [rows[:-1], rows[1:], rows+[rows[0]], rows[:-1]+[rows[-2]],
                        rows[:-1]+[dict(rows[-1], boot_id="other")],
                        rows[:-1]+[dict(rows[-1], attempt="other")]]:
                with self.assertRaises(ValueError):
                    a3.analyze(bad, tmp)
            self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
