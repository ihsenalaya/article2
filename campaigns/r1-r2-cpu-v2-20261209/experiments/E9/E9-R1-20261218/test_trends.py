"""Synthetic tests of the offline E9 descriptive screen. No host connections."""
import csv
import json
import math
from pathlib import Path
import tempfile
import unittest

import e9_stats
from roster import roster
import trends


class Diagnostics(unittest.TestCase):
    def test_known_line_and_standard_errors(self):
        y = [[a-.1, a, a+.1] for a in (3, 5, 7)]
        d, line, details = trends.screen([1, 2, 3], y)
        self.assertEqual(d["decision"], "descriptive_line")
        self.assertAlmostEqual(d["ss_pure"], .06)
        self.assertAlmostEqual(d["ss_lack"], 0)
        self.assertAlmostEqual(d["r_squared"], 24/24.06)
        self.assertAlmostEqual(d["f_critical_95"], 5.98738, places=4)
        self.assertAlmostEqual(sum(h for _, h in details), 2)
        self.assertAlmostEqual(line["slope"], 2)
        self.assertAlmostEqual(line["intercept"], 1)
        self.assertAlmostEqual(line["slope_low95"], 2 - 2.364624*math.sqrt(.06/7/6))
        self.assertAlmostEqual(line["intercept_high95"], 1 + 2.364624*math.sqrt(.06/7*(1/9+4/6)))
        self.assertEqual(line["residual_df"], 7)
        self.assertAlmostEqual(line["slope_by_repeat_low95"], 2)

    def test_high_r2_with_detectable_curvature(self):
        d, line, _ = trends.screen([0, .1, 1, 10],
                                   [[v-.001, v, v+.001] for v in (1, 1.1, 1.8, 11)])
        self.assertGreater(d["r_squared"], .99)
        self.assertAlmostEqual(d["f_critical_95"], 4.45897, places=4)
        self.assertGreater(d["f_lack"], d["f_critical_95"])
        self.assertEqual(d["decision"], "lack_of_fit")
        self.assertIsNone(line)

    def test_exact_and_undefined(self):
        x = [10, 100, 1000]
        d, fit, _ = trends.screen(x, [[value]*3 for value in x])
        self.assertEqual(d["decision"], "exact_grid")
        self.assertIsNone(d["f_lack"])
        self.assertEqual(fit["slope_low95"], fit["slope_high95"])
        self.assertEqual(fit["interval_status"], "degenerate_zero_residual_variance")
        for levels in ([4, 4, 4], [1, 2, 3]):
            d, fit, _ = trends.screen(x, [[v]*3 for v in levels])
            self.assertIsNone(fit)
            if levels[0] == 4:
                self.assertIsNone(d["r_squared"])
            else:
                self.assertEqual(d["lack_status"], "zero_pure_error_with_deviation")

    def test_noise_and_broken_grid(self):
        d, fit, _ = trends.screen([1, 2, 3], [[v, v+20, v+40] for v in (1, 2, 3)])
        self.assertEqual(d["decision"], "weak_trial_fit")
        self.assertIsNone(fit)
        for x, y in [([1, 1, 2], [[1]*3]*3), ([1, 2, 3], [[1]*2]*3)]:
            with self.assertRaises(ValueError):
                trends.screen(x, y)


class Pipeline(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(directory.cleanup)
        base = Path(directory.name)
        self.analysis, self.out = base/"analysis", base/"trends"
        self.plan, self.data = base/"roster.csv", base/"attempts.jsonl"
        rows = roster()
        e9_stats.write_rows(self.plan, list(rows[0]), rows)
        self.rows = []
        for row in rows:
            n, rate, u = (row[k] for k in ("pods", "rate", "updates"))
            m = dict(active_pods=n, signed_pods=n, agent_cpu_cores=n/1000 + (row["repeat"]-1)/10000,
                     api_calls_per_cycle=4*n + 2, cycle_ms_mean=5*n, applied_updates_s=u,
                     generated_s=rate, emitted_s=rate, achieved_ops_s=rate - row["repeat"])
            if row["placement"] == "AB":
                m["agent_cpu_cores"] = 9999
            if row["maxpods"] == 250:
                m["agent_cpu_cores"] += 5
            self.rows.append(dict(slot=row["slot"], status="ok", attempt="test-"+row["slot"], metrics=m))

    def stage(self):
        self.data.write_text("".join(json.dumps(r)+"\n" for r in self.rows), encoding="utf-8")
        e9_stats.analyze(self.plan, self.data, self.analysis)

    def test_reconciled_trials_and_retry(self):
        self.rows.insert(0, dict(slot=self.rows[0]["slot"], attempt="early", status="invalid", reason="fixture"))
        self.stage()
        result = trends.analyze(self.analysis, self.out)
        self.assertEqual((result["evaluable"], result["screened"]), (48, 19))
        diagnostics = trends.read(self.out/"diagnostics.csv")
        self.assertTrue(all(r["placement"] == "A" for r in diagnostics))
        rows = trends.read(self.out/"levels.csv")
        self.assertTrue(all(r["n"] == "3" and "early" not in r["attempts"] for r in rows))
        reference = [r for r in rows if r["condition"] == "P50" and r["metric"] == "agent_cpu_cores"]
        self.assertEqual(len(reference), 4)
        self.assertEqual(len({r["attempts"] for r in reference}), 1)
        lines = trends.read(self.out/"coefficients.csv")
        for series, a in (("population_110", .0001), ("population_250", 5.0001)):
            line, = [l for l in lines if l["series"] == series and l["metric"] == "agent_cpu_cores"]
            self.assertAlmostEqual(float(line["slope"]), .001)
            self.assertAlmostEqual(float(line["intercept"]), a)
        with self.assertRaises(FileExistsError):
            trends.analyze(self.analysis, self.out)

    def test_incomplete_design_holds_all_estimates(self):
        self.rows = [r for r in self.rows if r["slot"] != "Psplit-03"]
        self.stage()
        result = trends.analyze(self.analysis, self.out)
        self.assertFalse(result["complete"])
        self.assertEqual(result["outstanding_slots"], ["Psplit-03"])
        self.assertEqual([p.name for p in self.out.iterdir()], ["coverage.json"])

    def test_missing_metric_holds_all_estimates(self):
        self.rows[0]["metrics"]["cycle_ms_mean"] = None
        self.stage()
        result = trends.analyze(self.analysis, self.out)
        self.assertFalse(result["complete"])
        self.assertIn("R100/cycle_ms_mean", result["incomplete_cells"])
        self.assertFalse((self.out/"coefficients.csv").exists())

    def test_reject_modified_summary(self):
        self.stage()
        file = self.analysis/"stats.csv"
        rows = trends.read(file)
        next(r for r in rows if r["metric"] == "applied_updates_s" and r["condition"] == "U1")["mean"] = "9999"
        file.unlink()
        e9_stats.write_rows(file, list(rows[0]), rows)
        with self.assertRaisesRegex(ValueError, "summary mismatch"):
            trends.analyze(self.analysis, self.out)


if __name__ == "__main__":
    unittest.main()
