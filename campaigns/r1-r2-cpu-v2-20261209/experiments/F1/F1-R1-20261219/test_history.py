"""Regression tests for the four historical input files and the paired exec replay."""
from pathlib import Path
import tempfile
import unittest

import history


class HistoricalReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = history.replay()

    def setUp(self):
        self.raw, _ = history.source_data()

    def test_published_f1_paired_results(self):
        r, = self.results["f1-summary.csv"]
        self.assertEqual((r["blocks"], r["resamples"], r["seed"]), (30, 10000, 20260814))
        self.assertEqual([round(r[k], 4) for k in ("mean_reference_us", "mean_treatment_us",
                         "mean_delta_us", "sd_delta_us", "low95_us", "high95_us", "paired_hedges_g")],
                         [397.1686, 472.8621, 75.6935, 4.8095, 73.9471, 77.3088, 15.3277])
        blocks = self.results["f1-blocks.csv"]
        self.assertEqual(sum(b["first"] == "ON" for b in blocks), 17)
        self.assertEqual(sum(b["attempts_per_condition"]*2 for b in blocks), 120000)

    def test_f1_rejects_repeated_pair_and_arithmetic_changes(self):
        for key, value in [("block", 10), ("diff_usec_per_op", 0), ("n", 42),
                           ("on_cpu_total_seconds", 1.3), ("off_n_errors", 1)]:
            rows = list(self.raw["F1"])
            rows[0] = dict(rows[0], **{key:value})
            with self.subTest(key=key), self.assertRaises(ValueError):
                history.f1_blocks(rows)

    def test_f3_separate_aggregates(self):
        original, inherited = self.results["f3-counts.csv"]
        self.assertEqual([r["incorporated_count"] for r in (original, inherited)], [95008, 55011])
        self.assertEqual([r["incorporated_per_attempt"] for r in (original, inherited)], [19.0016, 11.0022])
        self.assertNotEqual(original["git_commit"], inherited["git_commit"])
        self.assertTrue(all(r["conformance"] == "violation" for r in (original, inherited)))
        self.raw["F3_original"][0]["drop_count"] = None
        with self.assertRaises(ValueError):
            history.f3_counts(self.raw)

    def test_published_f5_order_and_random_stream(self):
        rows = self.results["f5-summary.csv"]
        fields = ("mean_delta_us", "low95_us", "high95_us")
        self.assertEqual([[round(r[k], 4) for k in fields] for r in rows],
                         [[8.5133, 5.0084, 11.8465], [0.4981, -3.711, 4.407],
                          [11.3117, 6.8715, 15.9238], [2.3004, -2.7739, 7.8875]])
        self.assertEqual(sum(r["order"].startswith("C0") for r in self.results["f5-blocks.csv"]), 16)
        self.assertEqual(sum(r["attempts_per_condition"]*4 for r in self.results["f5-blocks.csv"]), 240000)

    def test_f5_rejects_incomplete_or_mixed_blocks(self):
        with self.assertRaises(ValueError):
            history.f5_blocks(self.raw["F5"][:-1])
        for key, value in [("condition", "C2"), ("block_id", 9), ("pod_uid", "another"),
                           ("timestamp", self.raw["F5"][1]["timestamp"]), ("excluded", True),
                           ("n_completed", 1999)]:
            rows = list(self.raw["F5"])
            rows[0] = dict(rows[0], **{key:value})
            with self.subTest(key=key), self.assertRaises(ValueError):
                history.f5_blocks(rows)

    def test_byte_change_is_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            name = Path(history.SOURCES["F1"][0]).name
            (folder/name).write_bytes((history.RAW/name).read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "archive identity"):
                history.source_data(folder)

    def test_export_matches_each_archived_table(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work)/"replay"
            history.replay(target)
            self.assertEqual({p.name:p.read_bytes() for p in target.iterdir()},
                             {p.name:p.read_bytes() for p in history.OUTPUT.iterdir()})
            with self.assertRaises(FileExistsError):
                history.replay(target)


if __name__ == "__main__":
    unittest.main()
