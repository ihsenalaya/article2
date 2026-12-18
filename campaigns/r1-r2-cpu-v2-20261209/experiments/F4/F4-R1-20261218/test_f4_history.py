"""Tests for the historical F4 projection. All inputs are local Git objects."""
from collections import Counter
import csv
import statistics
import unittest
from unittest.mock import patch

import f4_history as history


class HistoricalF4(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = history.read_archive()
        cls.rows = history.reconstruct(cls.raw)

    def test_published_projection(self):
        published = history.TABLE.read_text(encoding="utf-8")
        self.assertEqual(published, history.render(self.rows))
        lines = list(csv.DictReader(published.splitlines()))
        self.assertEqual(len(lines), 24)
        self.assertEqual(len(set(row["run_id"] for row in lines)), 24)
        for (mode, line, trial), row in zip(self.raw, lines):
            self.assertEqual(row["observation"], mode)
            self.assertEqual(int(row["source_line"]), line)
            self.assertEqual(row["source_blob"], history.SOURCES[mode][1])
            self.assertEqual(row["run_id"], trial["run_id"])
            self.assertEqual(row["recorded_git_commit"], trial["git_commit"])
            self.assertEqual(float(row["throughput_ops_per_s"]), trial["agg_ops_per_second"])
            for counter in history.COUNTERS:
                self.assertEqual(row[counter], str(trial.get(counter, "")))

    def test_denominators(self):
        expected = Counter({(m, c): 3 for m in ("ON", "OFF") for c in (1, 2, 4, 8)})
        self.assertEqual(Counter((r["observation"], r["concurrency"]) for r in self.rows), expected)
        for mode in ("ON", "OFF"):
            rows = [r for r in self.rows if r["observation"] == mode]
            self.assertEqual(sum(r["attempts"] for r in rows), 67500)
            self.assertEqual(sum(r["completed"] for r in rows), 67500)
            self.assertEqual(sum(r["errors"] for r in rows), 0)

    def test_no_concurrent_cpu_estimates(self):
        self.assertEqual(sum(r["historical_cpu_seconds"] == "" for r in self.rows), 18)
        for (_, _, trial), row in zip(self.raw, self.rows):
            if trial["concurrency"] == 1:
                self.assertEqual(row["cpu_status"], "historical_single_worker")
                self.assertEqual(row["historical_cpu_seconds"], trial["cpu_total_seconds"])
            else:
                self.assertEqual(row["cpu_status"], "excluded_overlapping_intervals")
                self.assertEqual(row["historical_cpu_seconds"], "")

    def test_reported_table(self):
        report = (history.HERE / "HISTORY.md").read_text(encoding="utf-8")
        for c in (1, 2, 4, 8):
            cells = []
            for mode in ("ON", "OFF"):
                rates = [r["throughput_ops_per_s"] for r in self.rows
                         if r["observation"] == mode and r["concurrency"] == c]
                cells.append(f"{statistics.mean(rates):.2f} ± {statistics.stdev(rates):.2f}")
            self.assertIn(f"| {c} | {c * 1500} | {cells[0]} | {cells[1]} |", report)

    def test_rejects_missing_or_duplicate_trials(self):
        mode, line, trial = self.raw[-1]
        reused_id = (mode, line, dict(trial, run_id=self.raw[0][2]["run_id"]))
        for records in (self.raw[:-1], self.raw + self.raw[:1], self.raw[:-1] + [reused_id]):
            with self.assertRaises(ValueError):
                history.reconstruct(records)

    def test_rejects_inconsistent_fields(self):
        mode, line, trial = self.raw[0]
        for field, value in (("condition", "off"), ("agg_ops_per_second", 0), ("total_ops", 1499),
                             ("total_errors", 1), ("wall_seconds", 0), ("outcome", "failed"),
                             ("op", "file"), ("n_per_worker", 1499)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                history.reconstruct([(mode, line, {**trial, field: value}), *self.raw[1:]])

    def test_rejects_tag_or_blob_substitution(self):
        with patch.object(history, "git", return_value=b"unexpected"), self.assertRaisesRegex(
                ValueError, "commit"):
            history.read_archive()
        with patch.object(history, "git", side_effect=[history.COMMIT.encode(), b"{}"]), \
                self.assertRaisesRegex(ValueError, "blob"):
            history.read_archive()


if __name__ == "__main__":
    unittest.main()
