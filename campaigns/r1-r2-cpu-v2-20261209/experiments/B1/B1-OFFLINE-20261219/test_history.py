"""Replay checks for the two historical B1 data sources."""
import json
import os
from pathlib import Path
import unittest

import history


class HistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(os.environ.get("B1_INPUT_CHECKOUT", Path(__file__).resolve().parents[5]))
        cls.data = {name: (root / name).read_bytes() for name in history.INPUTS}
        cls.rows = history.analyze(cls.data.__getitem__)

    def reject(self, key, content):
        modified = dict(self.data)
        modified[key] = content
        self.assertNotEqual(content, self.data[key])
        with self.assertRaises(ValueError):
            history.analyze(modified.__getitem__)

    def test_denominators(self):
        rows = self.rows["historical_runs"]
        self.assertEqual([r["attempted"] for r in rows], [1000, 10000, 49999, 99995])
        for r in rows:
            self.assertEqual(r["excess_observed_minus_attempted"], 26)
            self.assertEqual(r["archived_gap"], -26)
            self.assertEqual(r["archived_loss_rate"], -26 / r["attempted"])
            self.assertIsNone(r["node_drop_count_after"])
            self.assertIsNone(r["node_drop_delta"])
            self.assertFalse(r["drop_fraction_evaluable"])

    def test_no_invented_zero(self):
        key = history.INPUTS[0]
        rows = [json.loads(line) for line in self.data[key].splitlines()]
        rows[0]["node_drop_count_after"] = 0
        self.reject(key, b"\n".join(json.dumps(r).encode() for r in rows))

    def test_summary_disagreement(self):
        key = history.INPUTS[1]
        self.reject(key, self.data[key].replace(b",1026,", b",1025,"))

    def test_trace_counts(self):
        summary, = self.rows["local_summary"]
        self.assertFalse(summary["formal"])
        self.assertFalse(summary["historical_offset_explained"])
        self.assertEqual(summary["target_attempts"], 100)
        self.assertEqual(summary["target_successes"], 100)
        self.assertEqual(summary["off_target_attempts"], 4)
        self.assertEqual(summary["off_target_successes"], 3)
        self.assertEqual(summary["off_target_before_first_target"], 4)
        self.assertEqual(summary["off_target_on_generator_exec_tid"], 4)
        rows = self.rows["local_opens"]
        self.assertEqual(len(rows), 104)
        self.assertEqual([r["errno"] for r in rows if not r["success"]], ["ENOENT"])

    def test_missing_trace_return(self):
        key = history.INPUTS[2]
        lines = self.data[key].splitlines()
        line = next(i for i, v in enumerate(lines) if b"ENOENT" in v)
        self.reject(key, b"\n".join(lines[:line] + lines[line+1:]))

    def test_unparseable_line(self):
        key = history.INPUTS[2]
        self.reject(key, self.data[key].replace(b" openat(", b" incomplete(", 1))


if __name__ == "__main__":
    unittest.main()
