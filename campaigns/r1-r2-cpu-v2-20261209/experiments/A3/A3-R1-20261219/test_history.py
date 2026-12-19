"""Audit the archived A1–A3 replay and the boundary with replacement A3 records."""
import json
from pathlib import Path
import tempfile
import unittest
from uuid import UUID

import history as h


def new_records():
    return [dict(pod_uid=str(UUID(int=i+1)), delta_pr_ns=100*h.MS) for i in range(305)]


class HistoricalReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = h.replay()
        cls.rows = cls.out["inventory.csv"]
        cls.files, _ = h.source_data()

    def test_inventory_and_totals(self):
        self.assertEqual(len(self.rows), 415)
        for key in ("run_id", "pod_uid"):
            self.assertEqual(len({r[key] for r in self.rows}), 415)
        totals = [(r["series"], r["starts"], r["valid"], r["ordered"], r["over_100ms"])
                  for r in self.out["totals.csv"]]
        self.assertEqual(totals, [("A1", 30, 30, 30, 1), ("A2", 80, 80, 80, 1),
                                  ("A3", 305, 293, 293, 199), ("A1_A2", 110, 110, 110, 2),
                                  ("original_all", 415, 403, 403, 201)])
        self.assertEqual(self.out["retained.csv"], h.retained())
        self.assertEqual(len(self.out["published-check.csv"]), 16)
        for row in self.rows:
            if row["launcher_present"]:
                self.assertEqual(row["t_r_raw_ns"]-row["t_p_raw_ns"], row["delta_pr_ns"])

    def test_conditions_and_percentiles(self):
        rows = self.out["conditions.csv"]
        self.assertEqual([r["valid"] for r in rows], [30, 20, 20, 20, 20, 5, 50, 238])
        self.assertEqual([round(r["median_ms"], 1) for r in rows[1:5]], [53.4, 49.3, 62.4, 47.7])
        self.assertEqual([round(r["max_ms"], 2) for r in rows[1:5]], [101.86, 99.50, 83.29, 84.74])
        self.assertEqual([round(r["median_ms"], 3) for r in rows[5:]], [35.901, 69.725, 7739.602])
        self.assertEqual([round(r["p95_ms"], 3) for r in rows[5:]], [75.012, 305.169, 25590.785])
        self.assertEqual(h.percentile([5], 95), 5)
        self.assertEqual(h.percentile([0, 101], 95), 95.95)

    def test_missing_slots(self):
        missing = self.out["missing.csv"]
        self.assertEqual(len(missing), 12)
        self.assertEqual({(r["concurrency"], r["repetition"]) for r in missing}, {(50, 2)})
        self.assertEqual(sorted(r["slot"] for r in missing), [2, 4, 5, 6, 13, 15, 16, 19, 38, 42, 46, 47])
        self.assertTrue(all(r["delta_pr_ns"] is None and not r["launcher_present"] for r in missing))
        slot20, = [r for r in self.rows if r["run_id"].startswith("closure-a3-c50-r2-020-")]
        self.assertEqual(slot20["delta_pr_ns"], 2_340_460_163)
        self.assertEqual(len(self.out["a3-series.csv"]), 15)
        self.assertEqual([r["valid"] for r in self.out["a3-series.csv"][-5:]], [50, 38, 50, 50, 50])

    def test_checks_wall_only(self):
        self.assertEqual(h.utc_ns("1970-01-01T00:00:00.000000001Z"), 1)
        self.assertEqual(h.utc_ns("1970-01-01T00:00:01.2Z"), 1_200_000_000)
        row, = self.out["a3-checks-wall.csv"]
        self.assertEqual((row["n"], row["checks_in_later_second"]), (187, 187))
        self.assertEqual(row["min_start_minus_ready_second_ns"], 1_716_425_326)
        self.assertAlmostEqual(row["median_ms"], 17.227381)
        self.assertAlmostEqual(row["p95_ms"], 102.6517495)
        self.assertAlmostEqual(row["max_ms"], 199.876058)
        self.assertTrue(all(r["delta_pr_ns"] > h.NS and r["checks_wall_ns"] < 200*h.MS
                            for r in self.out["a3-over-1s.csv"]))

    def test_altered_archive(self):
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)
            for path in h.SOURCES:
                (dst/Path(path).name).write_bytes((h.RAW/Path(path).name).read_bytes())
            path = dst/"a2-readiness-stress.jsonl"
            path.write_bytes(path.read_bytes().replace(b"closure", b"Closure", 1))
            with self.assertRaisesRegex(ValueError, "archive identity"):
                h.source_data(dst)

    def test_bad_roster_and_identity(self):
        name = "raw/a1-nominal.jsonl"
        for change in (lambda rows: rows.pop(),
                       lambda rows: rows.append(rows[0]),
                       lambda rows: rows[1].update(pod_uid=rows[0]["pod_uid"]),
                       lambda rows: rows[1]["launcher"].update(applied_policy_generation=7),
                       lambda rows: rows[1].update(delta_pr_ns=0)):
            data = [json.loads(s) for s in self.files[name].splitlines()]
            change(data)
            changed = dict(self.files)
            changed[name] = "\n".join(map(json.dumps, data))
            with self.assertRaises(ValueError):
                h.inventory(changed)

    def test_published_discrepancy(self):
        text = self.files["processed/closure-summary-stats.csv"].replace("7739.6018765", "7739.9918765")
        with self.assertRaisesRegex(ValueError, "published discrepancy"):
            h.check_published(self.rows, text)

    def test_write_once(self):
        with tempfile.TemporaryDirectory() as td:
            dst = Path(td)/"output"
            h.replay(dst)
            self.assertEqual({p.name for p in dst.iterdir()}, set(self.out))
            for filename in self.out:
                self.assertEqual((dst/filename).read_bytes(), (h.OUTPUT/filename).read_bytes())
            with self.assertRaises(FileExistsError):
                h.replay(dst)


class ReplacementBoundary(unittest.TestCase):
    def test_counts_only_the_110_retained_rows(self):
        result = h.replacement(new_records())
        self.assertEqual(result, dict(retained=110, new_starts=305, new_valid=305, new_missing=0,
                                      total_starts=415, total_valid=415, total_missing=0,
                                      total_ordered=415, total_negative=0,
                                      total_over_100ms=2, total_over_1s=0))

    def test_keep_signed_and_extreme_totals(self):
        rows = new_records()
        for r, v in zip(rows, (None, -1, 0, h.NS, 200*h.NS)):
            r["delta_pr_ns"] = v
        rows[10]["t_s"] = None
        result = h.replacement(rows)
        self.assertEqual((result["new_valid"], result["total_valid"]), (304, 414))
        self.assertEqual((result["total_ordered"], result["total_negative"]), (413, 1))
        self.assertEqual((result["total_over_100ms"], result["total_over_1s"]), (4, 1))

    def test_invalid_new_records(self):
        archived = h.replay()["inventory.csv"]
        for change in (lambda rows: rows.pop(),
                       lambda rows: rows[0].update(pod_uid=rows[1]["pod_uid"]),
                       lambda rows: rows[0].update(pod_uid=archived[0]["pod_uid"]),
                       lambda rows: rows[0].update(pod_uid=archived[-1]["pod_uid"]),
                       lambda rows: rows[0].update(delta_pr_ns=True),
                       lambda rows: rows[0].update(delta_pr_ns=0.1)):
            data = new_records()
            change(data)
            with self.assertRaises(ValueError):
                h.replacement(data)


if __name__ == "__main__":
    unittest.main()
