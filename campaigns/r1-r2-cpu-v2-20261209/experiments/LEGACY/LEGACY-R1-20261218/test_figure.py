"""Synthetic-only tests for the publication figure. All artifacts are temporary."""
import csv
from pathlib import Path
from statistics import mean, median
import tempfile
import unittest
from xml.etree import ElementTree as ET

import figure
from statistics_legacy import write_metrics
from test_statistics_legacy import fixtures


def synthetic():
    receipts = fixtures()
    for r in receipts[:20]:
        m = r["metrics"]
        for row in m["details"]:
            row["active_ms"] *= 1300
        m["activation_mean_ms"] = mean(row["active_ms"] for row in m["details"])
        m["activation_median_ms"] = median(row["active_ms"] for row in m["details"])
    return receipts


class PublicationFigure(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_self_contained_and_bounded(self):
        write_metrics(synthetic(), self.root)
        path = figure.write_figure(self.root)
        self.assertEqual(path, self.root/"summary.svg")
        graphic = ET.parse(path).getroot()
        self.assertEqual(graphic.attrib["role"], "img")
        self.assertEqual(len(graphic.findall(".//{*}circle")), 21)
        titles = [e.text for e in graphic.findall(".//{*}title")]
        self.assertEqual(sum(t.startswith("E1,") for t in titles), 20)
        self.assertEqual(sum(t.startswith("E4,") for t in titles), 25)
        self.assertIn("E4, run 4, Running 40 s, 99–100/100 UIDs", titles)
        self.assertIn("E4, run 3, Both, hold, 1–2/100 UIDs", titles)
        self.assertIn("E4, run 1, Valid in trial, 3/100 UIDs", titles)
        self.assertIn("E4, run 1, Positive in hold, 1/100 UIDs", titles)
        self.assertIn("E1, 100 requested, run 1, 100/100 active, mean 1.3 s", titles)
        for tag in ("image", "script", "foreignObject"):
            self.assertFalse(graphic.findall(".//{*}"+tag))
        for point in graphic.findall(".//{*}circle"):
            self.assertTrue(0 < float(point.attrib["cx"]) < figure.WIDTH)
            self.assertTrue(0 < float(point.attrib["cy"]) < figure.HEIGHT)
        with self.assertRaises(FileExistsError):
            figure.write_figure(self.root)

    def test_undefined_mean_is_not_zero(self):
        data = fixtures()
        m = data[0]["metrics"]
        m.update(active=0, convergence_timeout=1, activation_mean_ms=None, activation_median_ms=None)
        m["details"][0].update(active_ms=None, outcome="convergence_timeout")
        write_metrics(data, self.root)
        xml = figure.write_figure(self.root).read_text(encoding="utf-8")
        self.assertIn("E1, 1 requested, run 1, 0/1 active, mean — ms", xml)
        self.assertEqual(xml.count("<circle "), 20)

    def test_constant_means_and_zero_scale(self):
        early = {1: ([(0.0, 1, "attempt")], 0, (None, None))}
        _, _, ticks = figure.scale(early)
        self.assertGreater(ticks[-1], ticks[0])

    def test_negative_confidence_endpoint_retained(self):
        early = {1: ([(12, 1, "attempt")], 12, (-1, 25))}
        unit, _, ticks = figure.scale(early)
        self.assertEqual(unit, "ms")
        self.assertLessEqual(ticks[0], -1)
        self.assertGreaterEqual(ticks[-1], 25)

    def test_reject_inconsistent_uid_counts(self):
        write_metrics(fixtures(), self.root)
        path = self.root/"deployments.csv"
        with path.open(encoding="utf-8", newline="") as stream:
            records = list(csv.DictReader(stream))
        records[-1]["joint_40s"] = "100"
        with path.open("w", encoding="utf-8", newline="") as stream:
            out = csv.DictWriter(stream, fieldnames=records[0])
            out.writeheader()
            out.writerows(records)
        with self.assertRaisesRegex(ValueError, "joint_40s"):
            figure.write_figure(self.root)
        self.assertFalse((self.root/"summary.svg").exists())

    def test_missing_position_rejected(self):
        write_metrics(fixtures(), self.root)
        path = self.root/"deployments.csv"
        path.write_text("\n".join(path.read_text(encoding="utf-8").splitlines()[:-1]), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "missing deployment"):
            figure.write_figure(self.root)


if __name__ == "__main__":
    unittest.main()
