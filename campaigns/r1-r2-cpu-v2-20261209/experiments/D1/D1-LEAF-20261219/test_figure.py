"""D1 figure tests use synthetic observations only, in temporary output folders."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from xml.etree import ElementTree

import figure


def fixtures():
    return [dict(tool="runtimeguard", placement=placement, rep=i, identity=True, allowed_pair=True,
                 policy_pair=True, linked_pair=True, both_report_leaf=True)
            for placement in ("same", "move") for i in range(1, 11)]


def cells(dest):
    svg = ElementTree.parse(dest / "summary.svg")
    return {element.get("id"): element.get("aria-label") for element in svg.iter()
            if element.get("aria-label") is not None}


class FigureTests(unittest.TestCase):
    def test_design_and_reproducibility(self):
        rows = fixtures()
        with TemporaryDirectory() as work:
            dest = Path(work)
            figure.render(rows, dest)
            before = {p.name: p.read_bytes() for p in dest.iterdir()}
            self.assertEqual(set(before), {"summary.svg", "summary.pdf"})
            self.assertTrue(before["summary.pdf"].startswith(b"%PDF-"))
            self.assertNotIn(b"<image", before["summary.svg"])
            labels = cells(dest)
            self.assertEqual(len(labels), 10)
            for placement in ("same", "move"):
                for key in ("identity", "allowed_pair", "policy_pair", "linked_pair", "both_report_leaf"):
                    self.assertIn("Observed in 10 of 10 pairs.", labels[f"{placement}-{key}"])
            figure.render(rows[::-1], dest)
            self.assertEqual(before, {p.name: p.read_bytes() for p in dest.iterdir()})

    def test_partial_and_zero_counts(self):
        rows = fixtures()
        for row in rows:
            if row["placement"] == "move":
                row["linked_pair"] = False
                row["policy_pair"] = row["rep"] not in (2, 9)
            else:
                row["identity"] = row["rep"] < 6
                row["allowed_pair"] = row["rep"] != 1
                row["both_report_leaf"] = row["rep"] not in (1, 4)
        with TemporaryDirectory() as work:
            dest = Path(work)
            figure.render(rows, dest)
            labels = cells(dest)
            self.assertIn("5 of 10", labels["same-identity"])
            self.assertIn("9 of 10", labels["same-allowed_pair"])
            self.assertIn("0 of 10", labels["move-linked_pair"])
            self.assertIn("8 of 10 pairs. Absent in repetitions 2, 9.", labels["move-policy_pair"])
            self.assertIn("10 of 10", labels["same-linked_pair"])
            self.assertIn("8 of 10 pairs. Absent in repetitions 1, 4.", labels["same-both_report_leaf"])

    def test_print_bounds_and_description(self):
        with TemporaryDirectory() as work:
            dest = Path(work)
            figure.render(fixtures(), dest)
            root = ElementTree.parse(dest / "summary.svg")
            description = root.findtext("{*}desc")
            self.assertNotIn("Tetragon", description)
            for term in ("authorised reads", "no evidence about refusals", "RuntimeGuard",
                         "worker", "34-byte marker", "Report linkage", "Container attribution",
                         "active, verified policy", "new Pod UID", "calibration pair excluded"):
                self.assertIn(term, description)
            self.assertEqual(description.count("Observed in 10 of 10 pairs."), 10)
            for node in root.iterfind(".//{*}text"):
                size, x, y = (float(node.get(k)) for k in ("font-size", "x", "y"))
                self.assertGreaterEqual(size, 20)
                self.assertLess(y+size/3, figure.HEIGHT)
                if x < figure.CENTRES[0]-153 and figure.BODY_TOP < y < figure.BODY_END:
                    font = "D1-bold" if node.get("font-weight") == "700" else "D1"
                    end = x+figure.pdfmetrics.stringWidth(node.text, font, size)
                    self.assertLessEqual(end, figure.CENTRES[0]-153-20)

    def test_reject_incomplete_or_inconsistent_pairs_before_publication(self):
        rows = fixtures()
        missing = dict(rows[0])
        del missing["policy_pair"]
        with TemporaryDirectory() as work:
            dest = Path(work)
            invalid = [rows[:-1], rows+[rows[0]], rows[1:]+[rows[-1]], rows[1:]+[missing]]
            for field, value in [("tool", "other"), ("placement", "other"), ("rep", True), ("rep", 11),
                                 ("identity", 1), ("allowed_pair", None), ("policy_pair", "True"),
                                 ("linked_pair", None), ("both_report_leaf", None)]:
                invalid.append(rows[1:]+[dict(rows[0], **{field:value})])
            for bad in invalid:
                with self.assertRaises(ValueError):
                    figure.render(bad, dest)
            self.assertEqual(list(dest.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
