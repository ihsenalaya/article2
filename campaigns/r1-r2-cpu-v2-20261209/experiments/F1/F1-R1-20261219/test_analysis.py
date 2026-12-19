"""Synthetic measurements only. No cluster calls. All output uses temporary directories."""
import csv
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree as ET

import f1_analysis as analysis
import figure
from plan import roster


def fixtures():
    rows = []
    for cell in roster():
        b, pos = cell["block"], cell["position"]
        original = cell["variant"] == "original"
        d = ((0, -2, 6, 6+3*b) if original else (0, 1, 9, 9+2*b))[int(cell["mode"][1])]
        errors = 2000 if (b, pos) == (1, 1) else int(pos == 2)
        rows.append(dict(cell, attempt=f"fixture-{b}-{pos}", completed=2000-errors, errors=errors,
                         self_user_us=(50+b)*2000, self_sys_us=100*2000,
                         children_user_us=(270 if original else 190)*2000,
                         children_sys_us=(60+d)*2000, wall_ns=(700+b-2*d)*2000000))
    return rows


def read(path):
    with path.open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


class AnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        area = tempfile.TemporaryDirectory()
        cls.addClassCleanup(area.cleanup)
        cls.root = Path(area.name)
        cls.out = cls.root / "analysis"
        cls.out.mkdir()
        (cls.out/"unrelated.txt").write_bytes(b"keep")
        cls.result = analysis.analyze(fixtures()[::-1], cls.out)

    def test_exact_roster_and_unfavorable_outcomes(self):
        trials = read(self.out/"trials.csv")
        self.assertEqual(len(trials), 240)
        self.assertEqual([(int(r["block"]), int(r["position"]), r["variant"], r["mode"]) for r in trials],
                         [(r["block"], r["position"], r["variant"], r["mode"]) for r in roster()])
        self.assertEqual((self.result["attempted"], self.result["completed"], self.result["errors"]),
                         (480000, 477970, 2030))
        self.assertEqual((trials[0]["completed"], trials[0]["errors"]), ("0", "2000"))
        for r in trials:
            total = sum(int(r[k]) for k in analysis.CPU)
            self.assertEqual(float(r["cpu_us_per_attempt"]), total/2000)
            self.assertEqual(float(r["wall_us_per_attempt"]), int(r["wall_ns"])/2000000)
        self.assertEqual((self.out/"unrelated.txt").read_bytes(), b"keep")
        cells = read(self.out/"cells.csv")
        self.assertEqual(len(cells), 8)
        self.assertEqual(sum(int(c["errors"]) for c in cells), 2030)

    def test_every_source_and_additive_identity(self):
        blocks = read(self.out/"blocks.csv")
        self.assertEqual(len(blocks), 30*9)
        self.assertEqual(self.result["identities_checked"], 60)
        trials = {r["attempt"]: r for r in read(self.out/"trials.csv")}
        for r in blocks:
            plus, minus = (json.loads(r[k+"_attempts"]) for k in ("positive", "negative"))
            self.assertEqual(len(plus), 2 if r["contrast"] == "generator_effect" else 1)
            self.assertEqual(len(plus), len(minus))
            self.assertTrue(all(trials[k]["block"] == r["block"] for k in plus+minus))
            for field in analysis.DELTAS:
                self.assertEqual(int(r[field]), sum(int(trials[k][field]) for k in plus) -
                                 sum(int(trials[k][field]) for k in minus))
        for b in range(1, 31):
            block = [r for r in blocks if int(r["block"]) == b]
            for v in ("original", "inherited"):
                series = {r["contrast"]: int(r["cpu_total_us"]) for r in block if r["variant"] == v}
                self.assertEqual(series.pop("total"), sum(series.values()))
            self.assertEqual(float(block[-1]["cpu_us_per_attempt"]), b-3)

    def test_known_paired_estimates_and_inverse_elapsed_effect(self):
        estimates = self.result["estimates"]
        self.assertEqual(len(estimates), 9)
        self.assertEqual([r["cpu_mean_us"] for r in estimates], [-2, 8, 46.5, 52.5, 1, 8, 31, 40, 12.5])
        for r in estimates:
            self.assertEqual(r["wall_mean_us"], -2*r["cpu_mean_us"])
            self.assertEqual(r["wall_low95_us"], -2*r["cpu_high95_us"])
            self.assertEqual(r["wall_high95_us"], -2*r["cpu_low95_us"])
        self.assertEqual(estimates[0]["cpu_low95_us"], -2)
        self.assertEqual(estimates[0]["cpu_high95_us"], -2)
        self.assertEqual(estimates[-1]["cpu_low95_us"], 281/30)
        self.assertEqual(estimates[-1]["cpu_high95_us"], 468/30)

    def test_bootstrap_index_and_interpolation(self):
        doc = json.loads((self.out/"bootstrap.json").read_bytes())
        self.assertEqual((doc["resamples"], doc["blocks"], doc["seed"]), (10000, 30, 20261219))
        self.assertEqual(doc["indices_sha256"],
                         "6c2d489d3c3b53802f60069f65df5c77a8086cb83e3cb39d1ec9249194e7b7b2")
        # A controlled index matrix gives fractional ranks 249.975 and 9749.025.
        matrix = [[0]*30]*250 + [[1]*30]*9500 + [[2]*30]*250
        self.assertEqual(analysis.interval([0,40,120]+[0]*27, matrix, 1), (39,42))

    def test_unresolved_includes_zero_at_either_limit(self):
        for lo, hi in [(-1, 0), (0, 0), (0, 1), (-1, 1)]:
            self.assertIn("includes zero", analysis.verdict(dict(cpu_low95_us=lo, cpu_high95_us=hi)))
        self.assertIn("lower CPU", analysis.verdict(dict(cpu_low95_us=1, cpu_high95_us=2)))
        self.assertIn("higher CPU", analysis.verdict(dict(cpu_low95_us=-2, cpu_high95_us=-1)))

    def test_missing_duplicate_or_invalid_rows(self):
        with self.assertRaises(ValueError):
            analysis.validate(fixtures()[:-1])
        rows = fixtures()
        for change in (dict(position=2), dict(position=0), dict(block=31), dict(variant="x"),
                       dict(mode="C4"), dict(attempt=rows[1]["attempt"]), dict(attempt=" "),
                       dict(mode=rows[1]["mode"], variant=rows[1]["variant"]),
                       dict(errors=2001), dict(attempted=1999), dict(self_sys_us=-1),
                       dict(children_sys_us=0.1), dict(self_user_us=True), dict(wall_ns=0)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                analysis.validate([dict(rows[0], **change), *rows[1:]])

    def test_interval_marks_and_vector_pdf(self):
        svg = (self.out/"summary.svg").read_bytes()
        root = ET.fromstring(svg)
        self.assertEqual(root.attrib["role"], "img")
        self.assertEqual(len(root.findall(".//{*}circle")), 4)
        self.assertEqual(len(root.findall(".//{*}polygon")), 4)
        self.assertEqual(len(root.findall(".//{*}g[@id]")), 9)
        self.assertIn("generator_effect-original_minus_inherited",
                      [g.attrib["id"] for g in root.findall(".//{*}g[@id]")])
        self.assertTrue(all(int(t.attrib["font-size"]) >= 20 for t in root.findall(".//{*}text")))
        for tag in ("image", "script", "foreignObject"):
            self.assertFalse(root.findall(".//{*}"+tag))
        pdf = (self.out/"summary.pdf").read_bytes()
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertIn(hashlib.sha256(svg).hexdigest().encode(), pdf)
        self.assertIn(b"/FontFile2", pdf)
        self.assertNotIn(b"/Subtype /Image", pdf)

    def test_figure_zero_spread_and_missing_estimate(self):
        zeros = [dict(r, cpu_mean_us=0, cpu_low95_us=0, cpu_high95_us=0) for r in self.result["estimates"]]
        self.assertIn(b"[0.00, 0.00]", figure.render(zeros)[0])
        with self.assertRaises(ValueError):
            figure.render(zeros[:-1])
        with self.assertRaises(ValueError):
            figure.render(zeros+[zeros[0]])

    def test_idempotent_bytes_and_exclusive_output(self):
        dest = self.root / "replay"
        analysis.analyze(fixtures(), dest)
        self.assertEqual(set(p.name for p in dest.iterdir()), set(analysis.OUTPUTS))
        for name in analysis.OUTPUTS:
            self.assertEqual((self.out/name).read_bytes(), (dest/name).read_bytes(), name)
        with self.assertRaises(FileExistsError):
            analysis.analyze(fixtures(), self.out)


if __name__ == "__main__":
    unittest.main()
