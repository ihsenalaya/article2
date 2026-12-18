"""Synthetic, offline checks for the F4 summary. Every file is temporary."""
from pathlib import Path
import tempfile
import unittest
from xml.etree import ElementTree as ET

import f4_assemble
import f4_compare
from f4_plan import roster
import figure_f4 as fig
from test_f4_qualification import write_fixture


class FigureTests(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.out = Path(area.name)
        self.metrics = self.out / "metrics"
        self.metrics.mkdir()

    def write(self, trials, pairs):
        f4_compare.write(self.metrics / "trials.csv", trials)
        f4_compare.write(self.metrics / "paired.csv", pairs)
        return fig.write_figure(self.metrics, self.out)

    def grid(self, zeros=False):
        trials = []
        for r in roster():
            slot, k, b = r["slot"], r["concurrency"], r["block"]
            on = r["observation"] == "ON"
            cpus = r["user_cpus"]
            a = r["attempts"]
            n = 0 if zeros else a - k
            wall = 1.0 if zeros else n / (1000*cpus - 20*on + 3*b)
            cpu = 0.0 if zeros else a * (10*b + cpus + 3*on) / 1e6
            trials.append(dict(r, attempt="test-"+slot, uid="fixture-"+slot, stdout_sha256="hash-"+slot,
                               n_per_worker=r["attempts_per_worker"], completed=n, errors=a-n,
                               wall_seconds=wall, cpu_user_seconds=cpu, cpu_sys_seconds=0.0,
                               cpu_total_seconds=cpu, cpu_us_per_attempt=cpu*1e6/a,
                               attempts_per_second=a/wall, completed_per_second=n/wall))
        return trials, list(f4_compare.calculate(trials))

    def test_from_assembled_temporary_archive(self):
        archive, output = self.out/"archive", self.out/"review"
        for row in roster():
            folder = archive / ("trial-"+row["slot"])
            folder.mkdir(parents=True)
            write_fixture(folder, row)
        f4_assemble.run(archive, output)
        path = fig.write_figure(output / "metrics", output)
        self.assertEqual(path, output / "summary.svg")
        root = ET.parse(path).getroot()
        self.assertEqual(root.attrib["role"], "img")
        titles = [e.text for e in root.findall(".//{*}title")]
        self.assertEqual(sum("mean cpu_us_per_attempt =" in s for s in titles), 16)
        self.assertEqual(sum("mean completed_per_second =" in s for s in titles), 16)
        self.assertEqual(sum("95% interval" in s for s in titles), 32)
        for row in roster():
            self.assertEqual(sum(s.startswith(row["slot"]+",") for s in titles), 2)
        for p in root.findall(".//{*}circle"):
            self.assertTrue(0 < float(p.attrib["cx"]) < fig.WIDTH)
            self.assertTrue(0 < float(p.attrib["cy"]) < fig.HEIGHT)
        for tag in ("image", "script", "foreignObject"):
            self.assertFalse(root.findall(".//{*}"+tag))
        self.assertIn("269,856 completions", path.read_text(encoding="utf-8"))
        with self.assertRaises(FileExistsError):
            fig.write_figure(output / "metrics", output)

    def test_paired_signs_and_deterministic_order(self):
        trials, pairs = self.grid()
        path = self.write(trials[::-1], pairs[::-1])
        xml = path.read_text(encoding="utf-8")
        self.assertIn("8 minus 2, fixed OFF, 2 workers, completed_per_second, mean 6000", xml)
        self.assertIn("ON minus OFF, fixed 8, 2 workers, completed_per_second, mean -20", xml)
        self.assertIn("2 CPUs, OFF, 1 worker, mean cpu_us_per_attempt = 22", xml)
        other = self.out / "other"
        other.mkdir()
        f4_compare.write(other / "trials.csv", trials)
        f4_compare.write(other / "paired.csv", pairs)
        self.assertEqual(path.read_bytes(), fig.write_figure(other, other).read_bytes())

    def test_zero_throughput_kept(self):
        xml = self.write(*self.grid(zeros=True)).read_text(encoding="utf-8")
        self.assertIn("270,000 errors", xml)
        self.assertIn("0 completions", xml)
        self.assertIn("mean completed_per_second = 0", xml)
        self.assertNotIn("NaN", xml)

    def test_missing_slot(self):
        trials, pairs = self.grid()
        with self.assertRaisesRegex(ValueError, "trial grid"):
            self.write(trials[:-1], pairs)

    def test_duplicated_identifier(self):
        trials, pairs = self.grid()
        trials[1]["uid"] = trials[0]["uid"]
        with self.assertRaisesRegex(ValueError, "repeated uid"):
            self.write(trials, pairs)

    def test_attempts_as_throughput_rejected(self):
        trials, pairs = self.grid()
        trials[0]["completed_per_second"] = trials[0]["attempts_per_second"]
        with self.assertRaisesRegex(ValueError, "completed_per_second"):
            self.write(trials, pairs)

    def test_wrong_cpu_denominator_rejected(self):
        trials, pairs = self.grid()
        trials[0]["cpu_us_per_attempt"] *= trials[0]["attempts"]/trials[0]["completed"]
        with self.assertRaisesRegex(ValueError, "cpu_us_per_attempt"):
            self.write(trials, pairs)

    def test_paired_endpoint_checked_before_rendering(self):
        trials, pairs = self.grid()
        pairs[0]["low95"] -= 1
        with self.assertRaisesRegex(ValueError, "low95"):
            self.write(trials, pairs)
        self.assertFalse((self.out/"summary.svg").exists())

    def test_missing_contrast(self):
        trials, pairs = self.grid()
        with self.assertRaisesRegex(ValueError, "paired grid"):
            self.write(trials, pairs[:-1])

    def test_equal_or_nearly_equal_scales(self):
        for points in ([0, 0], [1, 1], [1.2, 1.2+1e-14]):
            ticks = fig.scale(points)
            self.assertLessEqual(ticks[0], min(points))
            self.assertGreaterEqual(ticks[-1], max(points))
            self.assertGreater(len(ticks), 1)
            self.assertEqual(len(ticks), len(set(f"{t:.6g}" for t in ticks)))


if __name__ == "__main__":
    unittest.main()
