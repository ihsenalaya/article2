"""Synthetic Go-shaped records only. No generator, VM, shell or network access."""

import json
import unittest

from f4_metrics import validate


def single(index=0, n=1500, errors=0, grouped=False):
    wall = 0.6
    finished = n - errors
    cpu = dict(cpu_user_seconds=0.25, cpu_sys_seconds=0.5, cpu_total_seconds=0.75,
               usec_per_op_cpu_total=750000 / n)
    if grouped:
        cpu = dict.fromkeys(cpu)
    return dict(op="exec", n=n, worker=index, n_completed=finished, n_errors=errors,
                network_target="127.0.0.1:1", wall_seconds=wall,
                class_counts={"exec": dict(attempted=n, succeeded=finished, errors=errors)},
                cpu_denominator=("unavailable per goroutine; see process-wide aggregate"
                                 if grouped else "attempted operations; process self + waited children"),
                ops_per_second=n / wall, attempts_per_second=n / wall,
                completed_per_second=finished / wall, max_rss_kb_before=1200,
                max_rss_kb_after=1400, max_rss_kb_delta=200, **cpu)


def group(c=2, n=1500, errors=0):
    wall = 0.8
    attempted = c*n
    completed = attempted-errors
    workers = [single(index=i, n=n, errors=min(n, max(0, errors-i*n)), grouped=True)
               for i in range(c)]
    return dict(op="exec", concurrency=c, n=n, total_attempts=attempted,
                total_ops=completed, total_errors=errors, workers=workers, wall_seconds=wall,
                cpu_denominator="attempted operations; one process-wide window, self + waited children",
                cpu_user_seconds=0.8, cpu_sys_seconds=0.55, cpu_total_seconds=1.35,
                usec_per_attempt_cpu_total=1350000 / attempted,
                agg_ops_per_second=completed / wall, attempts_per_second=attempted / wall,
                completed_per_second=completed / wall)


class TestMetrics(unittest.TestCase):
    def test_json_bytes_text_and_mapping(self):
        raw = single(errors=15)
        result = validate(json.dumps(raw).encode() + b"\n", 1)
        self.assertEqual(validate(raw, 1), result)
        self.assertEqual(validate(json.dumps(raw), 1), result)
        self.assertEqual((result["attempts"], result["completed"], result["errors"]), (1500, 1485, 15))
        self.assertEqual(result["cpu_us_per_attempt"], 500)
        self.assertEqual(result["attempts_per_second"], 2500)
        self.assertEqual(result["completed_per_second"], 2475)

    def test_concurrent_shapes(self):
        for c in (2, 4, 8):
            result = validate(group(c=c, errors=25), c)
            self.assertEqual(result["cpu_us_per_attempt"], 1350000/(1500*c))
            self.assertEqual(result["cpu_total_seconds"], 1.35)
            self.assertEqual(result["completed_per_second"], (1500*c-25)/0.8)
            self.assertEqual(result["attempts_per_second"], 1500*c/0.8)

    def test_all_failures_still_use_attempts(self):
        for c, raw in [(1, single(errors=1500)), (2, group(errors=3000))]:
            result = validate(raw, c)
            self.assertEqual(result["completed_per_second"], 0)
            self.assertEqual(result["attempts"], result["errors"])
            self.assertGreater(result["cpu_us_per_attempt"], 0)

    def test_group_cost_never_uses_sum_of_worker_cpu(self):
        for field in ("cpu_user_seconds", "cpu_sys_seconds", "cpu_total_seconds",
                      "usec_per_op_cpu_total"):
            for value in (0, 0.6):
                raw = group()
                raw["workers"][1][field] = value
                with self.assertRaisesRegex(ValueError, "must be null"):
                    validate(raw, 2)

    def test_wrong_cpu_denominators(self):
        for c, raw, cost_key in [(1, single(errors=30), "usec_per_op_cpu_total"),
                                 (2, group(errors=30), "usec_per_attempt_cpu_total")]:
            raw[cost_key] = 1e6*raw["cpu_total_seconds"] / (1500*c-30)
            with self.assertRaisesRegex(ValueError, cost_key):
                validate(raw, c)
        for label in ("unavailable: failed", "per completed operation", None):
            with self.assertRaisesRegex(ValueError, "CPU interval"):
                validate(dict(single(), cpu_denominator=label), 1)

    def test_alias_semantics_when_errors_occur(self):
        raw = single(errors=30)
        raw["ops_per_second"] = raw["completed_per_second"]
        with self.assertRaisesRegex(ValueError, "ops_per_second"):
            validate(raw, 1)
        raw = group(errors=30)
        raw["agg_ops_per_second"] = raw["attempts_per_second"]
        with self.assertRaisesRegex(ValueError, "agg_ops_per_second"):
            validate(raw, 2)

    def test_bad_values_and_counts(self):
        for k, v in [("wall_seconds", 0), ("cpu_user_seconds", None),
                     ("cpu_sys_seconds", float("nan")), ("cpu_total_seconds", float("inf")),
                     ("cpu_total_seconds", 0.75001), ("n_errors", False), ("n_completed", 1500.0),
                     ("cpu_sys_seconds", -0.75), ("attempts_per_second", 0),
                     ("completed_per_second", 1), ("worker", True), ("max_rss_kb_delta", 0)]:
            with self.subTest(field=k), self.assertRaises(ValueError):
                validate(dict(single(), **{k: v}), 1)

    def test_wrong_group_totals(self):
        for k, v in [("concurrency", 4), ("total_ops", 2998), ("total_attempts", 2998),
                     ("total_errors", 1), ("op", "mixed"), ("cpu_total_seconds", 2.7),
                     ("n", 3000), ("workers", [])]:
            with self.subTest(field=k), self.assertRaises(ValueError):
                validate(dict(group(), **{k: v}), 2)

    def test_worker_count_class_and_duration(self):
        raw = group()
        raw["workers"][1]["worker"] = 0
        with self.assertRaisesRegex(ValueError, "worker"):
            validate(raw, 2)
        raw = group()
        raw["workers"][1]["class_counts"]["exec"]["attempted"] -= 1
        with self.assertRaisesRegex(ValueError, "attempted"):
            validate(raw, 2)
        raw = group()
        raw["workers"][0].update(wall_seconds=1, attempts_per_second=1500, ops_per_second=1500,
                                 completed_per_second=1500)
        with self.assertRaisesRegex(ValueError, "duration"):
            validate(raw, 2)

    def test_historical_and_truncated_results(self):
        raw = group()
        del raw["workers"]
        for obj in [raw, dict(total_ops=1500, agg_ops_per_second=900), None, [], {}, ""]:
            with self.assertRaises(ValueError):
                validate(obj, 2)
        raw = group()
        del raw["workers"][0]["cpu_user_seconds"]
        with self.assertRaises(ValueError):
            validate(raw, 2)

    def test_shape_and_schedule(self):
        for c in [0, -1, 3, 5, True, 1.0, "1", 2]:
            with self.assertRaises(ValueError):
                validate(single(), c)
        with self.assertRaises(ValueError):
            validate(group(), 1)
        with self.assertRaises(ValueError):
            validate(single(n=75), 1)
        self.assertEqual(validate(group(c=4, n=75), 4, 75)["attempts"], 300)

    def test_malformed_stream(self):
        s = json.dumps(single())
        for data in [s+s, s[:-2], s.replace('"n":', '"n": 123, "n":'),
                     s.replace("0.75", "NaN"), b"\xff"]:
            with self.assertRaises(ValueError):
                validate(data, 1)


if __name__ == "__main__":
    unittest.main()
