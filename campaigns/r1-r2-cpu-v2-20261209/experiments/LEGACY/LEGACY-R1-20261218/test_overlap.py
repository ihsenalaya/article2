"""Synthetic unit tests only. No captured observations."""

import io
import json
import unittest
from unittest.mock import patch

import overlap

L = 20_000_000_000
R = L + overlap.DURATION_NS
ORIGIN = {"attempt": "synthetic-only", "node": "fake", "boot_id": "boot"}


def sample(n=2):
    uids = [f"uid-{i}" for i in range(n)]
    life = [
        dict(ORIGIN, uid=uid, complete=True, observed_ns=[0, R+100],
             spans=[dict(cid=f"cid-{i}", start_ns=[L-1, L], end_ns=[R, R+1],
                         end_kind="observed_running")])
        for i, uid in enumerate(uids)
    ]
    reports = [
        dict(ORIGIN, uid=uid, sha256=f"{i:064x}", signed_ns=[L, R-1],
             verdict=dict(valid=True, authorized_and_compliant=True,
                          checks=[dict(name=k, passed=True)
                                  for k in sorted(overlap.REQUIRED_CHECKS)]))
        for i, uid in enumerate(uids)
    ]
    return dict(ORIGIN, schema="legacy-e4-v1", clock="CLOCK_MONOTONIC",
                trial_ns=[1, R+5], window_ns=[L, R], planned_ns=L-1,
                uids=uids, lifecycles=life, reports=reports,
                evidence=[dict(uid=r["uid"], sha256=r["sha256"]) for r in reports],
                watch_complete=True, watch_ns=[0, R+10],
                before=dict(ORIGIN, map_id="m", read_ns=[L-10, L-1],
                            generated=10, emitted=10, dropped=0),
                after=dict(ORIGIN, map_id="m", read_ns=[R, R+10],
                           generated=12, emitted=12, dropped=0))


class TestOverlap(unittest.TestCase):
    def setUp(self):
        self.data = sample()
        self.spans = self.data["lifecycles"][0]["spans"]
        self.report = self.data["reports"][0]

    def join(self):
        return overlap._analyze(self.data, 2)

    def test_population(self):
        with self.assertRaises(ValueError):
            overlap.analyze(self.data)
        self.assertEqual(overlap.analyze(sample(100))["running_and_verified_window"], 100)

    def test_censored_and_exact_boundary(self):
        self.spans[0].update(end_kind="exit", end_ns=[R, R])
        output = self.join()
        self.assertEqual(output["running_and_verified_window"], 2)
        self.assertEqual(output["node_counter_delta"]["dropped"], 0)

    def test_verified_without_running(self):
        self.spans.clear()
        output = self.join()
        self.assertEqual(output["running"], 1)
        self.assertEqual(output["verified_window"], 2)
        self.assertEqual(output["running_and_verified_window"], 1)

    def test_restart_does_not_count_twice_or_bridge(self):
        self.spans[0].update(end_kind="exit", end_ns=[L+1, L+1])
        self.spans.append(dict(cid="next", start_ns=[L+1, L+1], end_ns=[R, R],
                               end_kind="observed_running"))
        self.assertEqual(self.join()["running"], 1)
        self.spans[1]["start_ns"] = [L, L+1]
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            self.join()

    def test_lifecycle_bounds(self):
        for start, end in [([L-1, L+1], [R, R]), ([L, L], [R-1, R])]:
            self.spans[0].update(start_ns=start, end_ns=end, end_kind="exit")
            result = self.join()
            self.assertEqual(result["running"], 1)
            self.assertEqual(result["running_indeterminate"], 1)

    def test_no_interpolation(self):
        self.spans[0]["end_ns"] = [R-10, R-1]
        with self.assertRaisesRegex(ValueError, "censoring"):
            self.join()

    def test_duplicate_identity(self):
        self.spans[0]["cid"] = "cid-1"
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.join()
        self.data["uids"][1] = "uid-0"
        with self.assertRaisesRegex(ValueError, "distinct"):
            self.join()

    def test_absence_versus_missing_observation(self):
        self.data["reports"].clear()
        with self.assertRaisesRegex(ValueError, "receipt"):
            self.join()
        self.data["evidence"].clear()
        self.assertEqual(self.join()["verified_trial"], 0)
        self.data["watch_complete"] = False
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.join()

    def test_failed_verdict_is_recorded(self):
        verdict = self.report["verdict"]
        signature = next(c for c in verdict["checks"] if c["name"] == "signature")
        signature["passed"] = False
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            self.join()
        verdict["valid"] = False
        del self.report["signed_ns"]  # Unsigned report with a failed verifier decision.
        output = self.join()
        self.assertEqual(output["positive_window"], 1)
        self.assertEqual(output["rejected_reports"], [self.report["sha256"]])
        self.assertEqual(output["verified_trial"], 1)

    def test_distinct_coverage_and_authorization(self):
        self.report["verdict"]["authorized_and_compliant"] = False
        self.assertEqual(self.join()["verified_window"], 2)
        self.assertEqual(self.join()["positive_window"], 1)
        self.report["uid"] = "uid-1"
        self.data["evidence"][0]["uid"] = "uid-1"
        self.assertEqual(self.join()["verified_window"], 1)

    def test_digest_binding(self):
        self.report["uid"] = "uid-1"
        with self.assertRaisesRegex(ValueError, "misbound"):
            self.join()
        self.data["evidence"][0]["sha256"] = self.data["evidence"][1]["sha256"]
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.join()

    def test_uncertain_reports_and_half_open_window(self):
        for signed in ([L-1, L], [R-1, R]):
            self.report["signed_ns"] = signed
            result = self.join()
            self.assertEqual(result["verified_window"], 1)
            self.assertEqual(result["verified_window_indeterminate"], 1)
        self.report["signed_ns"] = [R, R]
        result = self.join()
        self.assertEqual(result["verified_trial"], 2)
        self.assertEqual(result["verified_window_indeterminate"], 0)
        self.assertEqual(result["verified_window"], 1)

    def test_bindings(self):
        for row in (self.data["before"], self.report, self.data["lifecycles"][0]):
            for key, value in ORIGIN.items():
                row[key] = "different"
                with self.assertRaisesRegex(ValueError, "mismatch"):
                    self.join()
                row[key] = value
        self.report["verdict"]["checks"].clear()
        with self.assertRaisesRegex(ValueError, "missing"):
            self.join()

    def test_incomplete_lifecycle(self):
        self.data["lifecycles"][1]["complete"] = False
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.join()
        self.data["lifecycles"].pop()
        with self.assertRaisesRegex(ValueError, "missing"):
            self.join()

    def test_counters_lost_or_reset(self):
        for key, value in [("map_id", "new"), ("read_ns", [R-1, R+3]),
                           ("emitted", 0), ("dropped", False), ("generated", None)]:
            self.data = sample()
            self.data["after"][key] = value
            with self.assertRaises(ValueError):
                self.join()
        del self.data["after"]["generated"]
        with self.assertRaises(KeyError):
            self.join()

    def test_observed_loss_and_snapshot_residual(self):
        self.data["after"]["dropped"] = 1
        self.assertEqual(self.join()["node_counter_delta"],
                         {"generated": 2, "emitted": 2, "dropped": 1, "residual": -1})

    def test_prespecification(self):
        for key, value in [("clock", "UTC"), ("planned_ns", L), ("window_ns", [L, R-1])]:
            self.data = sample()
            self.data[key] = value
            with self.assertRaises(ValueError):
                self.join()

    def test_duplicate_json_keys(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            json.loads('{"dropped": 1, "dropped": 0}', object_pairs_hook=overlap.unique_object)

    def test_definite_revision_resolves_coverage(self):
        self.report["signed_ns"] = [R-1, R]
        self.report["uid"] = self.data["evidence"][0]["uid"] = "uid-1"
        result = self.join()
        self.assertEqual(result["verified_window"], 1)
        self.assertEqual(result["verified_window_indeterminate"], 0)

    @patch("sys.argv", ["overlap.py", "mock-input"])
    def test_cli_separates_malformed_and_adverse(self):
        data = sample(100)
        data["lifecycles"][1]["spans"].clear()
        with patch.object(overlap.Path, "read_text", return_value=json.dumps(data)), \
                patch("sys.stdout", new_callable=io.StringIO) as stdout:
            self.assertEqual(overlap.main(), 0)
            self.assertEqual(json.loads(stdout.getvalue())["running"], 99)
        del data["before"]["dropped"]
        with patch.object(overlap.Path, "read_text", return_value=json.dumps(data)), \
                patch("sys.stdout", new_callable=io.StringIO) as stdout:
            self.assertEqual(overlap.main(), 2)
            self.assertEqual(json.loads(stdout.getvalue())["status"], "invalid_input")


if __name__ == "__main__":
    unittest.main()
