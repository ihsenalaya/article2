"""Offline regression and rejection tests for the original scale experiments."""
import copy
import json
import unittest
from unittest.mock import patch

import history


class ArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = history.reproduce()
        cls.index = json.loads(history.raw("e4-event-integrity.jsonl").splitlines()[0])
        run = cls.index["run_id"]
        cls.trial = json.loads(history.raw(run + ".json"))
        snapshot = json.loads(history.raw(run + ".evidence.json"))
        cls.reports = [o for o in snapshot["items"]
                       if o["metadata"]["name"].startswith(f"scale-{run}-")]

    def replay(self, items):
        return history.evidence(self.trial, {"items": items}, self.index)

    def test_committed_table(self):
        self.assertEqual(history.TABLE.read_text(encoding="utf-8"), history.render(self.rows))

    def test_moved_tag_rejected(self):
        with patch.object(history, "git", return_value=b"changed\n"):
            with self.assertRaisesRegex(ValueError, "no longer points"):
                history.reproduce()

    def test_e1_retains_partial_result(self):
        rows = self.rows[:12]
        self.assertEqual(sum(r["requested"] for r in rows), 483)
        self.assertEqual(sum(r["assigned"] for r in rows), 483)
        self.assertEqual([r["active_policy"] for r in rows],
                         [1] * 3 + [10] * 3 + [50] * 3 + [85, 100, 100])
        partial = rows[9]
        self.assertEqual(partial["failed_before_decision"], 15)
        self.assertEqual(partial["failed_with_assignment"], 15)
        self.assertEqual(partial["timed_out"], 0)
        self.assertTrue(33 <= float(partial["failed_assignment_min_s"])
                        <= float(partial["failed_assignment_max_s"]) < 33.001)

    def test_e4_coverage_is_distinct_from_activity_and_loss(self):
        rows = self.rows[12:]
        self.assertEqual([r["reports_with_events"] for r in rows], [1, 3, 1])
        self.assertEqual([r["events"] for r in rows], [17, 210, 115])
        for r in rows:
            for key in ("assigned", "active_policy", "reports", "distinct_pod_uids"):
                self.assertEqual(r[key], 100)
            self.assertEqual(r["simultaneous_containers"], "unknown")
            self.assertEqual(r["reports_with_dropCount"], 0)
            self.assertEqual(r["reports_with_eventsDroppedSinceLastEvidence"], 0)

    def test_explicit_zero_is_a_reading(self):
        items = copy.deepcopy(self.reports)
        items[0]["status"]["dropCount"] = 0
        self.assertEqual(self.replay(items)["reports_with_dropCount"], 1)

    def test_incomplete_or_duplicate_reports_rejected(self):
        for items in (self.reports[:-1], self.reports[:-1] + self.reports[:1]):
            with self.assertRaisesRegex(ValueError, "evidence names"):
                self.replay(items)

    def test_duplicate_uid_rejected(self):
        items = copy.deepcopy(self.reports)
        items[0]["status"]["podUID"] = items[1]["status"]["podUID"]
        with self.assertRaisesRegex(ValueError, "Pod UID"):
            self.replay(items)

    def test_cross_run_decision_rejected(self):
        items = copy.deepcopy(self.reports)
        items[0]["status"]["decisionID"] = "workloads/other"
        with self.assertRaisesRegex(ValueError, "target mismatch"):
            self.replay(items)

    def test_invalid_activation_rejected(self):
        trial = copy.deepcopy(self.trial)
        trial["records"][0]["t_enforcement_ready_unix"] += 1
        with self.assertRaisesRegex(ValueError, "activation time"):
            history.generator(trial, self.index)


if __name__ == "__main__":
    unittest.main()
