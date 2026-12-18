"""Offline tests. The pilot clock values deliberately precede the worker epoch."""
import tempfile
import unittest
from pathlib import Path

import timing_association as ta

NS = ta.NS
ORIGIN = 321 * NS
IDENTITY = dict(slot="X-01", condition="X", attempt="a")
WHO = dict(**IDENTITY, uid="u", node="n", index=0)
ACTIVITY = dict(**WHO, worker_start_ns=ORIGIN, duration_s=3, attempted=70,
                failed=9, errno_counts='{"1":8,"2":1}', updates_attempted=1,
                updates_applied=1, updates_missed=0)
REQUEST = dict(**WHO, event="update", version=2, activation_status="observed",
               begin_ns=NS, receipt_ns=NS+2500000, confirmed_by_end=1,
               worker_mark_ns=ORIGIN+NS)
MISSED = dict(REQUEST, activation_status="no_matching_receipt", receipt_ns="",
              worker_mark_ns="", confirmed_by_end=0)
BINS = [dict(**WHO, second=i, worker_start_ns=ORIGIN+i*NS,
             worker_end_ns=ORIGIN+(i+1)*NS, failed=n, errno_counts=hist)
        for i, n, hist in [(0, 3, '{"1":2,"2":1}'), (1, 5, '{"1":5}'), (2, 1, '{"1":1}')]]
ZERO = dict(ACTIVITY, failed=0, errno_counts="{}", updates_attempted=0, updates_applied=0)


def trial(activity, uids, updates):
    return ta.summarize_trial(dict(activity, requested_pods=1, offered=75), uids, updates)


class TestAssociation(unittest.TestCase):
    def test_local_seconds_and_receipt(self):
        uid, updates = ta.summarize_uid(ACTIVITY, BINS, [REQUEST])
        update, = updates
        self.assertEqual(update["mark_second"], 1)
        self.assertEqual(update["receipt_delay_ms"], 2.5)
        self.assertEqual((update["eperm_prev_bin"], update["eperm_mark_bin"],
                          update["eperm_next_bin"]), (2, 5, 1))
        self.assertEqual(uid["single_last_eperm_second_minus_mark_second"], 1)
        result = trial(ACTIVITY, [uid], updates)
        self.assertEqual((result["single_eperm_before"], result["single_eperm_containing"],
                          result["single_eperm_after"]), (2, 5, 1))
        self.assertEqual(result["failed"], 9)
        self.assertEqual(result["confirmed_eperm"], 8)
        self.assertEqual(result["single_eperm_median_receipt_ms"], 2.5)
        self.assertIsNone(result["single_no_eperm_median_receipt_ms"])

    def test_last_bin_and_late_receipt(self):
        for delta, pos, coincident in [(3*NS-1, 2, 1), (3*NS, 3, 0), (-1, -1, 0)]:
            req = dict(REQUEST, worker_mark_ns=ORIGIN+delta, confirmed_by_end=0)
            uid, updates = ta.summarize_uid(ACTIVITY, BINS, [req])
            self.assertEqual(updates[0]["mark_second"], pos)
            if not coincident:
                self.assertIsNone(updates[0]["eperm_mark_bin"])
            result = trial(ACTIVITY, [uid], updates)
            self.assertEqual(result["late"], 1)
            self.assertEqual(result["single_last_eperm_in_mark_bin_uids"], coincident)

    def test_no_update(self):
        uid, updates = ta.summarize_uid(ZERO, [], [])
        result = trial(ZERO, [uid], updates)
        self.assertEqual(result["no_request_uids"], 1)
        self.assertEqual(result["no_request_attempted"], 70)
        self.assertEqual(result["no_request_eperm"], 0)
        self.assertIsNone(result["median_receipt_ms"])
        self.assertIsNone(uid["single_eperm_after"])

    def test_unconfirmed_or_missing_mark(self):
        for req, n, group, ms in [(MISSED, 0, "unconfirmed_only", None),
                                  (dict(REQUEST, activation_status="no_worker_timestamp",
                                        worker_mark_ns=""), 1, "confirmed", 2.5)]:
            activity = dict(ACTIVITY, updates_applied=n, updates_missed=1-n)
            uid, updates = ta.summarize_uid(activity, BINS, [req])
            self.assertEqual(uid["exposure"], group)
            self.assertEqual(uid["median_receipt_ms"], ms)
            self.assertIsNone(updates[0]["mark_second"])
            result = trial(activity, [uid], updates)
            self.assertEqual(result[group+"_eperm"], 8)
            self.assertEqual(result["single_marked_uids"], 0)
            self.assertEqual(result["confirmed_no_mark"], n)

    def test_repeated_updates(self):
        activity = dict(ACTIVITY, updates_attempted=2, updates_missed=1)
        uid, updates = ta.summarize_uid(activity, BINS, [dict(MISSED, version=3), REQUEST])
        result = trial(activity, [uid], updates)
        self.assertEqual(result["confirmed_eperm"], 8)
        self.assertEqual(result["unconfirmed"], 1)
        self.assertEqual(result["marks"], 1)
        self.assertEqual(result["single_marked_uids"], 0)
        self.assertIsNone(uid["single_eperm_before"])

    def test_inconsistent_records(self):
        for bins, req in [(BINS[:-1], REQUEST), (BINS+BINS[:1], REQUEST),
                          (BINS, dict(REQUEST, version=3)), (BINS, dict(REQUEST, receipt_ns=1)),
                          (BINS, dict(MISSED, worker_mark_ns=ORIGIN))]:
            with self.assertRaises(ValueError):
                ta.summarize_uid(ACTIVITY, bins, [req])

    def test_control_files_and_bad_join(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root/"activity").mkdir()
            (root/"timing").mkdir()
            ta.write(root/"activity/by_uid.csv", ZERO.keys(), [ZERO])
            control = dict(ZERO, requested_pods=1, offered=75)
            ta.write(root/"activity/by_trial.csv", control.keys(), [control])
            ta.write(root/"activity/adverse_seconds.csv", BINS[0].keys(), [])
            initial = dict(REQUEST, event="initial", version=1)
            path = root/"timing/requests.csv"
            ta.write(path, initial.keys(), [initial])
            self.assertEqual(ta.analyze(root, root/"out"), 1)
            self.assertEqual(list(ta.read(root/"out/updates.csv")), [])
            with self.assertRaises(FileExistsError):
                ta.analyze(root, root/"out")
            for bad in [[], [initial, initial], [dict(initial, node="other")]]:
                path.unlink()
                ta.write(path, initial.keys(), bad)
                with self.assertRaises(ValueError):
                    ta.analyze(root, root/"other")


if __name__ == "__main__":
    unittest.main()
