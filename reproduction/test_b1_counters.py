"""Synthetic edge cases and an opt-in replay of the archived B1-C observations."""

import csv
import io
import os
import unittest

import b1_counters as counters
import catalog


class SyntheticCounterTests(unittest.TestCase):
    def setUp(self):
        self.start = dict(boot="a", mono=1, generated=20, emitted=15, dropped=5)
        self.end = dict(boot="a", mono=2, generated=25, emitted=19, dropped=6)
        self.settled = dict(self.end, mono=3)

    def test_node_deltas(self):
        self.assertEqual(counters.node_delta(self.start, self.end, self.settled),
                         dict(generated=5, emitted=4, dropped=1))

    def test_invalid_snapshots(self):
        for change in (dict(boot="b"), dict(boot=""), dict(mono=1), dict(dropped=-1),
                       dict(generated=None), dict(dropped=True), dict(emitted=19.0),
                       dict(emitted="19"), dict(dropped=2**64), dict(generated=26)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                counters.node_delta(self.start, dict(self.end, **change), self.settled)
        for key in ("generated", "emitted", "dropped", "mono", "boot"):
            missing = self.settled.copy()
            del missing[key]
            with self.subTest(key=key), self.assertRaises(KeyError):
                counters.node_delta(self.start, self.end, missing)

    def test_reset_or_unsettled(self):
        reset = dict(self.end, generated=2, emitted=1, dropped=1)
        with self.assertRaises(ValueError):
            counters.node_delta(self.start, reset, dict(reset, mono=3))
        with self.assertRaises(ValueError):
            counters.node_delta(self.start, self.end, dict(self.settled, generated=26, emitted=20))
        with self.assertRaises(ValueError):
            counters.node_delta(dict(self.start, generated=21), self.end, self.settled)

    def test_ambiguous_values(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            counters.decode('{"dropped":3,"dropped":0}')

    def test_legacy_summary_zero_is_not_a_final_sample(self):
        rows = [dict(run_id=str(i), attempted="100", observed_in_evidence="126",
                     excess_observed_minus_attempted="26", summary_node_DropCount="0",
                     node_drop_count_before="0", node_drop_count_after="", node_drop_delta="",
                     drop_fraction_evaluable="False") for i in range(4)]
        self.assertIn("indéterminé", catalog.b1(rows))
        rows[0]["node_drop_count_after"] = rows[0]["summary_node_DropCount"]
        with self.assertRaises(ValueError):
            catalog.b1(rows)


ARCHIVE = catalog.EXPERIMENTS + "B1/B1-R2-20261218-C/"
GIT = os.environ.get("B1_CHECK_GIT") == "1"


@unittest.skipUnless(GIT or (catalog.ROOT / ARCHIVE).is_dir(), "sparse checkout, use B1_CHECK_GIT=1")
class ArchivedB1Tests(unittest.TestCase):
    def table(self, name):
        return list(csv.DictReader(io.StringIO(catalog.read(ARCHIVE + "report/" + name + ".csv", GIT))))

    def attempt(self, slot):
        return counters.validate(lambda file: catalog.read(ARCHIVE + "records/" + slot + "/" + file, GIT))

    def test_reconcile_retained_attempts(self):
        slots = self.table("slots")
        catalog.unique(slots, "position", 45)
        catalog.unique(slots, "final_slot", 45)
        tables = {}
        for kind, size in (("ladder", 30), ("mixed", 6), ("attribution", 9), ("accounting", 36)):
            rows = self.table(kind)
            catalog.unique(rows, "position", size)
            tables[kind] = {r["position"]: r for r in rows}
        for slot in slots:
            with self.subTest(position=slot["position"]):
                pos, kind = slot["position"], slot["kind"]
                row = tables[kind][pos]
                actual = self.attempt(slot["final_slot"])
                self.assertEqual(actual["slot"], slot["final_slot"])
                self.assertEqual(actual["kind"], kind)
                if kind == "attribution":
                    self.assertEqual(actual["target_open_attempts"], int(row["opens_attempted"]))
                    self.assertEqual(actual["pod_file_opens_final"], int(row["counted_opens"]))
                    self.assertEqual(actual["node_events"]["generated"], int(row["node_generated"]))
                else:
                    self.assertEqual(actual["target_open_attempts"], int(row["attempted"]))
                    self.assertEqual(actual["node_events"], {
                        k: int(tables["accounting"][pos][k]) for k in ("generated", "emitted", "dropped")
                    })

    def test_reject_excluded_policy_change(self):
        with self.assertRaisesRegex(ValueError, "policy"):
            self.attempt("B1-029")
