"""Small offline fixtures. Run from the repository root with unittest discovery."""

import io
import json
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch

import catalog


class CatalogueTest(unittest.TestCase):
    def cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            status = catalog.run([*args, "--json"])
        return status, json.loads(buf.getvalue())

    def test_list_does_not_read_archives(self):
        with patch.object(catalog, "read", side_effect=AssertionError):
            status, records = self.cli("list")
        self.assertEqual(status, 0)
        self.assertEqual(len(records), len({r["id"] for r in records}))
        for r in records:
            self.assertIn(r["publication"], r["url"])
            self.assertEqual(bool(r["sources"]), r["status"] == "MESURE")

    def test_missing_guide_fails_but_other_entries_run(self):
        with patch.object(catalog, "read", side_effect=[FileNotFoundError("missing"), "Guide"]):
            status, records = self.cli("check", "S", "S8")
        self.assertEqual(status, 1)
        self.assertEqual([r["status"] for r in records], ["ÉCHEC", "DOC"])

    def test_unknown_id(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
            catalog.run(["check", "D13"])
        self.assertEqual(exc.exception.code, 2)

    def test_e9_positive_and_altered_row(self):
        rows = ["condition,slot,confirmed_by_end,updates"]
        for condition in ["U10"] + [f"C{i}" for i in range(15)]:
            for i in range(3):
                rows.append(f"{condition},{condition}-{i},258,1800")
        for changed, expected in ((False, 0), (True, 1)):
            if changed:
                rows[1] = "U10,U10-0,259,1800"
            with patch.object(catalog, "read", side_effect=["Guide", "\n".join(rows)]):
                status, _ = self.cli("check", "e9")
            self.assertEqual(status, expected)

    def test_corpus_keeps_distinct_denominators(self):
        rows = []
        for source, counts in [("KubeArmor", (2, 3, 0, 0)), ("Tetragon", (6, 3, 2, 3)),
                               ("Falco", (11, 7, 3, 4))]:
            for family, n in enumerate(counts):
                for index in range(n):
                    rows.append(dict(source=source, key=(family, index), exec=int(family == 0),
                                     file=int(family == 1), network=int(family == 2)))
        self.assertIn("21/25", catalog.corpus(rows))
        rows[-1]["source"] = "Tetragon"
        with self.assertRaises(ValueError):
            catalog.corpus(rows)

    def test_leaf_direct_match_and_order(self):
        rows = []
        for group, n in [("same", 7), ("move", 4)]:
            for rep in range(1, 11):
                for side in ("first", "second"):
                    first, second = ("2", "1") if rep <= n else ("1", "2")
                    rows.append(dict(group=group, repetition=str(rep), side=side,
                                     measured_cgroup="1", signed_cgroup="1",
                                     applied_first=first, applied_second=second,
                                     direct="True", linked="True", policy_active="True",
                                     signature_valid="True", allowed="True"))
        self.assertIn("40/40", catalog.d1_leaf(rows))
        rows[0]["signed_cgroup"] = rows[0]["applied_first"]
        with self.assertRaisesRegex(ValueError, "attribution"):
            catalog.d1_leaf(rows)

    def test_n10_excludes_pilot_and_rejects_duplicate(self):
        rows = [dict(id=i, excluded=(i == 0), batches=3,
                     expected_chain=i != 0, decrypted=False) for i in range(11)]
        data = {"observations": rows, "verified": 10}
        self.assertIn("10 essais", catalog.n10(data))
        rows[1]["id"] = 2
        with self.assertRaises(ValueError):
            catalog.n10(data)

    def test_p1_checks_the_registered_outcome_not_only_agreement(self):
        results = {str(i): dict(reservation="P9", state="complete",
                                expected="Approved", observed="Approved") for i in range(1, 8)}
        results["1"] = dict(expected="RequestNotAuthorized", observed="RequestNotAuthorized",
                            state="complete")
        session = dict(formal_reservations=6, formal_verified_by_driver=6, status="complete")
        with self.assertRaisesRegex(ValueError, "cas 4"):
            catalog.p1(results, session)

    def test_q7_detects_changed_pair(self):
        row = dict(control_ns="200", guard_ns="205", delta_ns="7")
        with self.assertRaisesRegex(ValueError, "paire"):
            catalog.q7([row], [])


if __name__ == "__main__":
    unittest.main()
