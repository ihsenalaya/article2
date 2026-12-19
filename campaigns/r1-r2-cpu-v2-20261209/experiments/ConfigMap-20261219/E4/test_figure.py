"""Exercise the identity chart with synthetic pairs in temporary directories."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from xml.etree import ElementTree

import figure


def fixtures():
    rows = []
    for kind in ("restart", "move"):
        for rep in range(1, 21):
            rows.append(dict(kind=kind, rep=rep, uid_changed=kind=="move",
                             node_changed=kind=="move", container_changed=True, cgroup_changed=True,
                             policy_changed=kind=="move", signed_pair=True, linked_pair=True,
                             both_applied_leaf=True, both_reports_select_leaf=True))
    return rows


def labels(dest):
    svg = ElementTree.parse(dest / "summary.svg")
    return {element.get("id"): element.get("aria-label") for element in svg.iter()
            if element.get("aria-label") is not None}


class FigureTests(unittest.TestCase):
    def test_complete_table_and_byte_reproduction(self):
        rows = fixtures()
        with TemporaryDirectory() as work:
            dest = Path(work)
            figure.render(rows, dest)
            before = {p.name: p.read_bytes() for p in dest.iterdir()}
            self.assertEqual(set(before), {"summary.svg", "summary.pdf"})
            self.assertTrue(before["summary.pdf"].startswith(b"%PDF-"))
            cells = labels(dest)
            self.assertEqual(len(cells), 18)
            for row in rows[::20]:
                for field in ("uid_changed", "node_changed", "container_changed",
                              "cgroup_changed", "policy_changed"):
                    state = ("Expected changed. 0 stable, 20 changed, 0 missing." if row[field] else
                             "Expected stable. 20 stable, 0 changed, 0 missing.")
                    self.assertIn(state, cells[row["kind"]+"-"+field])
                for field in ("signed_pair", "linked_pair", "both_applied_leaf", "both_reports_select_leaf"):
                    self.assertIn("20 yes, 0 no, 0 missing.", cells[row["kind"]+"-"+field])
            figure.render(rows[::-1], dest)
            self.assertEqual(before, {p.name: p.read_bytes() for p in dest.iterdir()})

    def test_unexpected_and_missing_values_remain_visible(self):
        rows = fixtures()
        rows[0].update(uid_changed=True, node_changed=True, linked_pair=None, signed_pair=False)
        rows[1].update(uid_changed=None, linked_pair=False)
        rows[2].update(signed_pair=None)
        for row in rows[20:40]:
            row["cgroup_changed"] = None
        with TemporaryDirectory() as work:
            dest = Path(work)
            figure.render(rows, dest)
            cells = labels(dest)
            self.assertIn("Expected stable. 18 stable, 1 changed, 1 missing.", cells["restart-uid_changed"])
            self.assertIn("Expected stable. 19 stable, 1 changed, 0 missing.", cells["restart-node_changed"])
            self.assertIn("0 stable, 0 changed, 20 missing.", cells["move-cgroup_changed"])
            self.assertIn("18 yes, 1 no, 1 missing.", cells["restart-signed_pair"])
            self.assertIn("18 yes, 1 no, 1 missing.", cells["restart-linked_pair"])
            prior = (dest / "summary.svg").read_bytes()
            rows[0]["node_changed"], rows[1]["node_changed"] = False, True
            figure.render(rows, dest)
            self.assertEqual(labels(dest), cells)
            self.assertNotEqual(prior, (dest / "summary.svg").read_bytes())

    def test_partial_leaf_selection_is_independent_of_policy_membership(self):
        rows = fixtures()
        for row in rows:
            if row["kind"] == "move":
                rep = row["rep"]
                row["both_reports_select_leaf"] = rep <= 7 if rep <= 18 else None
            elif row["kind"] == "restart":
                row["both_applied_leaf"] = None if row["rep"] == 2 else row["rep"] > 4
        with TemporaryDirectory() as work:
            dest = Path(work)
            figure.render(rows, dest)
            cells = labels(dest)
            self.assertEqual(len(cells), 18)
            self.assertIn("20 yes, 0 no, 0 missing.", cells["move-both_applied_leaf"])
            self.assertIn("7 yes, 11 no, 2 missing.", cells["move-both_reports_select_leaf"])
            self.assertIn("20 yes, 0 no, 0 missing.", cells["move-linked_pair"])
            self.assertIn("16 yes, 3 no, 1 missing.", cells["restart-both_applied_leaf"])
            self.assertIn("20 yes, 0 no, 0 missing.", cells["restart-both_reports_select_leaf"])
            self.assertIn("Each policy list", cells["move-both_applied_leaf"])
            self.assertIn("Each report names", cells["move-both_reports_select_leaf"])

    def test_accessibility_and_column_clearance(self):
        with TemporaryDirectory() as work:
            dest = Path(work)
            figure.render(fixtures(), dest)
            svg = ElementTree.parse(dest / "summary.svg")
            description = svg.findtext("{*}desc")
            self.assertIn("40 follow-up pairs", svg.findtext("{*}title"))
            self.assertNotIn("failed pilot",description)
            self.assertNotIn("ephemeral",description)
            for term in ("Pod identity", "policy generation", "signed hashes", "applied cgroup list",
                         "single cgroup field"):
                self.assertIn(term, description)
            titles = set(dict(figure.IDENTITIES + figure.REPORTS).values())
            found = set()
            for node in svg.iterfind(".//{*}text"):
                if node.text in titles:
                    found.add(node.text)
                    size = float(node.get("font-size"))
                    width = figure.pdfmetrics.stringWidth(node.text, "E4-ID-bold", size)
                    self.assertLessEqual(float(node.get("x")) + width, figure.COLUMNS[0]-20)
            self.assertEqual(found, titles)

    def test_reject_invalid_design_before_writing(self):
        rows = fixtures()
        no_node = dict(rows[0])
        del no_node["node_changed"]
        with TemporaryDirectory() as work:
            dest = Path(work)
            for invalid in [rows[:-1], rows+[rows[0]], rows[1:]+[rows[-1]], rows[1:]+[no_node],
                            rows[1:]+[dict(rows[0], kind="other")], rows[1:]+[dict(rows[0], rep=True)],
                            rows[1:]+[dict(rows[0], rep=21)], rows[1:]+[dict(rows[0], uid_changed=1)],
                            rows[1:]+[dict(rows[0], signed_pair="False")],
                            rows[1:]+[dict(rows[0], both_applied_leaf="yes")],
                            rows[1:]+[dict(rows[0], both_reports_select_leaf=0)]]:
                with self.assertRaises(ValueError):
                    figure.render(invalid, dest)
            self.assertEqual(list(dest.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
