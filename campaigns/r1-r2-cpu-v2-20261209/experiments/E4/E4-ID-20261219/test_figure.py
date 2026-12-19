"""Exercise the identity chart with synthetic pairs in temporary directories."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from xml.etree import ElementTree

import figure


def fixtures():
    rows = []
    for kind in ("same", "restart", "extra", "move"):
        for rep in range(1, 21):
            rows.append(dict(kind=kind, rep=rep, uid_changed=kind in ("same", "move"),
                             node_changed=kind=="move", container_changed=True, cgroup_changed=True,
                             policy_changed=kind in ("same", "move"), signed_pair=True, linked_pair=True))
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
            self.assertEqual(len(cells), 28)
            for row in rows[::20]:
                for field in ("uid_changed", "node_changed", "container_changed",
                              "cgroup_changed", "policy_changed"):
                    state = ("Expected changed. 0 stable, 20 changed, 0 missing." if row[field] else
                             "Expected stable. 20 stable, 0 changed, 0 missing.")
                    self.assertIn(state, cells[row["kind"]+"-"+field])
                for field in ("signed_pair", "linked_pair"):
                    self.assertIn("20 yes, 0 no, 0 missing.", cells[row["kind"]+"-"+field])
            figure.render(rows[::-1], dest)
            self.assertEqual(before, {p.name: p.read_bytes() for p in dest.iterdir()})

    def test_unexpected_and_missing_values_remain_visible(self):
        rows = fixtures()
        rows[0].update(uid_changed=False, node_changed=True, linked_pair=None, signed_pair=False)
        rows[1].update(uid_changed=None, linked_pair=False)
        rows[2].update(signed_pair=None)
        for row in rows[40:60]:
            row["cgroup_changed"] = None
        with TemporaryDirectory() as work:
            dest = Path(work)
            figure.render(rows, dest)
            cells = labels(dest)
            self.assertIn("Expected changed. 1 stable, 18 changed, 1 missing.", cells["same-uid_changed"])
            self.assertIn("Expected stable. 19 stable, 1 changed, 0 missing.", cells["same-node_changed"])
            self.assertIn("0 stable, 0 changed, 20 missing.", cells["extra-cgroup_changed"])
            self.assertIn("18 yes, 1 no, 1 missing.", cells["same-signed_pair"])
            self.assertIn("18 yes, 1 no, 1 missing.", cells["same-linked_pair"])
            prior = (dest / "summary.svg").read_bytes()
            rows[0]["node_changed"], rows[1]["node_changed"] = False, True
            figure.render(rows, dest)
            self.assertEqual(labels(dest), cells)
            self.assertNotEqual(prior, (dest / "summary.svg").read_bytes())

    def test_reject_invalid_design_before_writing(self):
        rows = fixtures()
        no_node = dict(rows[0])
        del no_node["node_changed"]
        with TemporaryDirectory() as work:
            dest = Path(work)
            for invalid in [rows[:-1], rows+[rows[0]], rows[1:]+[rows[-1]], rows[1:]+[no_node],
                            rows[1:]+[dict(rows[0], kind="other")], rows[1:]+[dict(rows[0], rep=True)],
                            rows[1:]+[dict(rows[0], rep=21)], rows[1:]+[dict(rows[0], uid_changed=1)],
                            rows[1:]+[dict(rows[0], signed_pair="False")]]:
                with self.assertRaises(ValueError):
                    figure.render(invalid, dest)
            self.assertEqual(list(dest.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
