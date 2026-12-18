"""Synthetic fixtures only. No private records or services."""
import csv
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import summarize as s


def h(label):
    return hashlib.sha256(label.encode()).hexdigest()


def pair(n):
    rows = []
    for i, arm in enumerate(s.ARMS):
        slot = s.schedule()[2*n-2+i] if n else f"Q8-control-{arm}"
        begin = 100 + 10*(2*n+i)
        tip = dict(phase="pre", sequence=1, valid=True, authorized_and_compliant=True, conformance="conform")
        uid = {k: h(slot+k) for k in (*s.PRIVATE, "configuration_sha256")}
        rows.append(dict(slot=slot, arm=arm, path="/dev/nvidia0", application_cgroup=begin, generation=2,
                         **{k: h(k) for k in s.FIXED}, **uid,
                         event=dict(ns=begin+1, pid=100, tid=100, mode=1, decision=i),
                         open=dict(opened=not i, errno=i, begin=begin, end=begin+2),
                         published_sha256=[h(slot+str(j)) for j in range(3)], reports_verified=3,
                         boundaries=[tip, dict(tip, phase="post", sequence=2, authorized_and_compliant=not i,
                                               conformance="violation" if i else "conform")],
                         terminal="revoked", cleanup=[True, True], matched_expected_effect=True))
    return rows


class TestDeviceInventory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=s.HERE)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.freeze = dict(schema="E10-Q8-v1", design_sha256=s.DESIGN, boot_sha256=h("boot_sha256"))
        (self.root / "freeze.json").write_text(json.dumps(self.freeze))
        self.controls = pair(0)
        self.one = pair(1)
        self.write(0, self.controls)
        self.write(1, self.one)

    def write(self, index, rows, **changes):
        item = dict(s.META, controls=rows, distinct_pods=len(rows), qualification_only=not index)
        item.update(changes)
        name = f"open-pairs-{index:02}.json" if index else "controls.json"
        (self.root / name).write_text(json.dumps(item))

    def reject(self, expr):
        with self.assertRaisesRegex(ValueError, expr):
            s.reconcile(self.root)

    def test_exact_ten_and_deterministic_csv(self):
        rows = self.one.copy()
        for i in range(2, 11):
            rows.extend(pair(i))
            self.write(i, rows)
        result = s.render(s.reconcile(self.root, 10))
        self.assertEqual(result, s.render(s.reconcile(self.root)))
        table = list(csv.DictReader(io.StringIO(result.decode())))
        self.assertEqual([x["pair"] for x in table], ["Q8"] + [f"{i:02}" for i in range(1, 11)])
        self.assertEqual(table[0]["phase"], "qualification_only")
        self.assertEqual(table[-1]["source"], "open-pairs-10.json")
        self.assertEqual(table[-1]["grant_pre_report_sha256"], rows[-2]["published_sha256"][0])
        self.assertTrue(all(x["paired_open_and_attributed_denial_in_view"] == "True" and
                            x["reports_verified_total"] == "6" and x["model_executed"] == "False"
                            for x in table))

    def test_only_qualification(self):
        (self.root / "open-pairs-01.json").unlink()
        self.assertEqual(len(s.reconcile(self.root)), 1)
        with self.assertRaisesRegex(ValueError, "insufficient"):
            s.reconcile(self.root, 1)

    def test_missing_prefix(self):
        self.write(3, self.one + pair(2) + pair(3))
        self.reject("missing")

    def test_split_pair_and_wrong_order(self):
        self.write(1, self.one[:1])
        self.reject("number")
        self.write(1, self.one[::-1])
        self.reject("slot")
        self.write(1, pair(2))
        self.reject("slot")

    def test_rewritten_history_including_type_changes(self):
        for replacement in [1, False]:
            self.one[0]["open"]["opened"] = replacement
            self.write(2, self.one + pair(2))
            self.reject("rewritten")

    def test_uid_reuse_and_image_agent_table_drift(self):
        for key in s.PRIVATE:
            trial = pair(1)
            trial[1][key] = self.controls[0][key]
            self.write(1, trial)
            self.reject("reused")
        for key in s.FIXED:
            trial = pair(1)
            for x in trial:
                x[key] = h("replacement")
            self.write(1, trial)
            self.reject("drift")

    def test_scope_and_phase(self):
        for change in (dict(model_executed=True), dict(qualification_only=True), dict(scope="inference")):
            self.write(1, self.one, **change)
            self.reject("scope")

    def test_event_and_target(self):
        for key, value in (("tid", 42), ("ns", 1), ("mode", 0), ("decision", True)):
            rows = pair(1)
            rows[1]["event"][key] = value
            self.write(1, rows)
            self.reject("event")
        self.one[1]["path"] = "/dev/nvidia1"
        self.write(1, self.one)
        self.reject("target")

    def test_order_across_prefixes(self):
        rows = pair(2)
        for k in ("open", "event"):
            rows[0][k] = self.one[1][k]
        self.write(2, self.one + rows)
        self.reject("order")

    def test_report_loss_replay_and_boundary_order(self):
        rows = pair(1)
        rows[0]["reports_verified"] += 1
        self.write(1, rows)
        self.reject("sequence")
        rows = pair(1)
        rows[1]["published_sha256"][0] = rows[0]["published_sha256"][1]
        self.write(1, rows)
        self.reject("sequence")
        for key, value in (("sequence", 1), ("valid", False), ("phase", "pre")):
            rows = pair(1)
            rows[1]["boundaries"][1][key] = value
            self.write(1, rows)
            self.reject("report")

    def test_technical_error_or_eperm_without_verdict(self):
        for err, decision in ((13, 1), (1, 0)):
            self.one[1]["open"]["errno"] = err
            self.one[1]["event"]["decision"] = decision
            self.one[1]["matched_expected_effect"] = False
            self.write(1, self.one)
            result = s.reconcile(self.root)[1]
            self.assertFalse(result["withhold_attributed_eperm_in_view"])
            self.assertEqual(result["withhold_errno"], err)

    def test_unexpected_success_and_retirement_recorded(self):
        self.one[1]["open"].update(opened=True, errno=0)
        self.one[1].update(terminal="authorized", cleanup=[False, True])
        self.write(1, self.one)
        self.reject("inconsistent effect")
        self.one[1]["matched_expected_effect"] = False
        self.write(1, self.one)
        result = s.reconcile(self.root)[1]
        self.assertEqual(result["withhold_effect"], "opened")
        self.assertTrue(result["withhold_tables_empty_01"])
        self.assertFalse(result["all_table_reads_empty"])
        self.assertFalse(result["both_terminal_revoked"])
        self.assertFalse(result["paired_open_and_attributed_denial_in_view"])

    def test_adverse_report_separate_from_refusal(self):
        self.one[1]["boundaries"][1]["conformance"] = "incomplete"
        self.one[1]["matched_expected_effect"] = False
        self.write(1, self.one)
        result = s.reconcile(self.root)[1]
        self.assertFalse(result["both_effects_and_reports_expected"])
        self.assertTrue(result["paired_open_and_attributed_denial_in_view"])

    def test_duplicate_json_key(self):
        (self.root / "controls.json").write_text('{"k":true,"k":true}')
        self.reject("duplicate")

    def test_wrong_design_or_boot(self):
        for key in ("design_sha256", "boot_sha256"):
            (self.root / "freeze.json").write_text(json.dumps(dict(self.freeze, **{key: h("different")})))
            self.reject("wrong Q8")


if __name__ == "__main__":
    unittest.main()
