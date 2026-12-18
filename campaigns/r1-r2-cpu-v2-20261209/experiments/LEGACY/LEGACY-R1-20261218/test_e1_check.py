"""Synthetic journal regression tests. No Kubernetes or VM access."""
import json
from pathlib import Path
import tempfile
import unittest

import e1_check as audit
from plan import plan

S = 10**9
BEFORE = {"previous_absent": True, "system_pods": 6, "other_pods": 1}


def fixture(series="E1", pilot=False, four=False):
    cfg = next(row for row in plan() if row["series"] == series)
    if four:
        cfg.update(pods=4, concurrency=4, converge_timeout_s=90)
    cfg.update(pilot=pilot, attempt="trial", namespace="ns", image="image",
               names={f"pod-{i}": audit.NODE for i in range(cfg["pods"])})
    key = dict(slot=cfg["slot"], attempt="trial", clock="CLOCK_MONOTONIC")
    journal = [dict(kind="pilot", mono_ns=0, boot="boot", **key),
               dict(kind="origin", mono_ns=10, poll_ns=S//2, concurrency=cfg["pods"])]
    pods, policies, rows = {}, {}, []
    for i, name in enumerate(cfg["names"]):
        uid = f"uid-{i}"
        journal.extend([dict(kind="created", name=name, uid=uid, begin_ns=100, mono_ns=120),
                        dict(kind="assignment_check", name=name, uid=uid, check=1,
                             begin_ns=150, mono_ns=200, node=audit.NODE),
                        dict(kind="initial", name=name, version=1, begin_ns=250, created_ns=260,
                             mono_ns=300, status=200)])
        pods[name] = dict(uid=uid, node=audit.NODE, running=True, ready=False)
        policies[name] = dict(uid=uid, decision="active", enforcement_ready_at="recorded", mode="audit")
        rows.append(dict(name=name, uid=uid, request_ns=100, attempt="trial", pilot_boot_id="boot",
                         assigned_ns=S//2+300, running_ns=S//2+300, ready_ns=None, decision_ns=250,
                         active_ns=S//2+400, policy_uid_target=uid, policy_decision="active",
                         enforcement_ready_at="recorded", assignment_timeout_ns=None, outcome="active"))
    journal.extend([dict(kind="submitted", mono_ns=350, deadline_ns=350+cfg["converge_timeout_s"]*S),
                    dict(kind="poll", resource="pod", tick_ns=S//2+10, begin_ns=S//2+20,
                         mono_ns=S//2+300, records=pods),
                    dict(kind="poll", resource="policy", tick_ns=S//2+10, begin_ns=S//2+310,
                         mono_ns=S//2+400, records=policies),
                    dict(kind="freeze", **key, pilot_boot_id="boot", rows=rows, freeze_ns=S, mono_ns=S+1)])
    if series == "E4":
        journal.append(dict(kind="followup", freeze_ns=S, post_wait_s=40, mono_ns=41*S+1))
    journal.append(dict(kind="closed", mono_ns=42*S, polls=2, rows=cfg["pods"]))
    return cfg, journal


def event(journal, kind):
    return next(row for row in journal if row["kind"] == kind)


class ReplayTests(unittest.TestCase):
    def test_from_disk(self):
        slot, rows = fixture()
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            (directory/"slot.json").write_text(json.dumps(slot))
            (directory/"api-before.json").write_text(json.dumps(BEFORE))
            (directory/"pilot.jsonl").write_text("".join(json.dumps(r)+"\n" for r in rows))
            result = audit.audit(directory)
            self.assertEqual(len(list(directory.iterdir())), 3)
        self.assertEqual(result["available_before"], 103)
        self.assertEqual((result["active"], result["running"], result["ready"]), (1, 1, 0))
        self.assertAlmostEqual(result["activation_mean_ms"], 500.0003)

    def test_e4_and_pilots(self):
        for series, pilot, four in (("E1", True, False), ("E4", True, True), ("E4", False, False)):
            slot, rows = fixture(series, pilot, four)
            result = audit.reconcile(slot, BEFORE, rows)
            self.assertEqual(result["active"], slot["pods"])
            self.assertEqual(result["slot"], slot["slot"])

    def test_four_pod_profile_excluded_from_formal(self):
        slot, rows = fixture("E4", False, True)
        with self.assertRaisesRegex(ValueError, "plan mismatch"):
            audit.reconcile(slot, BEFORE, rows)

    def test_late_assignment(self):
        slot, rows = fixture()
        rows = [r for r in rows if r["kind"] not in ("assignment_check", "initial")]
        calls = [dict(kind="assignment_check", name="pod-0", uid="uid-0", check=i+1,
                      begin_ns=150+i*(S//4+100), mono_ns=200+i*(S//4+100), node=None)
                 for i in range(120)]
        end = calls[-1]["mono_ns"] + S//4
        calls.append(dict(kind="assignment_timeout", name="pod-0", uid="uid-0", mono_ns=end))
        rows[3:3] = calls
        event(rows, "submitted").update(mono_ns=end+1, deadline_ns=90*S+10)
        freeze = event(rows, "freeze")
        freeze.update(mono_ns=31*S+1, freeze_ns=31*S)
        freeze["rows"][0].update(outcome="assignment_timeout", decision_ns=None, assignment_timeout_ns=end,
                                 policy_uid_target=None, policy_decision=None, enforcement_ready_at=None,
                                 assigned_ns=30*S+S//2+300, running_ns=30*S+S//2+300, active_ns=None)
        for poll in [r for r in rows if r["kind"] == "poll"]:
            for k in ("begin_ns", "mono_ns", "tick_ns"):
                poll[k] += 30*S
            if poll["resource"] == "policy":
                poll["records"] = {}
        result = audit.reconcile(slot, BEFORE, rows)
        self.assertEqual((result["assignment_timeout"], result["assignment_seen_after_timeout"]), (1, 1))
        self.assertEqual(result["decision"], 0)

    def test_late_policy_is_excluded(self):
        slot, rows = fixture()
        cutoff = event(rows, "submitted")["deadline_ns"]
        event(rows, "freeze").update(freeze_ns=cutoff, mono_ns=cutoff+100)
        event(rows, "closed").update(mono_ns=cutoff+200)
        event(rows, "freeze")["rows"][0].update(outcome="convergence_timeout", active_ns=None,
                                                  policy_decision=None, policy_uid_target=None,
                                                  enforcement_ready_at=None)
        rows[-3]["mono_ns"] = cutoff + 50
        result = audit.reconcile(slot, BEFORE, rows)
        self.assertEqual(result["convergence_timeout"], 1)
        self.assertIsNone(result["activation_mean_ms"])

    def test_tampering_and_missing_rows(self):
        for kind, field, value in (("pilot", "boot", "other"), ("closed", "rows", 0),
                                   ("submitted", "deadline_ns", 1), ("assignment_check", "node", "other"),
                                   ("initial", "status", 409), ("poll", "mono_ns", 100)):
            with self.subTest(kind=kind):
                slot, rows = fixture()
                event(rows, kind)[field] = value
                with self.assertRaises(ValueError):
                    audit.reconcile(slot, BEFORE, rows)
        for kind in ("created", "assignment_check", "initial", "poll", "closed"):
            slot, rows = fixture()
            with self.assertRaises(ValueError):
                audit.reconcile(slot, BEFORE, [r for r in rows if r["kind"] != kind])

    def test_wrong_freeze_rejected(self):
        slot, rows = fixture()
        event(rows, "freeze")["rows"][0]["active_ns"] -= 1
        with self.assertRaisesRegex(ValueError, "independent replay"):
            audit.reconcile(slot, BEFORE, rows)

    def test_no_cleanup_confirmation(self):
        slot, rows = fixture()
        with self.assertRaises(ValueError):
            audit.reconcile(slot, dict(BEFORE, previous_absent=False), rows)


if __name__ == "__main__":
    unittest.main()
