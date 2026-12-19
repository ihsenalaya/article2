"""Synthetic tests of policy chronology, including a rejected but applied revision."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

import policy_history as history


def fixture():
    identities = dict(attempt="test-attempt", slot="LEGACY-E1-N001-01")
    slot = dict(**identities, series="E1", namespace="trial", pilot=False, pods=1, names={"pod": "worker"})
    person = dict(uid="uid", name="pod", outcome="convergence_timeout")
    metrics = dict(**identities, details=[person], requested=1)
    target = dict(name="pod", namespace="trial")
    reason = dict(type="Verified", status="False", reason="ReplayDetected",
                  message="update decision ledger: Operation cannot be fulfilled on configmaps "
                          "private_example: the object has been modified")
    policy = dict(kind="policy", event="MODIFIED", mono_ns=10, obj=dict(
        metadata=dict(**target, generation=1, resourceVersion="11"),
        spec=dict(binding={}, targetRef=target),
        status=dict(decision="rejected", verificationStatus="Failed", conditions=[reason])))
    applied = deepcopy(policy)
    applied["mono_ns"] = 20
    applied["obj"]["metadata"]["resourceVersion"] = "12"
    applied["obj"]["status"].update(enforcementReadyAt="recorded", appliedPolicyGeneration=1)
    applied["obj"]["status"]["conditions"].append(dict(type="EnforcementReady", status="True",
                                                       reason="PolicyApplied"))
    report = dict(kind="report", event="MODIFIED", mono_ns=30,
                  obj=dict(metadata=dict(name="pod", resourceVersion="13"),
                           status=dict(signature=dict(signature="private_example"), podUID="uid", policyGeneration=1)))
    checks = [dict(name="signature", passed=True), dict(name="decision-hash", passed=False,
                                                      message="private_example")]
    verdict = dict(kind="verdict", name="pod", rv="13", policy_rv="12", received=30, begin_ns=31, mono_ns=33,
                   rc=1, result=dict(valid=False, authorized_and_compliant=True, checks=checks))
    freeze = dict(kind="freeze", **identities, freeze_ns=40, pilot_boot_id="boot",
                  rows=[dict(**person, request_ns=2, decision_ns=3, active_ns=None)])
    journal = [dict(kind="pilot", mono_ns=1, boot="boot", clock="CLOCK_MONOTONIC", **identities),
               policy, applied, report, verdict, freeze, dict(kind="snapshot", received_ns=42, signed=0),
               dict(kind="closed", mono_ns=45, verdicts=1)]
    return slot, metrics, journal


class PolicyHistory(unittest.TestCase):
    def test_explicit_rejection_and_applied_marker(self):
        slot, metrics, journal = fixture()
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder/"slot.json").write_text(json.dumps(slot))
            (folder/"pilot.jsonl").write_text("".join(json.dumps(r)+"\n" for r in journal))
            row, = history.analyze(folder, metrics)
        self.assertEqual(row["outcome"], "convergence_timeout")
        self.assertEqual(row["first_rejection_ns"], 10)
        self.assertEqual(row["first_rejection_rv"], "11")
        self.assertEqual(row["first_ready_mark_ns"], 20)
        self.assertTrue(row["rejected_at_freeze"])
        self.assertIsNone(row["first_active_watch_ns"])
        self.assertFalse(row["last_bound"])
        self.assertEqual(json.loads(row["rejection_reasons"]), ["ReplayDetected"])
        self.assertEqual(json.loads(row["rejection_diagnostics"]), ["decision_ledger_configmap_update_conflict"])
        self.assertEqual(row["reports_signature_verified"], 1)
        self.assertEqual((row["reports_rejected"], row["reports_valid"], row["reports_positive"]), (1, 0, 0))
        self.assertEqual(row["reports_rejected_with_positive_flag"], 1)
        self.assertEqual(json.loads(row["report_rejection_checks"]), {"decision-hash": 1})
        self.assertNotIn("private_example", json.dumps(row))

    def test_duplicate_watch_and_unchanged_state(self):
        slot, metrics, journal = fixture()
        same = deepcopy(journal[2])
        same["obj"]["metadata"]["resourceVersion"] = "14"
        same["mono_ns"] = 28
        journal.insert(3, same)
        journal.insert(5, deepcopy(journal[4]))
        row, = history.summarize(slot, metrics, journal)
        self.assertEqual((row["policy_revisions"], row["policy_changes"]), (3, 2))
        self.assertEqual((row["reports_signed"], row["last_policy_rv"]), (1, "14"))

    def test_late_watch_does_not_change_frozen_outcome(self):
        slot, metrics, journal = fixture()
        late = deepcopy(journal[2])
        late["mono_ns"] = 43
        late["obj"]["metadata"]["resourceVersion"] = "15"
        late["obj"]["spec"]["binding"] = {"podUID": "uid"}
        late["obj"]["status"].update(decision="active", verificationStatus="Verified",
                                     conditions=[dict(type="Verified", status="True", reason="Verified")])
        journal.insert(-1, late)
        row, = history.summarize(slot, metrics, journal)
        self.assertEqual(row["first_active_watch_ns"], 43)
        self.assertEqual(row["observation_end_ns"], 43)
        self.assertEqual(row["report_observation_end_ns"], 42)
        self.assertEqual(row["closed_ns"], 45)
        self.assertEqual(row["outcome"], "convergence_timeout")
        self.assertEqual(row["decision_at_freeze"], "rejected")
        self.assertTrue(row["policy_rejected"])

    def test_active_no_report(self):
        slot, metrics, journal = fixture()
        journal[2]["obj"]["spec"]["binding"] = {"podUID": "uid"}
        journal[2]["obj"]["status"].update(decision="active", verificationStatus="Verified",
                                          conditions=[dict(type="Verified", status="True", reason="Verified")])
        metrics["details"][0]["outcome"] = "active"
        journal[5]["rows"][0].update(outcome="active", active_ns=25)
        journal[-1]["verdicts"] = 0
        row, = history.summarize(slot, metrics, [journal[0], journal[2], *journal[5:]])
        self.assertEqual(row["reports_signed"], 0)
        self.assertEqual(row["outcome"], "active")
        self.assertFalse(row["policy_rejected"])
        self.assertEqual((row["first_active_watch_ns"], row["active_ns"]), (20, 25))

    def test_unbound_valid_or_missing_verdict(self):
        slot, metrics, journal = fixture()
        with self.assertRaisesRegex(ValueError, "verdict coverage"):
            history.summarize(slot, metrics, [r for r in journal if r["kind"] != "verdict"])
        journal[4]["rc"] = 0
        journal[4]["result"]["valid"] = True
        journal[4]["result"]["checks"][1]["passed"] = True
        with self.assertRaisesRegex(ValueError, "valid unbound"):
            history.summarize(slot, metrics, journal)

    def test_audit_integrity(self):
        slot, metrics, journal = fixture()
        metrics["audit"] = [dict(name="pod", rv="13", valid=True)]
        with self.assertRaisesRegex(ValueError, "replayed verdict"):
            history.summarize(slot, metrics, journal)
        journal[2]["obj"]["spec"]["binding"] = {"podUID": "foreign"}
        with self.assertRaisesRegex(ValueError, "wrong policy UID"):
            history.summarize(slot, metrics, journal)


if __name__ == "__main__":
    unittest.main()
