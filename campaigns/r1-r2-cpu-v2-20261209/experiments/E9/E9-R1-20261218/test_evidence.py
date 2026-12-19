#!/usr/bin/env python3
"""Synthetic pilot data for E9. No signed objects or private keys are required."""
import json
import tempfile
import unittest
from pathlib import Path

from decisions import IMAGE, requests
from evidence import NS, assess, digest


NAME = "e9-01"
NODE = "runtimeguard-worker-a"
TARGET = dict(name=NAME, namespace="e9")
UID = "12345678-1234-1234-1234-123456789012"
SLOT = dict(names={NAME: NODE}, pods=1, namespace="e9", duration_s=10, rules=10, updates=0.1)


def pod(second):
    status = dict(phase="Running", conditions=[dict(type="Ready", status="True")],
                  containerStatuses=[dict(name="probe", ready=True, restartCount=0,
                                          state=dict(running={}), containerID="containerd://test")])
    spec = dict(nodeName=NODE, runtimeClassName="rgstartup", containers=[dict(name="probe", image=IMAGE)])
    return dict(kind="pod", mono_ns=second*NS, obj=dict(metadata=dict(TARGET, uid=UID), spec=spec, status=status))


def decision(version, second):
    return dict(kind="initial" if version == 1 else "update", name=NAME, version=version,
                begin_ns=second*NS, mono_ns=second*NS+50000, status=200, token_sha256=digest(["raw",version]),
                token_hash=digest(["canonical",version]))


def policy(version, second):
    req = requests(version, 10)
    spec = dict(targetRef=TARGET, placementDecisionRef=TARGET,
                binding=dict(decisionVersion=version, decisionID="e9/"+NAME, nodeIdentity=NODE,
                             podUID=UID, runtimeClass="rgstartup", imageDigest=IMAGE),
                enforcementMode="enforce", networkEgress=dict(defaultAction="deny"),
                exec=dict(defaultAction="deny", allowedPaths=req["exec_policy_request"]["allowed_exec_paths"]),
                fileAccess=dict(defaultAction="allow", allowedPathPrefixes=req["file_policy_request"]["allowed_file_paths"]))
    spec["derivation"] = dict(policyHash=digest(spec), tokenHash=digest(["canonical",version]),
                              decisionHash=digest(["decision",version]))
    generation = version+4  # deliberately different from version
    status = dict(verificationStatus="Verified", decision="active", appliedNodeName=NODE, evidenceMode="real",
                  appliedPolicyGeneration=generation, appliedCgroupIDs=["123", "456"],
                  conditions=[dict(type="EnforcementReady", status="True", observedGeneration=generation)],
                  enforcementReadyMonotonicNs=999999999999)
    return dict(kind="policy", mono_ns=second*NS,
                obj=dict(metadata=dict(TARGET, generation=generation), spec=spec, status=status))


def report(version, second):
    binding = policy(version, second)["obj"]["spec"]["derivation"]
    status = dict(decisionID="e9/"+NAME, evidenceMode="real", podUID=UID, policyGeneration=version+4,
                  cgroupID="123", decisionHash=binding["decisionHash"], policyHash=binding["policyHash"],
                  signature=dict(signature=str(version)), evidenceSequence=version)
    return dict(kind="report", mono_ns=second*NS, obj=dict(metadata=dict(name=NAME, resourceVersion=str(version)),
                spec=dict(nodeName=NODE, targetRef=TARGET, policyRef=TARGET), status=status))


def verdict(rv, second):
    return dict(kind="verdict", mono_ns=second*NS, name=NAME, rv=str(rv), rc=0,
                result=dict(valid=True, authorized_and_compliant=True, checks=[dict(name="signature", passed=True)]))


def pilot():
    return [dict(kind="offset", node=NODE, mono_ns=NS, lo_ns=50, hi_ns=501),
            decision(1,2), policy(1,3), pod(4),
            dict(kind="schedule", start_ns=10*NS, duration_s=10, updates=0.1),
            report(1,10), verdict(1,11), decision(2,12), policy(2,13),
            report(2,14), verdict(2,15),
            dict(kind="offset", node=NODE, mono_ns=22*NS, lo_ns=100, hi_ns=401)]


class EvidenceTests(unittest.TestCase):
    def run_rows(self, rows, active=True):
        work = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        (self.root/"slot.json").write_text(json.dumps(SLOT))
        (self.root/"pilot.jsonl").write_text("".join(json.dumps(row)+"\n" for row in rows))
        return assess(self.root, {NAME} if active else set())

    def test_decision_generation_link_and_same_clock(self):
        metrics, names = self.run_rows(pilot())
        self.assertEqual(names, {NAME})
        for key, value in dict(active_pods=1, signed_pods=1, valid_pods=1, compliant_pods=1, updates_missed=0,
                               applied_updates_s=0.1, updates_expected=1, updates_applied=1, verified_reports=2,
                               update_activation_receipt_ms_mean=1000, initial_publication_receipt_ms_mean=8000,
                               unbracketed_window_events=0, policy_mismatch_rows=0).items():
            self.assertEqual(metrics[key], value, key)
        self.assertEqual((metrics, names), assess(self.root, {NAME}))
        self.assertIn("activation_low_ns", (self.root/"events.csv").read_text())
        self.assertIn(UID, (self.root/"uid.csv").read_text())

    def test_no_signed_reports_is_not_inactive(self):
        rows = [r for r in pilot() if r["kind"] not in ("report", "verdict")]
        metrics, names = self.run_rows(rows)
        self.assertFalse(names)
        self.assertEqual(metrics["active_pods"], 1)
        self.assertEqual(metrics["signed_pods"], 0)
        self.assertEqual(metrics["updates_not_published"], 1)
        self.assertNotIn("initial_publication_receipt_ms_mean", metrics)

    def test_invalid_activation_is_not_repaired_by_the_verifier(self):
        records = pilot()
        records[1]["token_hash"] = "0"*64
        metrics, names = self.run_rows(records)
        self.assertEqual(metrics["policy_mismatch_rows"], 1)
        self.assertEqual(metrics["unbound_reports"], 1)
        self.assertEqual(metrics["active_pods"], 0)
        self.assertFalse(names)

    def test_signed_valid_and_compliant_are_separate(self):
        records = pilot()
        for row in records:
            if row["kind"] == "verdict":
                row["result"]["authorized_and_compliant"] = False
        metrics, names = self.run_rows(records)
        self.assertEqual(names, {NAME})
        self.assertEqual(metrics["valid_pods"], 1)
        self.assertEqual(metrics["compliant_pods"], 0)
        for row in records:
            if row["kind"] == "verdict":
                row["result"]["valid"] = False
                row["rc"] = 1
        metrics, names = self.run_rows(records)
        self.assertEqual(names, {NAME})
        self.assertEqual(metrics["valid_pods"], 0)

    def test_half_open_window_and_missing_verdict(self):
        rows = pilot()
        rows[9] = report(2,20)
        rows[10] = verdict(2,21)
        del rows[6]
        metrics, names = self.run_rows(rows)
        self.assertEqual(metrics["report_revisions"], 1)
        self.assertEqual(metrics["missing_verdicts"], 1)
        self.assertEqual(metrics["active_pods"], 1)
        self.assertFalse(names)

    def test_every_second_and_no_restart(self):
        rows = pilot()
        self.assertEqual(self.run_rows(rows, active=False)[0]["active_pods"], 0)
        restarted = pod(17)
        restarted["obj"]["status"]["containerStatuses"][0]["restartCount"] = 1
        rows.append(restarted)
        self.assertEqual(self.run_rows(rows)[0]["active_pods"], 0)

    def test_unobserved_update_and_late_application(self):
        rows = pilot()
        rows[8] = policy(2,21)
        metrics, _ = self.run_rows(rows)
        self.assertEqual(metrics["updates_applied"], 1)
        self.assertEqual(metrics["updates_applied_in_window"], 0)
        del rows[8]
        metrics, _ = self.run_rows(rows)
        self.assertEqual(metrics["updates_missed"], 1)
        self.assertEqual(metrics["updates_not_observed"], 1)
        self.assertEqual(metrics["unbound_reports"], 1)

    def test_duplicate_verdict_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate appraisal"):
            self.run_rows(pilot()+[verdict(1,19)])


if __name__ == "__main__":
    unittest.main()
