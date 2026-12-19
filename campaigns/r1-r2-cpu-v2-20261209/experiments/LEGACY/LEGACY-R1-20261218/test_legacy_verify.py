"""Public R calibration RP-01, rv 247395. The E4 journal envelopes are synthetic."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

import legacy_verify as v
import overlap

# Signed report, policy fields and verifier checks from R00-R2-20261217-A.
REPORT = {'apiVersion': 'aiops.imperium.io/v1alpha1',
 'kind': 'RuntimePlacementEvidence',
 'metadata': {'name': 'rgs-rp-01-3131ba03',
              'namespace': 'aiops-system',
              'generation': 1,
              'resourceVersion': '247395',
              'uid': 'c2727f52-7b13-4105-b83f-3283420eaee1'},
 'spec': {'nodeName': 'runtimeguard-worker-a',
          'policyRef': {'name': 'rgs-rp-01-3131ba03', 'namespace': 'run-rgs-rp-01-3131ba03'},
          'targetRef': {'name': 'rgs-rp-01-3131ba03', 'namespace': 'run-rgs-rp-01-3131ba03'}},
 'status': {'agentIntegrity': {'digestVerified': True,
                               'imageDigest': 'localhost/runtimeguard-r-agent@sha256:96a97f9b7b542d70632069a9aa47c2afb7305c7357a981de0640dd60103b4266'},
            'authorizationState': 'authorized',
            'behavior': {'connectAllowed': 105, 'execAllowed': 1, 'fileOpenAllowed': 11},
            'cgroupID': '8053',
            'conformance': 'conform',
            'decisionHash': 'cd536780b717062d981ec76b4a6ea408a8e8925ae89f1c80104b9439d388746e',
            'decisionID': 'run-rgs-rp-01-3131ba03/rgs-rp-01-3131ba03',
            'evidenceMode': 'real',
            'evidenceSequence': 2,
            'hookSetDigest': 'cf93c4a3ea12d8d6b5bfd5b3dce949094d994a1c357df0d261630ca8256e0c57',
            'lastAuthorizationSync': '2026-12-17T10:17:49Z',
            'lastHeartbeat': '2026-12-17T10:17:50Z',
            'monitorEpoch': '1d0c38b74dc1827414d04c0af638e148',
            'monitorID': 'agent-runtimeguard-worker-a',
            'podUID': '46bf8c80-8422-4b54-ae78-4d95f53b57e9',
            'policyGeneration': 2,
            'policyHash': 'def0ce6bcb444fe4777229184d1bbeecd2b54e79648875345eb8adfbf546eb3e',
            'previousEvidenceDigest': '57a35d3a11f931d4033536664cdd14be9fb61c2e6a5e8762276dd9f56627bb2b',
            'signature': {'algorithm': 'ed25519',
                          'expiresAt': '2026-12-17T10:27:50Z',
                          'issuedAt': '2026-12-17T10:17:50Z',
                          'keyIdentifier': 'agent-runtimeguard-worker-a',
                          'payloadDigest': '9e5fc61a37ddcdf7e82df93fc572e57a0ff309b41bf550cd8e7d4d348ae86cc0',
                          'signature': 'bebe839d1726e87a88a11bc165c2a00641a8207ba80610139bdee10e2d4123d4979219d2bca703b12db975b60d3feb31d8cc0f19c7d093ecbfe4e92e1f03430e'}}}
POLICY = {'metadata': {'name': 'rgs-rp-01-3131ba03',
              'namespace': 'run-rgs-rp-01-3131ba03',
              'generation': 2,
              'resourceVersion': '247284',
              'uid': '4b580f3d-965c-4316-914a-bc3fc7f40a6b'},
 'spec': {'targetRef': {'name': 'rgs-rp-01-3131ba03', 'namespace': 'run-rgs-rp-01-3131ba03'},
          'binding': {'nodeIdentity': 'runtimeguard-worker-a',
                      'podUID': '46bf8c80-8422-4b54-ae78-4d95f53b57e9',
                      'decisionID': 'run-rgs-rp-01-3131ba03/rgs-rp-01-3131ba03'},
          'derivation': {'decisionHash': 'cd536780b717062d981ec76b4a6ea408a8e8925ae89f1c80104b9439d388746e',
                         'policyHash': 'def0ce6bcb444fe4777229184d1bbeecd2b54e79648875345eb8adfbf546eb3e'},
          'agentIntegrity': {'expectedImageDigest': 'localhost/runtimeguard-r-agent@sha256:96a97f9b7b542d70632069a9aa47c2afb7305c7357a981de0640dd60103b4266'}}}
RECEIPT = {'rv': '247395',
 'policy_rv': '247284',
 'now': 1797502675163723136,
 'rc': 0,
 'options': ['--max-age',
             '45s',
             '--max-authorization-age',
             '45s',
             '--evidence-file',
             'evidence.json',
             '--policy-file',
             'policy.json',
             '--public-key-hex',
             'd92dfc9cd1c2bb66e788931d0fa2b9a42cd2a5069808e557c3bfbdf531bd81ec',
             '--now-unix',
             '1797502675'],
 'result': {'valid': True,
            'freshness_seconds': 5,
            'checks': [{'name': 'signature-algorithm', 'passed': True},
                       {'name': 'monitor-id', 'passed': True},
                       {'name': 'signature', 'passed': True},
                       {'name': 'freshness-issued', 'passed': True},
                       {'name': 'freshness-expires', 'passed': True},
                       {'name': 'freshness-max-age', 'passed': True},
                       {'name': 'freshness-sequence', 'passed': True},
                       {'name': 'freshness-previous-digest', 'passed': True},
                       {'name': 'policy-ref', 'passed': True},
                       {'name': 'target-ref', 'passed': True},
                       {'name': 'decision-id', 'passed': True},
                       {'name': 'decision-hash', 'passed': True},
                       {'name': 'policy-hash', 'passed': True},
                       {'name': 'policy-generation', 'passed': True},
                       {'name': 'pod-uid', 'passed': True},
                       {'name': 'node-identity', 'passed': True},
                       {'name': 'agent-image-digest', 'passed': True},
                       {'name': 'observation-completeness', 'passed': True},
                       {'name': 'monitor-heartbeat-fresh', 'passed': True},
                       {'name': 'monitor-epoch-present', 'passed': True},
                       {'name': 'hook-set-digest-present', 'passed': True},
                       {'name': 'authorization-state-present', 'passed': True},
                       {'name': 'authorization-currency', 'passed': True}],
            'authorized_and_compliant': True}}

NAME = REPORT["metadata"]["name"]
NODE = REPORT["spec"]["nodeName"]
UID = REPORT["status"]["podUID"]
SLOT = dict(series="E4", slot="synthetic", attempt="test", namespace=POLICY["metadata"]["namespace"],
            names={NAME: NODE}, pods=1)


class TestVerification(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        (self.folder/"slot.json").write_text(json.dumps(SLOT), encoding="utf-8")
        self.creation = dict(kind="created", name=NAME, uid=UID)
        self.policy = dict(kind="policy", obj=deepcopy(POLICY))
        self.watch = dict(kind="report", mono_ns=123, obj=deepcopy(REPORT), event="MODIFIED")
        self.receipt = dict(deepcopy(RECEIPT), kind="verdict", name=NAME, received=123)
        self.snapshot = dict(kind="report_snapshot", obj=deepcopy(REPORT))
        self.events = [dict(kind="pilot", slot="synthetic", attempt="test", clock="CLOCK_MONOTONIC"),
                       self.creation, self.policy, self.watch, self.receipt, self.snapshot,
                       dict(kind="snapshot", signed=1), dict(kind="closed", verdicts=1)]
        self.project = Mock(return_value=(500_000, 900_000))

    def verify(self, **kw):
        raw = "".join(json.dumps(e) + "\n" for e in self.events)
        (self.folder/"pilot.jsonl").write_text(raw, encoding="utf-8")
        return v.verify(self.folder, boot_id="worker-boot", project=self.project, **kw)

    def test_public_signature_and_join(self):
        result = self.verify()
        self.project.assert_called_once_with(1797502670, 123, UID)
        record, = result["reports"]
        expected = hashlib.sha256(json.dumps(REPORT).encode()).hexdigest()
        self.assertEqual(result["evidence"], [dict(uid=UID, sha256=expected)])
        self.assertEqual(record["signed_ns"], [500_000, 900_000])
        self.assertEqual(record["verdict"], RECEIPT["result"])
        self.assertEqual(result["counts"]["valid"], 1)
        self.assertEqual(result["counts"]["signature_verified"], 1)
        origin = dict(attempt="test", node=NODE, boot_id="worker-boot",
                      watch_complete=True, watch_ns=[1, 2_000_000])
        joined = overlap.report_coverage(dict(origin, **result), [1, 2_000_000], [400_000, 900_000], {UID})
        self.assertEqual(joined, ({UID}, set(), {UID}, set(), []))
        self.assertEqual(result["audit"][0]["line"], 4)

    def test_unbound_report_only_counts_as_rejection(self):
        self.policy["obj"]["spec"].update(binding={},derivation={})
        self.receipt["rc"]=1
        r=self.receipt["result"]
        r["valid"]=False
        r["checks"]=[c for c in r["checks"] if c["name"] not in ("node-identity","pod-uid")]
        for c in r["checks"]:
            if c["name"] in ("policy-hash","decision-hash","decision-id"):c["passed"]=False
        result=self.verify()
        self.assertEqual(result["counts"]["unbound_revisions"],1)
        self.assertEqual(result["counts"]["valid"],0)
        self.assertTrue(result["reports"][0]["unbound_rejection"])
        self.assertFalse(overlap.check_verdict(r,unbound_rejection=True))
        with self.assertRaises(ValueError):overlap.check_verdict(r)
        self.project.assert_not_called()
        r["valid"]=True
        with self.assertRaises(ValueError):overlap.check_verdict(r,unbound_rejection=True)
        with self.assertRaises(ValueError):self.verify()

    def test_negative_verdict_preserved(self):
        self.policy["obj"]["spec"]["derivation"]["policyHash"] = "0"*64
        self.receipt["rc"] = 1
        self.receipt["result"]["valid"] = False
        for c in self.receipt["result"]["checks"]:
            if c["name"] == "policy-hash":
                c["passed"] = False
        result = self.verify()
        self.assertEqual(result["audit"][0]["rejected_by"], ["policy-hash"])
        self.assertEqual(result["counts"]["positive"], 0)
        self.assertEqual(result["counts"]["rejected"], 1)
        self.assertEqual(result["counts"]["signature_verified"], 1)
        self.assertNotIn("signed_ns", result["reports"][0])
        self.assertFalse(overlap.check_verdict(result["reports"][0]["verdict"]))
        self.project.assert_not_called()

    def test_signature_tamper(self):
        for event in (self.watch, self.snapshot):
            event["obj"]["status"]["behavior"]["fileOpenAllowed"] += 1
        with self.assertRaisesRegex(ValueError, "disagreement"):
            self.verify()
        self.receipt["result"]["valid"] = False
        self.receipt["rc"] = 1
        self.receipt["result"]["checks"][2]["passed"] = False
        result = self.verify()
        self.assertEqual(result["counts"]["signature_verified"], 0)
        self.assertEqual(result["audit"][0]["rejected_by"], ["signature"])
        self.project.assert_not_called()

    def test_manifest_empty(self):
        self.events = [self.events[0], self.creation, dict(kind="snapshot", signed=0),
                       dict(kind="closed", verdicts=0)]
        result = self.verify()
        self.assertEqual(result["reports"], [])
        self.assertEqual(result["evidence"], [])
        self.project.assert_not_called()

    def test_revision_and_receipt_completeness(self):
        for event in (self.creation, self.watch, self.receipt, self.policy, self.snapshot,
                      self.events[-1], self.events[-2]):
            pos = self.events.index(event)
            self.events.pop(pos)
            with self.assertRaises(ValueError):
                self.verify()
            self.events.insert(pos, event)
        self.events.insert(5, self.receipt)
        with self.assertRaisesRegex(ValueError, "duplicate verdict"):
            self.verify()

    def test_duplicates(self):
        self.events.insert(4, dict(self.watch, mono_ns=124))
        result = self.verify()
        self.assertEqual(result["counts"]["duplicates"], 1)
        self.assertEqual(len(result["reports"]), 1)
        other = deepcopy(self.watch)
        other["obj"]["status"]["behavior"]["fileOpenAllowed"] = 20
        self.events.insert(4, other)
        with self.assertRaisesRegex(ValueError, "conflicting report"):
            self.verify()

    def test_binding_and_snapshot(self):
        self.creation["uid"] = "different"
        with self.assertRaisesRegex(ValueError, "policy outside"):
            self.verify()
        self.creation["uid"] = UID
        self.snapshot["obj"]["metadata"]["resourceVersion"] = "new"
        with self.assertRaisesRegex(ValueError, "snapshot"):
            self.verify()

    def test_wrong_parameters(self):
        for k, value in (("options", []), ("received", 124), ("policy_rv", "unknown"), ("rc", 1)):
            original = self.receipt[k]
            self.receipt[k] = value
            with self.assertRaises(ValueError):
                self.verify()
            self.receipt[k] = original
        path = self.folder/"pins.json"
        path.write_text(json.dumps({NODE: "a"*64}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "enrollment"):
            self.verify(pins_path=path)
        self.receipt["result"]["checks"][0]["passed"] = 1
        with self.assertRaisesRegex(ValueError, "disagreement"):
            self.verify()

    def test_bad_projection(self):
        for pair in ((5, 4), (True, 6), (-1, 1), (2, 7.5)):
            self.project.return_value = pair
            with self.assertRaises(ValueError):
                self.verify()

    def test_age_profile(self):
        p, facts = v.signature(REPORT, v.PINS[NODE])
        self.assertEqual(p["behavior"]["device_access_denied"], 0)
        policy = v.policy_fields(POLICY)
        for age in (44, 45, 46):
            result = v.appraise(REPORT, p, facts, policy, p["issued_at"] + age)
            self.assertEqual(result["checks"]["freshness-max-age"], age <= 45)
            # The signed authorization sync preceded issuance by one second.
            self.assertEqual(result["checks"]["authorization-currency"], age <= 44)
            self.assertEqual(result["valid"], age == 44)

    def test_cross_attempt_and_e1(self):
        self.events[0]["attempt"] = "elsewhere"
        with self.assertRaisesRegex(ValueError, "attempt"):
            self.verify()
        (self.folder/"slot.json").write_text(json.dumps(dict(SLOT, series="E1")), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "only E4"):
            self.verify()

    def test_exact_bytes(self):
        obj = '{"a":   1, "b":"é"}'
        raw = (' {"outer":{"obj":1}, "obj" : ' + obj + ', "x":true}').encode()
        self.assertEqual(v.archived_digest(raw), hashlib.sha256(obj.encode()).hexdigest())
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            json.loads('{"x":1,"x":2}', object_pairs_hook=v.unique)


if __name__ == "__main__":
    unittest.main()
