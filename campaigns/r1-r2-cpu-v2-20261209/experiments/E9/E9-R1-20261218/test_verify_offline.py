"""Offline controls. The signed fixture is public T revision 413161 from pilot-cal-c0b75dab80ed."""
import copy
import sqlite3
import unittest
import verify_offline as v


REPORT = {'apiVersion': 'aiops.imperium.io/v1alpha1',
 'kind': 'RuntimePlacementEvidence',
 'metadata': {'creationTimestamp': '2026-12-18T14:47:51Z',
              'generation': 1,
              'name': 'rgs-e9-c0b75dab80ed-000',
              'namespace': 'aiops-system',
              'resourceVersion': '413161',
              'uid': 'ebbe3f04-40e1-4988-ad15-0cf3864a7cb4'},
 'spec': {'nodeName': 'runtimeguard-worker-a',
          'policyRef': {'name': 'rgs-e9-c0b75dab80ed-000', 'namespace': 'run-rgs-e9-c0b75dab80ed'},
          'targetRef': {'name': 'rgs-e9-c0b75dab80ed-000', 'namespace': 'run-rgs-e9-c0b75dab80ed'}},
 'status': {'agentIntegrity': {'digestVerified': True,
                               'imageDigest': 'localhost/runtimeguard-r-agent@sha256:9cf2c87030b98cdbe361b6953d7c52334b4eca14ef3176a9a9c42cad77a684eb'},
            'authorizationState': 'authorized',
            'behavior': {'deviceAccessAllowed': 1, 'execAllowed': 1, 'fileOpenAllowed': 37579},
            'cgroupID': '8307',
            'conformance': 'conform',
            'decisionHash': '61a4307341f4b9056e2bbe39919415075032fb6ecafb28d58e90e37cd0832121',
            'decisionID': 'run-rgs-e9-c0b75dab80ed/rgs-e9-c0b75dab80ed-000',
            'evidenceMode': 'real',
            'evidenceSequence': 1,
            'hookSetDigest': '841926ac0014820a5c806d8407d60550e12d6f0dec3125a77cfcbe85d9ba8e26',
            'lastAuthorizationSync': '2026-12-18T14:47:50Z',
            'lastHeartbeat': '2026-12-18T14:47:51Z',
            'monitorEpoch': 'e21f4fdd0152bcebb2a0f08f927eb81c',
            'monitorID': 'agent-runtimeguard-worker-a',
            'podUID': '898b95d3-0845-4dba-ab84-03f6354fb1be',
            'policyGeneration': 2,
            'policyHash': 'bba9c5727e621518031d797e7bcc110755bc44144715339d3fa2bf813b503428',
            'signature': {'algorithm': 'ed25519',
                          'expiresAt': '2026-12-18T14:57:51Z',
                          'issuedAt': '2026-12-18T14:47:51Z',
                          'keyIdentifier': 'agent-runtimeguard-worker-a',
                          'payloadDigest': '234dc1f49526211b06bd799fe8e709bfccb3acf998963badc0b2e2726298b67b',
                          'signature': 'c6ad1cbe7476db7d5a23aad0a048026f518ab1d0f6b7dcd3ef6d34993d02aff16bf8c1a422afa3d738da63f41c05537896b0dca40de899a6b20b204ce28f190f'}}}


class TestReplay(unittest.TestCase):
    def setUp(self):
        self.pin = v.PINS["runtimeguard-worker-a"]
        self.p, self.audit = v.signature(REPORT, self.pin)
        self.policy = dict(name=self.p["policy_ref_name"], namespace=self.p["policy_ref_namespace"],
                           target=REPORT["spec"]["targetRef"], generation=self.p["policy_generation"],
                           expected=self.p["agent_image_digest"],
                           binding=dict(nodeIdentity=self.p["node_name"], decisionID=self.p["decision_id"],
                                        podUID=self.p["pod_uid"]),
                           derivation=dict(policyHash=self.p["policy_hash"], decisionHash=self.p["decision_hash"]))

    def test_external_signature_and_omissions(self):
        self.assertTrue(self.audit["ed25519"] and self.audit["digest_match"])
        self.assertEqual(self.p["behavior"]["device_access_denied"], 0)
        self.assertNotIn("previous_evidence_digest", self.p)
        self.assertNotIn("revoked_at_unix", self.p)
        other = v.signature(REPORT, v.PINS["runtimeguard-worker-b"])[1]
        self.assertTrue(other["digest_match"])
        self.assertFalse(other["ed25519"])

    def test_altered_counter_and_digest(self):
        obj = copy.deepcopy(REPORT)
        obj["status"]["behavior"]["fileOpenAllowed"] -= 1
        self.assertFalse(v.signature(obj, self.pin)[1]["digest_match"])
        obj["status"]["signature"]["payloadDigest"] = v.signature(obj, self.pin)[1]["payload_digest"]
        audit = v.signature(obj, self.pin)[1]
        self.assertTrue(audit["digest_match"])
        self.assertFalse(audit["ed25519"])

    def test_receipt_rejection_is_replayed_without_repair(self):
        self.policy["derivation"] = dict(policyHash="a" * 64, decisionHash="b" * 64)
        now = self.p["issued_at"]
        result = v.appraise(REPORT, self.p, self.audit, self.policy, now)
        self.assertFalse(result["valid"])
        self.assertEqual(23, len(result["checks"]))
        result["checks"] = [dict(name=k, passed=p) for k, p in result["checks"].items()]
        options = ["--max-age", "45s", "--max-authorization-age", "45s", "--evidence-file", "evidence.json",
                   "--policy-file", "policy.json", "--public-key-hex", self.pin, "--now-unix", str(now)]
        row = dict(now=now * 10**9, rc=1, options=options, received=11, result=result)

        def compare():
            return v.compare(row, REPORT, self.p, self.audit, self.policy, self.pin, 11)
        self.assertEqual(compare()["disagreements"], [])
        self.assertEqual(compare()["rejected_by"], ["decision-hash", "policy-hash"])
        row["result"]["valid"] = True
        row["options"][-1] = "0"
        self.assertEqual(compare()["disagreements"], ["valid", "options"])

    def test_hash_pair_requires_same_uid_and_both_hashes(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE policy(name,rv,line,data)")
        original = copy.deepcopy(self.policy)
        for i in range(1, 5):
            candidate = copy.deepcopy(original)
            candidate["generation"] = i + 2
            if i == 1:
                candidate["binding"]["podUID"] = "other"
            if i == 2:
                candidate["derivation"]["policyHash"] = "a" * 64
            db.execute("INSERT INTO policy VALUES(?,?,?,?)", (candidate["name"], str(i), i, v.canonical(candidate)))
            diagnostic = v.hash_pair(db, self.p, 2)
            self.assertEqual(diagnostic["hash_pair"], ["no_match", "no_match", "other_generation", "ambiguous"][i-1])
        self.assertFalse(diagnostic["matches"][0]["seen_before_report"])

    def test_age_boundary(self):
        for age in (44, 45, 46):
            result = v.appraise(REPORT, self.p, self.audit, self.policy, self.p["issued_at"] + age)
            self.assertEqual(result["checks"]["freshness-max-age"], age <= 45)
            # Authorization was last confirmed one second before this T was issued.
            self.assertEqual(result["checks"]["authorization-currency"], age <= 44)
            self.assertEqual(result["valid"], age == 44)


if __name__ == "__main__":
    unittest.main()
