"""Positive public-record replay only. No cluster, key generation or workload."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tarfile
import unittest

from report_check import verify_report


CAMPAIGN = Path(__file__).resolve().parents[3]
QCPU = CAMPAIGN / "qcpu/cloud/records/run-02"
LEGACY = CAMPAIGN / "experiments/LEGACY/LEGACY-R1-20261218"
PILOT = LEGACY / "sessions/20261218T231011Z-solo/pilot-LEGACY-E4-N100-01-4b27b8e85839/raw.tar.gz"
# SHA-256 over unmodified public files at faf5886d3.
SHA = {
    "runtimeguard-worker-a": {
        "public.hex": "476b819a55e4b05a783ad24c8db6e97afd82abf925775f4ea26aa065772284d0",
        "evidence.jsonl": "576f97bf335e0ebb0a205592092976f61abec5994264385855781e2e42cfa1ec",
        "pod.json": "c4643872986ad8d67767cedceecf6aca67c4e08bc62120fbcac30e2ee49ba9a9",
        "policy.jsonl": "e25965be3be96385af89f2bd335869e7b2cc13198d29948b7a8ff0ed2850b8a5",
    },
    "runtimeguard-worker-b": {
        "public.hex": "489acf34ceac9f6267dc1db0962c63eb0cb0648ad21bb686047db6953d872c38",
        "evidence.jsonl": "fac81e0a9f1530a46d0ba8ab30bb321accedd6fb6a1cd2e7ae7a51d3a21c58b7",
        "pod.json": "832a5de8b61ae985d9cd1b25c0a34b7be6351acd3b8ff3ea96fa4fed214aee8f",
        "policy.jsonl": "b1ddc1b0f7fa57ba06479b817c934c08c5b9d8fe8a5b1ad1c4cc3f9717aaea1d",
    },
}


class PublicReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = LEGACY / "legacy_verify.py"
        if hashlib.sha256(source.read_bytes()).hexdigest() != (
                "6caac97a7e5d9afddfb941467df645710c25b0284f79f98fc28837b38fa810a7"):
            raise ValueError("unexpected LEGACY verifier source")
        spec = importlib.util.spec_from_file_location("legacy_reference", source)
        cls.reference = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.reference)

    def fixture(self, node, key):
        data = (QCPU / node / key).read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), SHA[node][key])
        return data

    def compare(self, obj, node, uid, policy, mode):
        pin = self.fixture(node, "public.hex").decode("ascii").strip()
        meta = policy["metadata"]
        self.assertEqual(uid, policy["spec"]["binding"]["podUID"])
        self.assertEqual(meta["generation"], policy["status"]["appliedPolicyGeneration"])
        result = verify_report(obj, pin, namespace=meta["namespace"], name=meta["name"],
                               uid=uid, node=node, generation=meta["generation"])
        payload, facts = self.reference.signature(obj, pin)
        self.assertEqual(result, json.loads(json.dumps(result, allow_nan=False)))
        self.assertEqual({k: result[k] for k in payload}, payload)
        self.assertEqual({k: result[k] for k in facts}, facts)
        for flag in ("valid", "signature", "digest_match", "ed25519", "monitor_match",
                     "target_match", "policy_match", "uid_match", "node_match",
                     "identity_match", "generation_match"):
            self.assertIs(result[flag], True, flag)
        self.assertEqual(result["mode"], mode)
        self.assertEqual(result["authorization_state"], "authorized")
        self.assertEqual(result["conformance"], "conform")
        self.assertEqual(result["observed_behavior"], {})
        self.assertEqual(len(result["behavior"]), 8)
        self.assertEqual(result["observations"], 0)
        self.assertEqual(result["drop_count"], 0)
        self.assertEqual(result["events_dropped_since_last_evidence"], 0)
        self.assertEqual(result["sequence"], 1)
        return result

    def qcpu(self, node, rv):
        pod = json.loads(self.fixture(node, "pod.json"))
        self.assertEqual(pod["node"], node)
        policies = [r["object"] for r in map(json.loads, self.fixture(node, "policy.jsonl").splitlines())
                    if r.get("object", {}).get("status", {}).get("appliedPolicyGeneration") == 2]
        report, = [r["object"] for r in map(json.loads, self.fixture(node, "evidence.jsonl").splitlines())
                   if r.get("resource_version") == rv and r["type"] == "MODIFIED"]
        result = self.compare(report, node, pod["uid"], policies[-1], "real")
        self.assertEqual(result["resource_version"], rv)
        self.assertEqual(result["report_namespace"], "aiops-system")

    def test_worker_a(self):
        self.qcpu("runtimeguard-worker-a", "3432")

    def test_worker_b(self):
        self.qcpu("runtimeguard-worker-b", "3420")

    def test_legacy_sleep_pods(self):
        self.assertEqual(hashlib.sha256(PILOT.read_bytes()).hexdigest(),
                         "f385c98b8e08171e44525c515b024a27f1716655bb7ed6e0a274129366bf5c42")
        with tarfile.open(PILOT, "r:gz") as archive:
            rows = [json.loads(line) for line in archive.extractfile("pilot.jsonl")]
        created = {r["name"]: r["uid"] for r in rows if r["kind"] == "created"}
        policies = {r["obj"]["metadata"]["name"]: r["obj"] for r in rows if r["kind"] == "policy"}
        reports = [r["obj"] for r in rows if r["kind"] == "report_snapshot"]
        self.assertEqual(len(reports), 4)
        self.assertEqual({r["metadata"]["name"] for r in reports}, set(created))
        for report in reports:
            name = report["metadata"]["name"]
            with self.subTest(pod=name):
                self.compare(report, "runtimeguard-worker-a", created[name], policies[name], "simulated")


if __name__ == "__main__":
    unittest.main()
