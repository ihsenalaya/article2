#!/usr/bin/env python3
"""Verify E9 decisions with an ephemeral Ed25519 key. No lab file is opened."""
import json
import os
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import mock_open, patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import decisions as d


class IssuerTests(unittest.TestCase):
    def setUp(self):
        private = Ed25519PrivateKey.generate()
        self.public = private.public_key()
        raw = serialization.Encoding.Raw
        self.key = dict(
            PRIVATE_KEY_HEX=private.private_bytes(raw, serialization.PrivateFormat.Raw,
                                                  serialization.NoEncryption()).hex(),
            PUBLIC_KEY_HEX=self.public.public_bytes(raw, serialization.PublicFormat.Raw).hex(),
        )
        self.uid = "695b6b68-4308-4e8c-89e9-b93b76a7efeb"

    def make(self, version=1, rules=10, name="e9-slot01-p01", permissions=0o600):
        stream = mock_open(read_data=json.dumps(self.key).encode())
        with patch.object(d.Path, "open", stream), patch.object(
            d.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | permissions)
        ):
            return d.issue("run-e9-slot01", name, self.uid, "runtimeguard-worker-a",
                           version, rules, "test.keys.json")

    def load(self, manifest):
        token = manifest["metadata"]["annotations"]["ai.sovereign.io/placement-token"]
        record = json.loads(token)
        body = token.removeprefix('{"payload":').rsplit(',"signature":', 1)[0].encode("ascii")
        self.assertEqual(json.loads(body), record["payload"])
        self.public.verify(bytes.fromhex(record["signature"]), body)
        return record["payload"]

    def test_exact_cardinality_and_binding(self):
        for n in (10, 100, 1000):
            manifest = self.make(rules=n)
            self.assertEqual(manifest["kind"], "AIPlacementDecision")
            self.assertEqual(manifest["spec"]["targetRef"], dict(name="e9-slot01-p01",
                                                                  namespace="run-e9-slot01"))
            self.assertNotIn(self.key["PRIVATE_KEY_HEX"], json.dumps(manifest))
            payload = self.load(manifest)
            self.assertEqual(payload["decision_id"], "run-e9-slot01/e9-slot01-p01")
            self.assertEqual(payload["pod_uid"], self.uid)
            self.assertEqual(payload["node_identity"], "runtimeguard-worker-a")
            self.assertEqual(payload["runtime_class"], "rgstartup")
            self.assertEqual(payload["image_digest"], d.IMAGE)
            self.assertEqual(payload["issued_at"], int(payload["decision_nonce"]) // 10**9)
            self.assertEqual(payload["expires_at"] - payload["issued_at"], 1800)
            self.assertEqual(list(payload), [
                "decision_id", "decision_version", "decision_epoch", "decision_nonce",
                "pod_uid", "pod_spec_hash", "image_digest", "model_digest", "node_identity",
                "runtime_class", "evidence_hash", "policy_hash", "issued_at", "expires_at",
                "exec_policy_request", "file_policy_request", "network_policy_request",
            ])
            x, f = payload["exec_policy_request"], payload["file_policy_request"]
            self.assertEqual(x["enforcement_mode"], "enforce")
            self.assertEqual(x["default_action"], "deny")
            self.assertEqual(f["default_action"], "allow")
            self.assertEqual(payload["network_policy_request"], {"default_action": "deny"})
            programs, files = x["allowed_exec_paths"], f["allowed_file_paths"]
            self.assertEqual(len(files), n // 2)
            self.assertEqual(len(programs), n // 2)
            self.assertEqual(len(set(programs + files)), n)
            self.assertIn("/var/tmp/rg-e9/bin/generator", programs)
            self.assertTrue({"/dev/null", "/etc/hostname", "/data/seconds.jsonl"} <= set(files))

    def test_patch_same_identity_one_changed_path(self):
        first, later = self.make(), self.make(version=2)
        self.assertEqual(first["metadata"]["name"], later["metadata"]["name"])
        self.assertEqual(first["spec"], later["spec"])
        self.assertNotEqual(first["metadata"]["name"], self.make(name="e9-slot01-p02")["metadata"]["name"])
        p, q = self.load(first), self.load(later)
        self.assertEqual(p["decision_id"], q["decision_id"])
        self.assertEqual(q["decision_version"], 2)
        self.assertEqual(p["file_policy_request"], q["file_policy_request"])
        xs = lambda item: set(item["exec_policy_request"]["allowed_exec_paths"])
        self.assertEqual(len(xs(p) ^ xs(q)), 2)
        self.assertIn(d.GENERATOR, xs(p) & xs(q))

    def test_invalid_args(self):
        for args in [dict(version=0), dict(version=2**63), dict(rules=100.0), dict(rules=9),
                     dict(name=""), dict(name="bad-name!"), dict(name="a" * 64)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.make(**args)

    def test_inconsistent_key(self):
        self.key["PUBLIC_KEY_HEX"] = "00"*32
        with self.assertRaises(InvalidSignature):
            self.make()
        self.key["PRIVATE_KEY_HEX"] = "invalid"
        with self.assertRaisesRegex(ValueError, "invalid scheduler key record"):
            self.make()

    def test_wrong_permissions(self):
        posix = SimpleNamespace(name="posix", fstat=os.fstat)
        with patch.object(d, "os", posix), self.assertRaises(PermissionError):
            self.make(permissions=0o644)


if __name__ == "__main__":
    unittest.main()
