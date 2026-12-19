"""Only an excluded acquisition may be reconciled in a later reservation."""
import json
from pathlib import Path
import tempfile
import unittest

from bundle import release_record


class DelayedRelease(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        one = root/'sessions'/'20261219T000055Z-solo'
        two = root/'sessions'/'20261219T003447Z-solo'
        self.attempt = one/'attempts'/'sample'
        receipt = root/'receipts'/'sample'
        self.scan = two/'recheck-sample'/'cleanup-lists-0.json'
        self.file = self.attempt/'recovered.json'
        for f in [self.attempt, receipt, self.scan.parent]:
            f.mkdir(parents=True)
        for p, obj in [(one/'power.jsonl', dict(utc=5)), (two/'power.jsonl', dict(utc=8)),
                       (two/'calibrated.json', dict(utc=10)), (self.attempt/'result.json', dict(status='invalid')),
                       (self.attempt/'slot.json', dict(namespace='test')), (receipt/'receipt.json', dict(uid='U')),
                       (receipt/'exclusion.json', dict(classification='technical'))]:
            p.write_text(json.dumps(obj),encoding='utf8')
        resources = {}
        for k in ('pods','runtimesecuritypolicies','aiplacementdecisions','runtimeplacementevidences'):
            scope = 'aiops-system' if k=='runtimeplacementevidences' else 'test'
            resources[k] = dict(rv='7', metadata=dict(resourceVersion='7'), matches=[],
                                path=f'/api/v1/namespaces/{scope}/{k}')
        self.proof = dict(uid='U', attempt='sample', original_release_unobserved=True,
                          namespace='test', session=two.name, verified_absent=True, utc=9, resources=resources)
        self.persist()

    def persist(self):
        self.file.write_text(json.dumps(self.proof),encoding='utf8')
        self.scan.write_text(json.dumps(dict(resources=self.proof['resources'])),encoding='utf8')

    def test_excluded(self):
        self.assertEqual(release_record(self.attempt), self.proof)

    def test_no_retroactive_qualification(self):
        (self.attempt/'result.json').write_text('{"status":"ok"}',encoding='utf8')
        with self.assertRaises(ValueError):
            release_record(self.attempt)

    def test_identity(self):
        self.proof['uid'] = 'another'
        self.persist()
        with self.assertRaises(ValueError):
            release_record(self.attempt)

    def test_before_reopening(self):
        self.proof['utc'] = 7
        self.persist()
        with self.assertRaises(ValueError):
            release_record(self.attempt)

    def test_residual_match(self):
        self.proof['resources']['runtimeplacementevidences']['matches'] = ['report']
        self.persist()
        with self.assertRaises(ValueError):
            release_record(self.attempt)

    def test_missing_collection(self):
        del self.proof['resources']['pods']
        self.persist()
        with self.assertRaises(ValueError):
            release_record(self.attempt)

    def test_two_releases(self):
        (self.attempt/'release.json').write_text('{}',encoding='utf8')
        with self.assertRaises(ValueError):
            release_record(self.attempt)
