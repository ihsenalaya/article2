"""Small offline fixtures. No cloud session, GPU, external processes or production data."""
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import r214_payload as payload
import r214_preflight as prep
import r214_stage as stage


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Payload(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.store, self.model = root/"image", root/"model"
        self.store.mkdir()
        self.model.mkdir()
        def blob(raw):
            (self.store/sha(raw)).write_bytes(raw)
            return dict(size=len(raw), digest="sha256:" + sha(raw))
        self.config = blob(b"config")
        layer = blob(b"x" * payload.LIMIT)
        self.layer = self.store/layer["digest"][7:]
        spec = payload.encode(dict(config=self.config, layers=[layer]))
        self.pin = sha(spec)
        (self.store/self.pin).write_bytes(spec)
        self.args = dict(image=self.pin, layers=1, compressed=payload.LIMIT, uid=os.geteuid())
        self.plan = dict(files=[])
        for n in range(4):
            path = self.model/f"part{n}.safetensors"
            data = bytes([n])*payload.LIMIT
            path.write_bytes(data)
            self.plan["files"].append(dict(name=path.name, size=len(data), sha256=sha(data)))
        (self.model/"config").write_bytes(b"data")
        self.plan["files"].append(dict(name="config", size=4,
                                       git_blob=hashlib.sha1(b"blob 4\0data").hexdigest()))
        self.status = dict(id=self.config["digest"], repoDigests=[
            "docker.io/vllm/vllm-openai@sha256:" + self.pin])

    def scan(self, prior=None, scope="one"):
        return payload.scan(self.store, self.model, self.plan, scope, prior, **self.args)

    def finish(self, result):
        return payload.finish(self.store, self.model, self.plan, "one", result, self.status, **self.args)

    def test_receipt_requires_measurement(self):
        with patch.object(payload, "measure", return_value=None):
            first = self.scan()
            second = self.scan(first)
            self.assertEqual(second["metrics"]["hits"], 0)
            self.assertEqual(second["metrics"]["files_hashed"], 6)
            self.assertFalse(second["measured"])
            image, inventory = self.finish(second)
            self.assertTrue(image["verified"])
            self.assertTrue(all(len(fields) == 4 for fields in inventory.values()))

    def test_measured_hits_and_new_scope(self):
        with patch.object(payload, "measure", return_value="1:"+"e"*64):
            first = self.scan()
            self.assertEqual(first["metrics"]["hits"], 0)
            second = self.scan(first)
            self.assertEqual(second["metrics"]["hits"], 5)
            self.assertEqual(second["metrics"]["bytes_reused"], 5*payload.LIMIT)
            self.assertEqual(second["metrics"]["files_hashed"], 1)
            self.assertEqual(self.scan(first, "different")["metrics"]["hits"], 0)
            self.finish(second)

    def test_changed_measurement_requires_hash(self):
        with patch.object(payload, "measure", return_value="1:"+"e"*64):
            first = self.scan()
        self.layer.write_bytes(b"z"*payload.LIMIT)
        with patch.object(payload, "measure", return_value="1:"+"a"*64), self.assertRaises(ValueError):
            self.scan(first)

    def test_small_metadata_is_always_checked(self):
        first = self.scan()
        (self.model/"config").write_bytes(b"bad!")
        with self.assertRaises(ValueError):
            self.scan(first)

    def test_inventory_and_links(self):
        extra = self.model/"unexpected"
        extra.touch()
        with self.assertRaises(ValueError):
            self.scan()
        extra.unlink()
        self.layer.unlink()
        self.layer.symlink_to(self.model/"config")
        with self.assertRaises(ValueError):
            self.scan()

    def test_changed_after_scan(self):
        first = self.scan()
        (self.model/"part1.safetensors").write_bytes(b"x"*payload.LIMIT)
        with self.assertRaises(ValueError):
            self.finish(first)

    def test_new_runtime_identity(self):
        first = self.scan()
        self.status["id"] = "other"
        with self.assertRaises(ValueError):
            self.finish(first)

    def test_guest_receipt_round_trip(self):
        import contextlib
        import io
        import json
        import sys
        import types
        cwd = self.store.parent
        module = types.SimpleNamespace(MODEL=self.model, F=cwd)
        source = cwd/"verified/H100-R3-20261217/inputs.json"
        source.parent.mkdir(parents=True)
        self.plan["revision"] = "fixture"
        source.write_bytes(payload.encode(dict(model=self.plan)))
        (cwd/"image-local.json").write_bytes(payload.encode(dict(status=self.status)))
        original_scan, original_finish = payload.scan, payload.finish
        def scan(store, model, plan, scope, prior):
            return original_scan(store, model, plan, scope, prior, **self.args)
        def finish(store, model, plan, scope, result, status):
            return original_finish(store, model, plan, scope, result, status, **self.args)
        def call(action, data):
            stdout = io.StringIO()
            with patch.object(sys, "argv", ["r214_payload.py", action]), \
                 patch.object(sys, "stdin", io.StringIO(json.dumps(data))), \
                 contextlib.redirect_stdout(stdout):
                payload.guest()
            return stdout.getvalue()
        actual = Path.stat
        def stat_for_test(path, *args, **kwargs):
            info = actual(path, *args, **kwargs)
            if path == cwd:
                return types.SimpleNamespace(st_uid=0, st_mode=info.st_mode)
            return info
        with contextlib.chdir(cwd), patch.dict(sys.modules, sample=module), \
             patch.object(sys, "path", list(sys.path)), patch.object(payload, "STORE", self.store), \
             patch.object(payload, "__file__", str(cwd/"r214_payload.py")), \
             patch.object(payload, "scan", scan), patch.object(payload, "finish", finish), \
             patch.object(os, "geteuid", return_value=0), \
             patch.object(Path, "stat", stat_for_test):
            scan_result = json.loads(call("scan", dict(scope="one", prior={})))
            call("finish", dict(scope="one", sha256=scan_result["sha256"]))
            self.assertTrue(json.loads((cwd/"verified-image").read_bytes())["verified"])
            self.assertEqual(len(json.loads((cwd/"model-stat").read_bytes())), 5)
            self.assertTrue((cwd/"verified-model").read_text().startswith("verified"))

    def test_bad_cache_is_not_an_authorization(self):
        path = self.store/"local"
        path.write_text("{")
        self.assertEqual(prep.read_prior(path), {})
        prep.remember(path, {"key":"local-only"})
        self.assertEqual(prep.read_prior(path), {"key":"local-only"})
        path.chmod(0o644)
        self.assertEqual(prep.read_prior(path), {})

    def test_two_independent_readers(self):
        barrier = threading.Barrier(2)
        original = payload.verify_file
        callers = set()
        def reader(*args):
            key = threading.get_ident()
            if key not in callers:
                callers.add(key)
                barrier.wait(timeout=2)
            return original(*args)
        with patch.object(payload, "verify_file", side_effect=reader):
            self.scan()
        self.assertEqual(len(callers), 2)


class Schedule(unittest.TestCase):
    def simulate(self, fail=None):
        trace = self.trace = []
        started = threading.Event()
        release = threading.Event()
        def scan(c, key):
            started.set()
            if not release.wait(2):
                raise AssertionError("no diagnostic overlap")
            if fail == "scan":
                raise ValueError("invalid digest")
            return dict(sha256="b"*64, receipt=dict(measured={}), metrics={})
        def step(name):
            self.assertTrue(started.wait(2))
            trace.append(name)
            if name == "withhold":
                release.set()
            if name == fail:
                raise ValueError("stage failure")
        owner = SimpleNamespace(guard=lambda stage: None, step=step)
        c = SimpleNamespace(s=Path("ctrl"), d=Path("current"),
                            note=lambda *a, **k:None, write=lambda *a:trace.append("joined"),
                            local=lambda path:{})
        with patch.object(prep, "scope", return_value="key"), patch.object(prep, "scan", scan):
            try:
                prep.prepare(c, None, owner, margin=lambda *a:None, clocks=lambda *a:None,
                             diagnostics=lambda *a:trace.append("diagnostics"),
                             check_controller=lambda *a:trace.append("profile"))
            finally:
                release.set()

    def test_switch_waits_for_scan_and_profile(self):
        self.simulate()
        self.assertEqual(self.trace, ["opened", "identify", "grant", "withhold", "joined",
                                      "cache", "profile", "diagnostics", "switch", "profile"])

    def test_failure_never_admits(self):
        for stage_name in ("scan", "cache", "identify", "withhold"):
            with self.subTest(stage=stage_name), self.assertRaises(ValueError):
                self.simulate(stage_name)
            self.assertNotIn("switch", self.trace)

    def test_sealed_controller_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/"assets.tar").touch()
            with self.assertRaisesRegex(ValueError, "sealed"):
                stage.install(Path(tmp))

    def test_series_integration(self):
        original = (stage.HERE/"series_p7.py").read_text()
        updated = stage.series(original)
        self.assertIn("from r214_preflight import prepare", updated)
        self.assertEqual(original.split('keep(d/"signer-public-check"')[1],
                         updated.split('keep(d/"signer-public-check"')[1])
        with self.assertRaises(ValueError):
            stage.series(original.replace('owner.step(stage)', 'pass'))


if __name__ == "__main__":
    unittest.main()
