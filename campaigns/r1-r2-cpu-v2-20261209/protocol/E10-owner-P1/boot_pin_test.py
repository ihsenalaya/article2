"""Filesystem replay only. All synthetic anchors are non-secret fixture strings."""
import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import boot_pin as p
import rollout_p2 as r
import rollout_test as fixtures

RULE = (b"d /run/rg-h0-agent 0700 root root -\n"
        b"C /run/rg-h0-agent/decision.pub 0600 root root - /var/lib/runtimeguard-h0/act3/decision.pub\n"
        b"d /run/rg-h0 0700 root root -\n")
A3, N10, P2, OTHER = (c * 64 for c in (b"7", b"b", b"d", b"9"))


class PinTest(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        cwd = Path.cwd()
        self.addCleanup(os.chdir, cwd)
        os.chdir(self.root)
        self.host = p.Host(self.root, os.getuid())
        pins = patch.multiple(p, A3_SHA=p.sha(A3), N10_SHA=p.sha(N10))
        pins.start()
        self.addCleanup(pins.stop)
        self.config = self.put(p.CONFIGS[0], RULE, 0o644)
        self.source = self.put(p.SOURCE, A3)
        self.pin = self.put(p.PIN, A3)

    def put(self, name, data, mode=0o600):
        path = self.host.path(name)
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def test_observe_then_fail_closed(self):
        for path in (self.pin, self.source):
            path.chmod(0o644)
            rows = self.host.observe()
            expected = next(row for row in rows if row["path"] == "/" + str(path.relative_to(self.root)))
            self.assertEqual(expected["sha256"], p.sha(A3))
            self.assertEqual(expected["mode"], 0o644)
            with self.assertRaises(RuntimeError):
                self.host.inspect(N10)
            path.chmod(0o600)
        self.pin.unlink()
        self.assertEqual(self.host.observe()[0]["status"], "missing")
        with self.assertRaises(FileNotFoundError):
            self.host.inspect(N10)

    def test_observation_blocks_unsafe_reads(self):
        self.pin.unlink()
        for kind in ("link", "fifo", "dir", "big", "writable", "alias"):
            if kind == "link":
                self.pin.symlink_to(self.source)
            elif kind == "fifo":
                os.mkfifo(self.pin, 0o600)
            elif kind == "dir":
                self.pin.mkdir()
            elif kind == "big":
                self.put(p.PIN, b"x" * 1025)
            elif kind == "writable":
                self.put(p.PIN, A3, 0o622)
            else:
                os.link(self.source, self.pin)
            row = self.host.observe()[0]
            self.assertEqual(row["status"], "unreadable")
            self.assertNotIn("sha256", row)
            if kind == "dir":
                self.pin.rmdir()
            else:
                self.pin.unlink()
        with self.assertRaises(RuntimeError):
            self.host.read(Path("/unlisted"))

    def test_observation_before_rejected_inspection(self):
        self.pin.write_bytes(OTHER)
        def fake_read(name):
            return {"env.json": {"H0_SESSION": self.root.name}, "prior-config.json": {},
                    "images.json": {}, "owner-crd.json": {}}[name]
        evidence = fixtures.schema()
        r.props(evidence["spec"])["status"]["properties"].update(
            trustBinding={"type": "string"}, lossUnknown={"type": "boolean"})
        with patch.multiple(r, boot=lambda: "test-boot", boot_policy=lambda: self.host,
                            hardware=Mock(), idle=Mock(), read=fake_read, kub=Mock(return_value=r.wire(evidence)),
                            entry=Mock(return_value=P2.decode()), get=Mock(),
                            profiles=Mock(return_value={"base": {r.CA: {"publicKeyHex": N10.decode()}}})):
            with self.assertRaisesRegex(RuntimeError, "foreign boot anchor"):
                r.prepare()
        report = r.read("boot-pin.observed.json")
        self.assertEqual(report["files"][0]["sha256"], p.sha(OTHER))
        self.assertEqual(report["files"][1]["sha256"], p.sha(A3))
        self.assertEqual(report["files"][2]["sha256"], p.sha(RULE))
        self.assertEqual(len(report["files"]), 6)
        for data in (OTHER, A3, N10, RULE):
            self.assertNotIn(data, r.wire(report))
        self.assertFalse(Path("boot-pin.before.json").exists())
        self.assertFalse(Path("rollout.json").exists())
        self.assertEqual(self.pin.read_bytes(), OTHER)

    def test_digest_loader(self):
        self.assertEqual(p.sha(RULE), p.RULE_SHA)
        self.assertEqual(r.boot_policy().root, Path("/"))

    def test_provenance(self):
        before = self.host.inspect(N10)
        self.assertEqual(before["source"], "h0-a3-tmpfiles")
        self.assertEqual(before["origin"]["sha256"], p.sha(A3))
        self.assertNotIn(A3, r.wire(before))
        self.assertEqual(self.host.reconcile(before, N10, r.atomic)["source"], "n10")
        self.assertEqual(self.pin.read_bytes(), N10)
        self.host.select(N10, P2, P2, r.atomic)
        self.assertEqual(self.pin.read_bytes(), P2)
        self.host.select(N10, P2, N10, r.atomic)
        self.assertEqual(self.pin.read_bytes(), N10)
        self.assertEqual(self.source.read_bytes(), A3)
        self.assertEqual(self.config.read_bytes(), RULE)

    def test_reentry_after_atomic_write(self):
        previous = self.host.inspect(N10)
        r.atomic(self.pin, N10)
        writer = Mock()
        self.host.reconcile(previous, N10, writer)
        self.host.reconcile(self.host.inspect(N10), N10, writer)
        writer.assert_not_called()

    def test_already_correct_boot(self):
        r.atomic(self.pin, N10)
        self.config.unlink()
        self.source.unlink()
        self.assertEqual(self.host.inspect(N10)["source"], "n10")

    def test_changed_boot_inode(self):
        previous = self.host.inspect(N10)
        r.atomic(self.pin, A3)
        with self.assertRaises(RuntimeError):
            self.host.reconcile(previous, N10, r.atomic)
        self.assertEqual(self.pin.read_bytes(), A3)

    def test_ineffective_write(self):
        previous = self.host.inspect(N10)
        with self.assertRaises(RuntimeError):
            self.host.reconcile(previous, N10, lambda *_: None)

    def test_unexpected_anchor(self):
        for raw in (A3+b"\n", P2, OTHER, b"", A3.upper()+b"a"):
            with self.subTest(length=len(raw)):
                self.pin.write_bytes(raw)
                with self.assertRaises(RuntimeError):
                    self.host.inspect(N10)
        self.pin.write_bytes(A3)
        with self.assertRaises(RuntimeError):
            self.host.inspect(OTHER)

    def test_no_a3_after_boot(self):
        with self.assertRaises(RuntimeError):
            self.host.select(N10, P2, P2, r.atomic)
        r.atomic(self.pin, N10)
        with self.assertRaises(RuntimeError):
            self.host.select(N10, A3, A3, r.atomic)
        self.assertEqual(self.pin.read_bytes(), N10)

    def test_files_are_independently_pinned(self):
        for path in (self.config, self.source, self.pin):
            original = path.read_bytes()
            path.write_bytes(OTHER)
            with self.assertRaises(RuntimeError):
                self.host.inspect(N10)
            path.write_bytes(original)

    def test_foreign_file_owner(self):
        with self.assertRaises(RuntimeError):
            p.Host(self.root, os.getuid()+1).inspect(N10)

    def test_insecure_modes(self):
        for path in (self.config, self.source, self.pin, self.pin.parent, self.source.parent):
            old = path.stat().st_mode
            path.chmod(old | 0o022)
            with self.assertRaises(RuntimeError):
                self.host.inspect(N10)
            path.chmod(old)

    def test_no_aliases_or_missing_files(self):
        for path in (self.config, self.source, self.pin):
            alt = path.with_suffix(".alternate")
            path.rename(alt)
            with self.assertRaises((RuntimeError, FileNotFoundError)):
                self.host.inspect(N10)
            path.symlink_to(alt)
            with self.assertRaises(RuntimeError):
                self.host.inspect(N10)
            path.unlink()
            os.link(alt, path)
            with self.assertRaises(RuntimeError):
                self.host.inspect(N10)
            alt.unlink()

    def test_ambiguous_config(self):
        extra = self.put(p.CONFIGS[3], RULE)
        with self.assertRaises(RuntimeError):
            self.host.inspect(N10)
        self.config.unlink()
        self.assertEqual(self.host.inspect(N10)["rule"]["path"], str(p.CONFIGS[3]))
        extra.unlink()
        self.put(p.CONFIGS[1], RULE)
        with self.assertRaises(RuntimeError):
            self.host.inspect(N10)

    def fixture(self):
        args = fixtures.data()
        args[2]["H0_SESSION"] = "e10p2-" + "0"*14
        states = r.profiles(*args)
        snap = dict(boot="boot", session=args[2]["H0_SESSION"], observed=self.host.inspect(N10))
        record = dict(boot="boot", states=states, before=args[0], boot_pin=snap)
        r.atomic(Path("boot-pin.before.json"), r.wire(snap))
        self.live = copy.deepcopy(args[0])
        fake = patch.multiple(r, boot=lambda: "boot", boot_policy=lambda: self.host, idle=Mock(),
                              PIN=self.pin, get=lambda k: self.live[k])
        fake.start()
        self.addCleanup(fake.stop)
        return record

    def test_rollout(self):
        record = self.fixture()
        r.reconcile(record)
        self.assertEqual(self.pin.read_bytes(), N10)
        r.sync_pin(record, "diagnostics")
        self.assertEqual(self.pin.read_bytes(), P2)
        r.sync_pin(record, "activate")
        r.sync_pin(record, "base")
        self.assertEqual(self.pin.read_bytes(), N10)

    def test_restore_interrupted_before_reconciliation(self):
        record = self.fixture()
        r.sync_pin(record, "base")
        self.assertEqual(self.pin.read_bytes(), N10)

    def test_drift_or_permit_blocks_write(self):
        record = self.fixture()
        self.live[r.CA]["data"]["publicKeyHex"] = OTHER.decode()
        with self.assertRaises(RuntimeError):
            r.reconcile(record)
        self.live = copy.deepcopy(record["before"])
        self.live[r.DS]["metadata"]["uid"] = "changed"
        with self.assertRaises(RuntimeError):
            r.reconcile(record)
        self.live = copy.deepcopy(record["before"])
        self.pin.with_name("permit.json").touch()
        with self.assertRaises(RuntimeError):
            r.reconcile(record)
        self.assertEqual(self.pin.read_bytes(), A3)

    def test_wrong_boot(self):
        record = self.fixture()
        with patch.object(r, "boot", return_value="other"):
            with self.assertRaises(RuntimeError):
                r.reconcile(record)
        self.assertEqual(self.pin.read_bytes(), A3)

    def test_failed_idle_gate(self):
        record = self.fixture()
        r.idle.side_effect = RuntimeError("live workload")
        with self.assertRaises(RuntimeError):
            r.reconcile(record)
        self.assertEqual(self.pin.read_bytes(), A3)


if __name__ == "__main__":
    unittest.main()
