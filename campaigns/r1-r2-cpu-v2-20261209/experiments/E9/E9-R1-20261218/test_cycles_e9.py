"""Synthetic kubelet CRI files only. No cluster or credentials required."""
import gzip
import json
from pathlib import Path
import tempfile
import unittest

from cycles_e9 import read_cycles

HOST = "runtimeguard-worker-b"
UID = "aa000000-bbbb-cccc-dddd-0123456789ab"


def line(end, count=3):
    return (b"2026-12-18T15:00:00.000000000Z stdout F E9CYCLE "
            b'{"end_ns":%d,"duration_ns":5,"api_calls":%d}\n' % (end, count))


class CycleTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.files = self.root / ("runtime-guard-agent-system_runtime-guard-agent-b-test_" + UID) / "agent"
        self.files.mkdir(parents=True)
        (self.files / "0.log").write_bytes(b"timestamp stderr F unstructured\n" + line(300))

    def test_compressed_rotations_and_unrelated_uids(self):
        (self.files / "0.log.20261218-154300.gz").write_bytes(gzip.compress(line(100) + line(200)))
        (self.files / "0.log.20261218-154300").write_bytes(line(200))
        (self.files / "0.log.20261218-154340").write_bytes(line(250))
        unrelated = self.root / ("runtime-guard-agent-system_runtime-guard-agent-b-test_" + "f" * 36) / "agent"
        unrelated.mkdir(parents=True)
        (unrelated / "0.log").write_bytes(line(400))
        result = read_cycles(HOST, UID, self.root)
        self.assertEqual([json.loads(r)["end_ns"] for r in result.splitlines()], [100, 200, 250, 300])

    def test_conflicting_cycle(self):
        (self.files / "0.log.20261218-154300").write_bytes(line(300, 5))
        with self.assertRaises(ValueError):
            read_cycles(HOST, UID, self.root)

    def test_wrong_owner_and_restart(self):
        with self.assertRaises(ValueError):
            read_cycles("runtimeguard-worker-a", UID, self.root)
        with self.assertRaises(ValueError):
            read_cycles(HOST, "*", self.root)
        (self.files / "1.log").write_bytes(line(500))
        with self.assertRaises(ValueError):
            read_cycles(HOST, UID, self.root)


if __name__ == "__main__":
    unittest.main()
