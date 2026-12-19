"""Exercise the worker reader only against synthetic files, never the active host."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import profile_read as reader


class TestProfileRead(unittest.TestCase):
    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value + "\n", encoding="utf-8")

    def task(self, pid, tid, mask="0-1", state="S", flags=0):
        base = f"proc/{pid}/task/{tid}"
        # /proc stat fields 3 to 22, with a comm containing spaces and a closing parenthesis.
        fields = [state, 1, 0, 0, 0, 0, flags] + [0] * 12 + [13000+tid]
        self.write(base + "/stat", f"{tid} (thread ) name) " + " ".join(map(str, fields)))
        self.write(base + "/status", "Name:\tfoo\nCpus_allowed_list:\t" + mask)
        self.write(base + "/cgroup", f"0::/kubepods.slice/test-{pid}")

    def setUp(self):
        storage = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(storage.cleanup)
        self.root = Path(storage.name)
        self.write("proc/sys/kernel/hostname", "test-worker")
        self.write("proc/sys/kernel/random/boot_id", "mock-boot")
        self.write("proc/self/status", "Cpus_allowed_list:\t0-1")
        self.write("sys/devices/system/cpu/online", "0-7")
        self.write("sys/devices/system/cpu/cpu0/topology/thread_siblings_list", "0-1")
        for group in reader.SLICES:
            self.write(f"sys/fs/cgroup/{group}/cpuset.cpus.effective", "0-1")
        self.task(100, 100)
        self.task(100, 101, mask="1")
        self.task(2, 2, mask="0-7", flags=0x00200000)
        self.task(200, 200, mask="0-7", state="Z")

    def snap(self):
        return reader.snapshot(self.root, "session", "during", "trial", 2, iter([120, 146]).__next__)

    def test_worker_mask_and_thread_identities(self):
        row = self.snap()
        self.assertEqual(row["read_ns"], [120, 146])
        self.assertEqual(row["node"], "test-worker")
        self.assertEqual(row["boot_id"], "mock-boot")
        self.assertEqual(row["initial"], row["final"])
        self.assertEqual(row["initial"]["online"], "0-7")
        self.assertEqual(row["initial"]["reader_mask"], "0-1")
        self.assertEqual(row["kernel_threads"], 1)
        self.assertEqual(row["exited"], 1)
        self.assertEqual(row["vanished"], [])
        self.assertEqual(row["tasks"], [
            dict(pid=100, tid=100, start_ticks=13100, cgroup="/kubepods.slice/test-100", mask="0-1"),
            dict(pid=100, tid=101, start_ticks=13101, cgroup="/kubepods.slice/test-100", mask="1"),
        ])

    def test_unrestricted_user_thread_preserved(self):
        self.task(100, 101, mask="0-7")
        self.assertEqual(self.snap()["tasks"][1]["mask"], "0-7")

    def test_missing_task_is_visible(self):
        self.write("proc/300/task/301/status", "Cpus_allowed_list:\t0-1")
        self.assertEqual(self.snap()["vanished"], [[300, 301]])

    def test_detect_pid_reuse(self):
        original = reader.identity
        calls = []

        def changed_identity(task):
            info = original(task)
            if task.name == "100":
                calls.append(task.name)
                if len(calls) == 2:
                    return (99999, False, False)
            return info

        with patch.object(reader, "identity", changed_identity):
            self.assertEqual(self.snap()["vanished"], [[100, 100]])

    def test_topology_change_is_visible(self):
        original = reader.scan

        def change_during_scan(proc):
            self.write("sys/fs/cgroup/user.slice/cpuset.cpus.effective", "0-7")
            return original(proc)

        with patch.object(reader, "scan", change_during_scan):
            row = self.snap()
        self.assertNotEqual(row["initial"], row["final"])

    def test_incomplete_or_wrong_cgroup(self):
        self.write("proc/100/task/100/cgroup", "1:cpu:/test")
        with self.assertRaisesRegex(ValueError, "unified"):
            self.snap()
        self.write("proc/self/status", "missing")
        with self.assertRaises(StopIteration):
            self.snap()


if __name__ == "__main__":
    unittest.main()
