"""Exercise process and time boundary classification independently of acquisition."""
import struct
import unittest
from attribution import classify


class Attribution(unittest.TestCase):
    def test_boundaries_and_thread_groups(self):
        def event(t, tgid, path):
            record = bytearray(296)
            struct.pack_into("<QQIIB", record, 0, 3, t, 19, tgid, 4)
            record[36:36+len(path)] = path
            return record
        raw = (event(99, 9, b"") + event(100, 9, b"/dev/null") + event(150, 9, b"/dev/null")
               + event(199, 31, b"/lib/a") + event(200, 21, b"x"))
        actual = classify(raw, dict(pid=9, child_pids=[31, 0], start_ns=100, end_ns=200))
        self.assertEqual(actual, {
            ("before", "generator", 4, ""): 1,
            ("loop", "generator", 4, "/dev/null"): 2,
            ("loop", "child", 4, "/lib/a"): 1,
            ("after", "other", 4, "x"): 1,
        })

    def test_truncated_record(self):
        with self.assertRaises(struct.error):
            classify(bytes(295), dict(child_pids=[]))
