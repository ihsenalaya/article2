"""Offline checks for E9 clock accounting. No SSH or guest configuration required."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import clocks_e9 as clocks


A, B = clocks.PEERS


def synthetic(node, label):
    def meta(host):
        return {"host": host, "boot_id": "test-" + host, "sync": ["NTPSynchronized=yes"]}

    # 3 ns outward, 6 ns return, 1 ns service, offset -100 ns.
    obs = {"node": node, "worker": meta(node), "pilot": meta(clocks.PILOT),
           "workload_created_before_probes": label != "before",
           "workload_created_after_probes": label != "before", "samples": []}
    for i in range(24):
        row = dict(sample=i, target=clocks.PEERS[node], status="observed")
        for point, delta in zip(("t1", "t2", "t3", "t4"), (0, -97, -96, 10)):
            t = 500 + i * 100 + delta
            row[point] = {"realtime_ns": 10**18 + t, "monotonic_ns": t}
        obs["samples"].append(row)
    obs["samples"][0] = dict(sample=0, target=clocks.PEERS[node], status="timeout")
    obs["pilot_replay"] = replay(obs)
    return obs


def replay(obs):
    tool = clocks.load_tool(clocks.tool_files()[1])
    return tool.summarize({"reference": clocks.PILOT, "observations": [obs]})["nodes"][obs["node"]]


class TestClocks(unittest.TestCase):
    def test_two_workers_and_timeout(self):
        with tempfile.TemporaryDirectory() as out, mock.patch.object(clocks, "exchange", synthetic):
            result = clocks.sample([A, B], Path(out), "during1")
            self.assertEqual(result, {A: (-106, -97, 605), B: (-106, -97, 605)})
            folder = Path(out) / "clocks"
            source = json.loads((folder / "during1.json").read_bytes())
            self.assertEqual(source["observations"][0]["samples"][0]["status"], "timeout")
            summary = json.loads((folder / "during1-summary.json").read_bytes())
            self.assertEqual(summary["nodes"][A]["observed_exchanges"], 23)
            self.assertFalse(summary["nodes"][A]["before_workload"])
            self.assertEqual(json.loads((folder / "during1-anchors.json").read_bytes())[A]["width_ns"], 9)
            with self.assertRaises(ValueError):
                clocks.sample([A, B], Path(out), "during1")

    def test_unavailable_path_preserves_other_worker(self):
        def partial(node, label):
            return synthetic(node, label) if node == B else {"node": node, "error": "test", "samples": []}

        with tempfile.TemporaryDirectory() as out, mock.patch.object(clocks, "exchange", partial):
            with self.assertRaises(ValueError):
                clocks.sample([A, B], out, "after")
            result = json.loads((Path(out) / "clocks" / "after-anchors.json").read_bytes())
            self.assertIn("error", result[A])
            self.assertEqual(result[B]["sample"], 1)

    def test_raw_integrity_and_sync(self):
        for fault in ("target", "clock", "sync"):
            obs = synthetic(A, "before")
            if fault == "target":
                obs["samples"][2]["target"] = clocks.PEERS[B]
            elif fault == "clock":
                obs["samples"][1]["t4"]["monotonic_ns"] -= 11
            else:
                obs["worker"]["sync"] = []
            with self.assertRaises(ValueError):
                clocks.anchor(obs, replay(obs))

    def test_reject_foreign_host(self):
        for names in ([A, A], [clocks.PILOT], [], ["worker"]):
            with self.assertRaises(ValueError):
                clocks.participants(names)


if __name__ == "__main__":
    unittest.main()
