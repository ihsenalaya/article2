#!/usr/bin/env python3
"""Offline tests. No Azure access. Build the generator first, set E9_GENERATOR."""

from pathlib import Path
import json
import os
import subprocess as sp
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

import worker_load as load
import worker_stats as stats


GEN = Path(os.environ["E9_GENERATOR"]).resolve()
NS = 10**9


class WorkloadTests(unittest.TestCase):
    def test_population_and_split(self):
        for n in (1, 10, 50, 100, 150, 200):
            for rate in (1000, 10000, 50000, 100000):
                offered = [0] * n
                for second in range(-60, 185):
                    row = [load.expected(dict(population=n, rate=rate, warmup_s=60, index=i), second)
                           for i in range(n)]
                    self.assertEqual(sum(row), rate)
                    self.assertLessEqual(max(row) - min(row), 1)
                    if n == 100:
                        self.assertEqual(sum(row[:50]), rate // 2)
                    offered = [a + b for a, b in zip(offered, row)]
                self.assertLessEqual(max(offered) - min(offered), 1)

    def test_invalid_requests(self):
        with tempfile.TemporaryDirectory(dir=GEN.parent) as tmp:
            root = Path(tmp)
            (root / "pod").mkdir()
            for names in ([".."], ["/data"], ["pod", "pod"]):
                with self.assertRaises(ValueError):
                    load.run("ready", dict(pods=[{"name": p, "index": i} for i, p in enumerate(names)]), root)
            entry = dict(pods=[dict(name="pod", index=0)])
            self.assertFalse(load.run("ready", entry, root)["ok"])
            self.assertFalse(load.run("collect", entry, root)["ok"])
            with self.assertRaises(ValueError):
                load.run("stop", dict(entry, boot_id="wrong"), root)

    def test_counter_format_and_missing(self):
        btf = [{"formatted": {"key": k, "values": [{"cpu": i, "value": v} for i, v in enumerate([a,b])]}}
               for k, (a,b) in enumerate([(10,15), (10,12), (0,3), (16,20)])]
        raw = [{"key": list(k.to_bytes(4, "little")), "values": [
            {"cpu": v["cpu"], "value": [hex(x) for x in v["value"].to_bytes(8, "little")]}
            for v in m["formatted"]["values"]]} for k, m in enumerate(btf)]
        a, b = stats.decode(btf)
        self.assertEqual(stats.decode(raw), (a, b))
        self.assertEqual(a["generated"], a["emitted"] + a["dropped"])
        self.assertEqual(b["dropped"], {0:0, 1:3})
        with self.assertRaises(ValueError):
            stats.decode(btf[:3])
        with self.assertRaises(ValueError):
            stats.decode(raw + raw[:1])
        with patch.object(stats, "bpftool", side_effect=OSError("test read error")):
            identity = dict(agent_group="absent", map_id=0)
            row = stats.sample(identity, "probe", None, None)
            self.assertNotIn("counters", row)
            self.assertEqual(len(row["errors"]), 2)

    def test_controlled_agent(self):
        with tempfile.TemporaryDirectory(dir=GEN.parent) as tmp:
            pod = Path(tmp) / "kubepods-pod123.slice"
            cg = pod / "agent"
            cg.mkdir(parents=True)
            (pod / "memory.current").write_text("123456\n")
            (pod / "cpu.stat").write_text("usage_usec 300\nuser_usec 200\nsystem_usec 100\n")
            (cg / "cpuset.cpus.effective").write_text("0-7\n")
            self.assertEqual(stats.resources(pod)["agent"]["mem"], 123456)
            fake = Path(tmp) / "123"
            (fake / "fdinfo").mkdir(parents=True)
            (fake / "comm").write_text("agent\n")
            (fake / "fdinfo" / "7").write_text("ino:\t1\nmap_id:\t99\n")
            (fake / "stat").write_text("123 (agent) S " + "1 "*18 + "3456 0")
            (fake / "cgroup").write_text("0::/kubepods-pod123.slice/agent\n")
            with patch.object(stats, "PROC", Path(tmp)), patch.object(stats, "CGROUP", Path(tmp)), \
                 patch.object(stats, "bpftool", return_value=[
                     {"name":"event_counters", "type":"percpu_array", "id":99, "max_entries":4}]):
                args = stats.argparse.Namespace(agent_pid=None, map_id=None)
                who = stats.discover(args)
                self.assertEqual(who["agent_group"], str(pod))
                self.assertEqual(who["agent_pid"], 123)
                self.assertEqual(who["agent_start_ticks"], 3456)

    def test_actual_generator(self):
        # No containers are created. The executable runs isolated local copies
        # of its own file interface, using a distinct directory per process.
        n = int(os.environ.get("E9_TEST_PROCS", "3"))
        with tempfile.TemporaryDirectory(dir=GEN.parent) as tmp:
            root = Path(tmp)
            req = dict(pods=[dict(name=f"pod-{i}", index=i) for i in range(n)])
            ids = [dict(p, uid=str(uuid.uuid4())) for p in req["pods"]]
            request = dict(pods=ids, namespace="e9-test")
            cri = root / "logs"
            files = []
            jobs = []
            try:
                for p in req["pods"]:
                    directory = root / p["name"]
                    directory.mkdir()
                    jobs.append(sp.Popen([str(GEN), str(directory)], stdout=sp.PIPE, text=True))
                until = time.monotonic() + 10
                while not load.run("ready", req, root)["ok"]:
                    self.assertLess(time.monotonic(), until)
                    time.sleep(.05)
                req.update(population=n, rate=10000, start_ns=time.monotonic_ns()+5*NS,
                           warmup_s=1, duration_s=2, tail_s=1)
                self.assertTrue(load.run("prepare", req, root)["ok"])
                self.assertTrue(load.run("prepare", req, root)["ok"])
                with self.assertRaises(ValueError):
                    load.run("prepare", dict(req, rate=42), root)
                self.assertFalse(load.run("collect", request, root, cri)["ok"])
                for p, job in zip(ids, jobs):
                    path = cri / ("e9-test_" + p["name"] + "_" + p["uid"]) / "probe" / "0.log"
                    path.parent.mkdir(parents=True)
                    files.append(path)
                    with path.open("x") as journal:
                        for k in range(5):
                            line = job.stdout.readline()
                            self.assertTrue(line.startswith("E9SECOND " if k < 4 else "E9DONE "))
                            journal.write("2026-12-18T15:00:00.001234567Z stdout F " + line)
                    self.assertFalse((root / p["name"] / "seconds.jsonl").exists())
                    self.assertFalse((root / p["name"] / "done.json").exists())
                data = load.run("collect", request, root, cri)
                self.assertTrue(data["ok"], [p["errors"] for p in data["pods"].values() if p["errors"]])
                for i in range(4):
                    records = [p["seconds"][i] for p in data["pods"].values()]
                    self.assertEqual(sum(r["offered"] for r in records), 10000)
                    self.assertEqual(sum(r["failed"] for r in records), 0)
                    self.assertTrue(all(r["attempted"] > 0 for r in records))
                print("Local only:", n, "processes, total offered 40000, attempted",
                      sum(p["done"]["attempted"] for p in data["pods"].values()))
                bad = dict(request, pods=[dict(ids[0],uid=str(uuid.uuid4()))])
                self.assertFalse(load.run("collect", bad, root, cri)["ok"])
                lines = files[0].read_text()
                for text in [lines + lines.splitlines(True)[-1],
                             lines.replace("stdout F", "stdout P", 1), lines[:-1], lines+'{"corrupt":']:
                    files[0].write_text(text)
                    broken = load.run("collect", dict(request, pods=ids[:1]), root, cri)
                    self.assertFalse(broken["ok"])
                    self.assertEqual(broken["pods"]["pod-0"]["cri"]["raw"], text)
                self.assertTrue(load.run("stop", req, root)["ok"])
                for job in jobs:
                    self.assertEqual(job.wait(timeout=3), 0)
            finally:
                for job in jobs:
                    if job.poll() is None:
                        job.terminate()
                        job.wait(timeout=5)
                    job.stdout.close()


if __name__ == "__main__":
    unittest.main()
