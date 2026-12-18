"""Exercise the worker collector with synthetic process files, CRI and BPF replies only."""

from argparse import Namespace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import overlap
import profile_check
import worker as w

UIDS = [f"00000000-0000-0000-0000-{i:012}" for i in range(4)]
CIDS = [f"{i+1:064x}" for i in range(4)]


def bpf_values():
    return [{"formatted": {"key": k, "values": [{"cpu": i, "value": v} for i in range(8)]}}
            for k, v in enumerate([20, 20, 0, 0])]


class WorkerTest(unittest.TestCase):
    def write(self, name, data):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())

    def proc(self, pid, cgroup):
        stat = f"{pid} (a process) S " + "0 " * 18 + str(1000+pid)
        for part in (f"proc/{pid}", f"proc/{pid}/task/{pid}"):
            self.write(part+"/stat", stat)
            self.write(part+"/status", "Cpus_allowed_list:\t0-1\n")
            self.write(part+"/cgroup", "0::"+cgroup+"\n")
        self.write(f"proc/{pid}/cmdline", b"sleep\0" + b"3600\0")
        self.write(f"proc/{pid}/fdinfo/3", "map_id:\t23\n" if pid == 10 else "pos:\t0\n")

    def ticks(self):
        self.counter += 50_000
        return self.counter

    def sleep(self, seconds):
        self.counter += int(seconds * w.NS)

    def fake_command(self, *args):
        if args == (*w.CRI, "ps", "-a", "-o", "json"):
            return {"containers": self.items}
        if args == ("/usr/sbin/bpftool", "-j", "map", "show"):
            return [dict(name="event_counters", type="percpu_array", max_entries=4, id=23)]
        if args == ("/usr/sbin/bpftool", "-j", "map", "dump", "id", "23"):
            return bpf_values()
        self.fail("unexpected external command")

    def receive(self, **row):
        self.events.append(json.loads(json.dumps(row)))
        if row.get("kind") == "ready":
            Path(self.args.stop).touch()

    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.counter = w.NS
        self.args = Namespace(session="fixture", attempt="test", namespace="scale", seq=1,
                              stop=str(self.root/"stop"), timeout=180)
        self.events = []
        self.items = []
        for obj, attr, value in [(w, "ROOT", self.root), (w, "now", self.ticks),
                                 (w, "command", self.fake_command), (w, "emit", self.receive),
                                 (w.time, "sleep", self.sleep)]:
            p = patch.object(obj, attr, value)
            p.start()
            self.addCleanup(p.stop)
        self.write("proc/sys/kernel/hostname", profile_check.WORKER)
        self.write("proc/sys/kernel/random/boot_id", "boot")
        self.write("sys/devices/system/cpu/online", "0-7")
        self.write("sys/devices/system/cpu/cpu0/topology/thread_siblings_list", "0-1")
        self.masks("0-1")
        self.proc(1, "/init.scope")
        self.proc(10, "/kubepods.slice/agent")
        for idx, (uid, cid) in enumerate(zip(UIDS, CIDS)):
            self.items.append(dict(id=cid, labels={"io.kubernetes.pod.namespace": "scale",
                                                   "io.kubernetes.pod.uid": uid},
                                   metadata={"name": "workload"}, state="CONTAINER_RUNNING"))
            self.proc(20+idx, "/kubepods.slice/kubepods-pod" + uid.replace("-", "_") +
                      ".slice/cri-containerd-" + cid + ".scope")

    def masks(self, value):
        self.write("proc/self/status", "Cpus_allowed_list:\t"+value)
        for unit in w.profile.SLICES + ("azure.slice",):
            self.write(f"sys/fs/cgroup/{unit}/cpuset.cpus.effective", value)

    def test_watch_and_profile_replay(self):
        self.masks("0-7")
        baseline = w.photo("fixture", "baseline", None, 0)
        self.masks("0-1")
        w.watch(self.args)
        closed = self.events[-1]
        self.assertEqual(closed["kind"], "closed")
        self.assertEqual(closed["agent"]["pid"], 10)
        self.assertTrue(closed["process_ledger_complete"])
        self.assertEqual(len(closed["applications"]), 4)
        self.masks("0-7")
        restored = w.photo("fixture", "restored", None, closed["next_seq"])
        api = dict(session="fixture", attempt="test", node=profile_check.WORKER, boot_id="boot",
                   max_pods=110, capacity=dict(cpu="8", pods="110"), allocatable=dict(cpu="8", pods="110"))
        samples = [e["sample"] for e in self.events if e["kind"] == "profile"]
        closed.update(samples=samples, api_before=dict(api, read_ns=samples[0]["read_ns"]),
                      api_after=dict(api, read_ns=samples[-1]["read_ns"]))
        result = profile_check.validate(dict(session="fixture", node=profile_check.WORKER,
                                             vm_size=profile_check.SKU, boot_id="boot", baseline=baseline,
                                             restored=restored, attempts=[closed]))
        self.assertEqual(result["attempts"][0]["observed_uids"], UIDS)

    def test_hold_and_overlap_replay(self):
        raw = dict(uids=[dict(uid=u, cid="containerd://"+c) for u, c in zip(UIDS, CIDS)],
                   trial_start_ns=0)
        w.hold(self.args, raw)
        row = self.events[-1]
        self.assertEqual(row["kind"], "held")
        self.assertEqual(row["confirmed"], 4)
        row.update(trial_ns=[0, self.counter], schema="legacy-e4-v1", uids=UIDS, reports=[],
                   evidence=[], watch_complete=True, watch_ns=[0, self.counter])
        output = overlap._analyze(row, 4)
        self.assertEqual(output["running"], 4)
        self.assertEqual(output["verified_trial"], 0)
        self.assertEqual(output["node_counter_delta"]["dropped"], 0)
        self.assertEqual(row["before"]["generated"], 160)
        self.assertEqual(len(row["before"]["per_cpu"]["emitted"]), 8)

    def test_changed_process_does_not_count(self):
        first = w.inventory(self.args, 0)[1]
        last = w.inventory(self.args, 1)[1]
        last["processes"][0]["start_ticks"] += 1
        rows = w.lifecycles(self.args, w.roster(UIDS), 0, first, last)
        self.assertEqual(sum(r["complete"] for r in rows), 3)

    def test_missing_or_unexpected_process(self):
        self.write("proc/20/cmdline", b"wrong-argument\0")
        w.hold(self.args, UIDS)
        self.assertEqual(self.events[-1]["confirmed"], 3)
        self.assertNotIn("wrong-argument", json.dumps(self.events))

    def test_pending_or_short_lived(self):
        self.items.pop()
        w.hold(self.args, UIDS)
        self.assertFalse(self.events[-1]["lifecycles"][-1]["complete"])

    def test_bad_uid(self):
        self.items[0]["labels"]["io.kubernetes.pod.uid"] = UIDS[1]
        with self.assertRaisesRegex(ValueError, "cgroup"):
            w.inventory(self.args, 1)

    def test_stale_stop(self):
        Path(self.args.stop).touch()
        with self.assertRaisesRegex(ValueError, "fresh"):
            w.watch(self.args)

    def test_missing_value(self):
        rows = bpf_values()
        with self.assertRaisesRegex(ValueError, "missing BPF"):
            w.decode(rows[:-1])
        rows[0]["formatted"]["values"].pop()
        with self.assertRaisesRegex(ValueError, "missing CPU"):
            w.decode(rows)

    def test_counter_raw_byte_fallback(self):
        rows = bpf_values()
        rows[0] = dict(key=["0x00", 0, 0, 0], values=[dict(value=[20]+[0]*7) for _ in range(8)])
        self.assertEqual(w.decode(rows)[0]["generated"], 160)

    def test_changed_map(self):
        with self.assertRaisesRegex(ValueError, "map changed"):
            w.counters(self.args, "old")

    def test_withheld_unrelated_unit(self):
        self.proc(60, "/system.slice/do-not-export.service")
        snapshot = w.photo("fixture", "during", "test", 0)
        self.assertNotIn("do-not-export", json.dumps(snapshot))


if __name__ == "__main__":
    unittest.main()
