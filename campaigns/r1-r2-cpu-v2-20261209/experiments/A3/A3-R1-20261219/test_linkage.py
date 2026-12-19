"""Offline A3 fixture tests. No Ftrace, CRI, cluster or elevated privileges."""
import copy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import linkage
import worker

ID = "abcdef123456"
NS = "run-rgs-a3-" + ID
UID = "3f2cc757-747c-4d77-a925-67932d7240be"
CID = "053aba8c7570d63aaad27fae2088e5446c563683ac33fd61ceef53ccf5057699"
POD = "rgs-a3-" + ID + "-000"
BOOT = "ee6a4de0-e642-4762-84c4-9f06bb3b9340"
PATH = "/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod" + UID.replace("-", "_") + ".slice/cri-containerd-" + CID + ".scope"
CREATE = " systemd-1 [000] d.... 438.668525: cgroup_mkdir: root=0 id=11205 level=4 path=" + PATH
ATTACH = " systemd-1 [000] d.... 438.700000: cgroup_attach_task: dst_root=0 dst_id=11205 dst_level=4 dst_path=" + PATH + " pid=8440 comm=runc"
EXEC = " <...>-8440 [001] ..... 439.789765: sched_process_exec: filename=/runtime-guard-launcher pid=8440 old_pid=8440"
STAT = "entries: 0\noverrun: 0\ncommit overrun: 0\nbytes: 0\ndropped events: 0\nread events: 3\n"
OWN = dict(uid=UID, pod=POD, sources=["cri", "link"])


def fixture():
    common = dict(boot=BOOT, id=ID, namespace=NS, clock="mono_raw", trace_clock="local mono [mono_raw] boot")
    a = dict(**common, raw_ns=430000000000, mono_ns=432000000000, ready=True, ctr=True)
    b = dict(**common, raw_ns=450000000000, mono_ns=452000000000, ok=True, clean=True,
             trace_partial=False, trace_lost=False, stats={"cpu0": STAT, "cpu1": STAT}, owned={CID: OWN.copy()},
             trace=[CREATE, ATTACH, EXEC], proc=[], events=[
                 dict(cid=CID, topic="/tasks/start", seen_raw_ns=440000000000, pid=8440),
                 dict(cid=CID, topic="/containers/create", seen_raw_ns=440020000000),
                 dict(cid=CID, topic="/tasks/create", seen_raw_ns=440000000000, pid=8440)])
    return a, b


class ReplayTests(unittest.TestCase):
    def test_delayed_create_and_exact_integer_stamps(self):
        a, b = fixture()
        row = linkage.correlate(a, b, UID, CID)
        self.assertEqual((row["created_ns"], row["started_ns"]), (438668525000, 439789765000))
        self.assertEqual(row["container_create_seen_raw_ns"], 440020000000)
        self.assertEqual((row["pid"], row["cgroup_id"]), (8440, 11205))
        self.assertEqual(row["pid_sources"], ["/tasks/create", "/tasks/start", "cgroup_attach_task"])

    def test_parallel_reordering(self):
        a, b = fixture()
        uid2, cid2 = "a" + UID[1:], "b" + CID[1:]
        b["owned"][cid2] = dict(uid=uid2, sources=["link"])
        b["events"].append(dict(cid=cid2, topic="/tasks/start", seen_raw_ns=440000000000, pid=654))
        b["trace"] = [EXEC.replace("8440", "654"),
                      CREATE.replace(UID.replace("-", "_"), uid2.replace("-", "_")).replace(CID, cid2)] + b["trace"]
        self.assertEqual(linkage.correlate(a, b, uid2, cid2)["pid"], 654)
        self.assertEqual(linkage.correlate(a, b, UID, CID)["pid"], 8440)

    def test_independent_paths_and_missing_ctr(self):
        a, b = fixture()
        b["trace"].remove(ATTACH)
        self.assertEqual(linkage.correlate(a, b, UID, CID)["pid"], 8440)
        b["events"] = []
        with self.assertRaises(ValueError):
            linkage.correlate(a, b, UID, CID)
        b["trace"].append(ATTACH)
        row = linkage.correlate(a, b, UID, CID)
        self.assertEqual(row["pid_sources"], ["cgroup_attach_task"])
        self.assertIsNone(row["container_create_seen_raw_ns"])
        b["trace"].remove(ATTACH)
        b["proc"] = [dict(pid=8440, cid=CID, uid=UID, lo_ns=440000000000, hi_ns=440000000001)]
        self.assertEqual(linkage.correlate(a, b, UID, CID)["pid_sources"], ["proc"])

    def test_corruption_rejected(self):
        a, original = fixture()
        for change in (dict(clock="mono"), dict(trace_clock="local [mono] mono_raw"), dict(boot=UID),
                       dict(clean=False), dict(ok=False), dict(namespace="other"), dict(stats={}),
                       dict(stats={"cpu0": STAT.replace("overrun: 0", "overrun: 1")}),
                       dict(stats={"cpu1": STAT.replace("dropped events: 0", "dropped events: 1")}),
                       dict(trace_lost=True), dict(trace_partial=True), dict(owned={}), dict(trace=[CREATE, EXEC, EXEC]),
                       dict(trace=[CREATE, ATTACH]), dict(trace=[CREATE, CREATE, EXEC]),
                       dict(trace=[CREATE, EXEC.replace("439.", "437.")]),
                       dict(trace=[CREATE, EXEC, ATTACH.replace("11205", "777")]),
                       dict(events=original["events"] * 2),
                       dict(events=[dict(cid=CID, topic="/tasks/start", seen_raw_ns=440000000000, pid=77)])):
            with self.subTest(change=list(change)), self.assertRaises(ValueError):
                b = copy.deepcopy(original)
                b.update(change)
                linkage.correlate(a, b, UID, CID)

    def test_wrong_uid_and_cid(self):
        a, b = fixture()
        for uid, cid in [(BOOT, CID), (UID, "f" * 64), (UID, "containerd://" + CID)]:
            with self.assertRaises(ValueError):
                linkage.correlate(a, b, uid, cid)


class CaptureTests(unittest.TestCase):
    def test_containerd_minimization(self):
        for topic, data in [("/containers/create", dict(id=CID, image="omitted")),
                            ("/tasks/create", dict(container_id=CID, pid=8440, bundle="omitted")),
                            ("/tasks/start", dict(containerId=CID, pid=8440))]:
            line = "2026-12-19 06:00:00 UTC k8s.io " + topic + " " + json.dumps(data)
            got = worker.parse_event(line.encode(), 500)
            expected = dict(cid=CID, topic=topic, seen_raw_ns=500)
            if "pid" in data:
                expected["pid"] = 8440
            self.assertEqual(got, expected)
        self.assertIsNone(worker.parse_event(b"other /tasks/start {}", 99))
        self.assertIsNone(worker.parse_event(b"k8s.io /unknown {}", 99))

    def test_narrow_scope(self):
        c = worker.Capture(ID)
        c.trace = [CREATE, ATTACH, EXEC, CREATE.replace(CID, "a" * 64), EXEC.replace("8440", "2222")]
        c.events = [dict(cid="a" * 64, pid=2222)]
        c.restrict({CID: OWN})
        self.assertEqual(c.out["trace"], [CREATE, ATTACH, EXEC])
        self.assertEqual(c.out["events"], [])
        self.assertFalse(worker.loss_free({}))
        self.assertTrue(worker.loss_free({"cpu1": STAT}))
        self.assertFalse(worker.loss_free({"cpu1": STAT.replace("commit overrun: 0", "commit overrun: 1")}))

    def test_scoped_inventory(self):
        labels = {"io.kubernetes.pod.namespace": NS, "io.kubernetes.pod.uid": UID,
                  "io.kubernetes.pod.name": POD}
        item = dict(labels=labels, id=CID, metadata=dict(name="launcher"))
        other = dict(item, labels={"io.kubernetes.pod.namespace": "other"}, id="a" * 64)
        workload = dict(item, metadata=dict(name="workload"), id="b" * 64)
        command = json.dumps(dict(containers=[item, other, workload]))
        with patch.object(worker.sp, "check_output", return_value=command), patch.object(Path, "glob", return_value=[]):
            own, errors = worker.inventory(NS)
            self.assertEqual(own, {CID: dict(uid=UID, pod=POD, sources=["cri"])})
            self.assertEqual(errors, [])

    @unittest.skipUnless(os.name == "posix", "Linux directory descriptors")
    def test_cri_log_link_and_no_follow(self):
        with tempfile.TemporaryDirectory() as root:
            data, links = Path(root) / "pods", Path(root) / "containers"
            links.mkdir()
            path = data / (NS + "_" + POD + "_" + UID) / "launcher" / "0.log"
            path.parent.mkdir(parents=True)
            row = "2026-12-19T00:00:00Z stdout F {}"
            path.write_text(row + "\n")
            (links / (POD + "_" + NS + "_launcher-" + CID + ".log")).symlink_to(path)
            with patch.object(worker, "PODS", data), patch.object(worker, "LINKS", links), \
                    patch.object(worker.sp, "check_output", side_effect=OSError):
                owned, errors = worker.inventory(NS)
                self.assertEqual(errors, ["cri_inventory"])
                self.assertEqual(owned[CID]["sources"], ["link"])
                self.assertEqual(worker.read_log(NS, OWN), [row])
                path.unlink()
                path.symlink_to(links)
                with self.assertRaises(OSError):
                    worker.read_log(NS, OWN)

    def test_stop_and_eof(self):
        c = worker.Capture(ID)
        for replies in ([b"st", b"op\n"], [b""], [b"oops"]):
            with patch.object(worker.select, "select", return_value=([0], [], [])), \
                    patch.object(worker.os, "read", side_effect=replies):
                if replies[0] == b"st":
                    c.wait()
                else:
                    with self.assertRaises(worker.Fault):
                        c.wait()


if __name__ == "__main__":
    unittest.main()
