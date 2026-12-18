"""Synthetic LEGACY receipts and the pinned offline B1 regression."""

from copy import deepcopy
from pathlib import Path
import unittest

import profile_check as pc

SEC = 1_000_000_000
ORIGIN = dict(session="fixture", node=pc.WORKER, boot_id="fake-boot")
AGENT = dict(pid=110, start_ticks=1100, cgroup="/kubepods.slice/agent")
APP = dict(pid=120, start_ticks=1200, cgroup="/kubepods.slice/app")


def sample(seq, phase, second):
    restricted = phase in ("before", "during", "after")
    mask = "0-1" if restricted else "0-7"
    topo = dict(online="0-7", siblings="0-1", slices={s: mask for s in pc.SLICES}, reader_mask=mask)
    tasks = [dict(pid=1, tid=1, start_ticks=10, cgroup="/init.scope", mask=mask)]
    if restricted:
        tasks += [dict(AGENT, tid=110, mask=mask), dict(AGENT, tid=111, start_ticks=1101, mask="0")]
    if phase == "during":
        tasks.append(dict(APP, tid=120, mask=mask))
    return dict(ORIGIN, seq=seq, phase=phase, attempt="test" if restricted else None,
                read_ns=[second*SEC, second*SEC+100], initial=topo, final=deepcopy(topo),
                clock="CLOCK_MONOTONIC", tasks=tasks, kernel_threads=10, exited=0, vanished=[])


def node(second):
    return dict(ORIGIN, attempt="test", max_pods=110, read_ns=[second*SEC, second*SEC+100],
                capacity={"cpu": "8", "pods": "110"}, allocatable={"cpu": "8", "pods": "110"})


def session():
    run = dict(attempt="test", window_ns=[6*SEC, 46*SEC], process_ledger_complete=True,
               api_before=node(4), api_after=node(47), agent=deepcopy(AGENT),
               applications=[dict(APP, uid="uid-1", observed_ns=[6*SEC, 46*SEC])],
               samples=[sample(1, "before", 5)]
               + [sample(i+2, "during", 8+5*i) for i in range(8)]
               + [sample(10, "after", 48)])
    return dict(ORIGIN, baseline=sample(0, "baseline", 0), restored=sample(11, "restored", 52),
                vm_size=pc.SKU, attempts=[run])


class TestProfileCheck(unittest.TestCase):
    def setUp(self):
        self.data = session()
        self.run = self.data["attempts"][0]
        self.row = self.run["samples"][2]

    def invalid(self, pattern):
        with self.assertRaisesRegex(ValueError, pattern):
            pc.validate(self.data)

    def test_receipt(self):
        output = pc.validate(self.data)
        self.assertEqual((output["cpu_online"], output["user_cpus"], output["max_pods"]), (8, 2, 110))
        self.assertTrue(output["restored"])
        self.assertEqual(output["attempts"][0]["observed_uids"], ["uid-1"])
        self.assertEqual(output["attempts"][0]["max_gap_ns"], 5*SEC+100)

    def test_pinned_B1(self):
        summary = pc.replay_b1(Path(__file__).resolve().parent)
        self.assertEqual(summary["status"], "historical_profile_only")
        self.assertEqual(summary["pilots"], 5)
        self.assertEqual(summary["formal_attempts"], 46)
        self.assertEqual(summary["observed_mask_sets"], {"0-1,0-7": 51})
        self.assertTrue(summary["restored"])
        self.assertIsNone(summary["max_pods"])

    def test_two_online_is_different_hardware(self):
        for key in ("initial", "final"):
            self.row[key]["online"] = "0-1"
        self.invalid("eight CPUs")

    def test_must_match_existing_worker(self):
        self.data["vm_size"] = "Standard_D2s_v7"
        self.invalid("reservation")
        self.data["vm_size"] = pc.SKU
        self.row["node"] = "runtimeguard-worker-b"
        self.invalid("worker")

    def test_duplicate_attempt(self):
        self.data["attempts"].append(deepcopy(self.run))
        self.invalid("repeated")

    def test_missing_one_slice(self):
        for key in ("initial", "final"):
            del self.row[key]["slices"]["user.slice"]
        self.invalid("masks")

    def test_mask_changed_in_scan(self):
        self.row["final"]["slices"]["kubepods.slice"] = "0-7"
        self.invalid("changed")

    def test_smt_siblings(self):
        for key in ("initial", "final"):
            self.row[key]["siblings"] = "0,4"
        self.invalid("SMT")

    def test_thread_affinity(self):
        self.row["tasks"][2]["mask"] = "0-1,6"
        self.invalid("affinity")

    def test_restoration(self):
        for key in ("initial", "final"):
            self.data["restored"][key]["slices"]["system.slice"] = "0-1"
        self.invalid("masks")

    def test_boot_changed(self):
        self.data["restored"]["boot_id"] = "new"
        self.invalid("worker")

    def test_max_pods_both_sources(self):
        self.run["api_before"]["max_pods"] = 250
        self.invalid("maxPods")
        self.run["api_before"]["max_pods"] = 110
        self.run["api_after"]["capacity"]["pods"] = "250"
        self.invalid("capacity")

    def test_capacity_still_eight(self):
        self.run["api_after"]["allocatable"]["cpu"] = "2"
        self.invalid("allocatable")

    def test_required_agent_and_host(self):
        self.row["tasks"][1]["start_ticks"] += 1
        self.invalid("agent")
        self.row["tasks"].pop(0)
        self.invalid("PID 1")

    def test_missing_in_window_application(self):
        self.row["tasks"].pop()
        self.invalid("application process")

    def test_never_infer_short_process_sampled(self):
        self.run["applications"][0]["observed_ns"] = [9*SEC, 12*SEC]
        for row in self.run["samples"]:
            row["tasks"] = [t for t in row["tasks"] if t["pid"] != 120]
        result = pc.validate(self.data)["attempts"][0]
        self.assertEqual(result["observed_processes"], 0)
        self.assertEqual(result["unsampled_processes"][0]["uid"], "uid-1")

    def test_monitoring_gap(self):
        self.row["read_ns"] = [16*SEC, 16*SEC+1]
        self.run["samples"][1]["read_ns"] = [6*SEC, 6*SEC+1]
        self.invalid("sampling gap")

    def test_before_during_after(self):
        self.row["phase"] = "after"
        self.invalid("phase")

    def test_sequence_gaps(self):
        self.run["samples"].pop(2)
        self.invalid("gap in profile")

    def test_timing_of_api_read(self):
        self.run["api_before"]["read_ns"] = [4*SEC, 10*SEC]
        self.invalid("node reads")


if __name__ == "__main__":
    unittest.main()
